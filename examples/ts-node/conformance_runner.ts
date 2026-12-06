/**
 * pgcage v0.7.0 wire-contract conformance runner for Node.js / TypeScript (`pg`).
 *
 * Executes every vector of `conformance/vectors.json` against the endpoint named by the
 * `PGCAGE_CONF_DSN_*` environment variables (a direct PostgreSQL session or PgBouncer in
 * `pool_mode = transaction`) and writes a JSON report. The runner implements the
 * `runner_contract` documented inside the vector file and nothing else: one statement per
 * call, every parameter sent as untyped text, explicit `::pg_catalog.*` casts in the SQL,
 * no session state and no named prepared statements.
 *
 *   PGCAGE_CONF_MODE      vectors (default) | race | prepared | example | recovery
 *   PGCAGE_CONF_VECTORS   path to vectors.json (default: ../../conformance/vectors.json)
 *   PGCAGE_CONF_DSN_EXEC | _APPROVER | _WORKER | _PROJECTOR | _JOURNAL_OWNER | _AGENT_ISSUER | _ADMIN
 *                         postgres:// URIs, one per role (a role no selected vector uses may be unset)
 *   PGCAGE_CONF_PROFILE   legacy (default) | v07: which tagged vectors run; anything else is an error
 *   PGCAGE_CONF_VARS      JSON object with the harness-provisioned fixture variables
 *   PGCAGE_CONF_RACE      JSON spec for the concurrent spend race (mode=race)
 *   PGCAGE_CONF_PREPARED  JSON spec for the prepared-statement probe (mode=prepared)
 *   PGCAGE_CONF_EXAMPLE   JSON spec for the agent_and_worker.ts end-to-end flow (mode=example)
 *   PGCAGE_CONF_REPORT    file to write the JSON report to (default: stdout)
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import pg from "pg";

import { agentGetInvoice, agentSubmitRefund, decodeSubjectKey, parseJsonExact, ProjectionError, projectAndRecord,
  runOneWorkerTick } from "./agent_and_worker.js";
import type { Json, JsonObject } from "./agent_and_worker.js";

import { argsSha256Hex, canonicalArgsJson, renderPgJson } from "./canonical_args.js";
import type { CageSpec } from "./canonical_args.js";
import { delegate, GrantOutcomeUnknownError, listDelegations, mintAgentGrant, newBearer, revokeSubtree, setTenantLimits } from "./grants.js";


const ROLES = ["exec", "approver", "worker", "projector", "journal_owner", "agent_issuer", "admin"] as const;
type Role = (typeof ROLES)[number];

// The vector profiles this runner knows. A misspelled profile must fail the run, never select fewer
// vectors (every tagged vector would be skipped and the run would still be green).
const PROFILES = ["legacy", "v07"] as const;
type Profile = (typeof PROFILES)[number];

function activeProfile(): Profile {
  const value = process.env["PGCAGE_CONF_PROFILE"] ?? "legacy";
  if (!(PROFILES as readonly string[]).includes(value)) {
    throw new Error(`unknown PGCAGE_CONF_PROFILE ${JSON.stringify(value)} (expected one of ${PROFILES.join(", ")})`);
  }
  return value as Profile;
}

/** Untagged vectors run in every profile; a tagged one only in its own. A tag must name a known profile. */
function selectedBy(vector: JsonObject, profile: Profile): boolean {
  if (!("profile" in vector)) return true;
  const tag = vector["profile"];
  if (typeof tag !== "string" || !(PROFILES as readonly string[]).includes(tag)) {
    throw new Error(`vector ${String(vector["id"])}: unknown profile tag ${JSON.stringify(tag)}`);
  }
  return tag === profile;
}

class VectorFailure extends Error {}

function isObject(value: Json | undefined): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isRole(value: Json | undefined): value is Role {
  return typeof value === "string" && (ROLES as readonly string[]).includes(value);
}

function env(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") throw new Error(`missing environment variable ${name}`);
  return value;
}

function dsnFor(role: Role): string {
  return env(`PGCAGE_CONF_DSN_${role.toUpperCase()}`);
}

// An integer a float64 cannot hold exactly (|n| > 2^53) is kept as a bigint from its own digits, in the vectors
// and in PostgreSQL's JSON replies alike (`parseJsonExact`), and written back verbatim: two different int8 values
// never compare equal through one rounded double. Both need JSON source text access (Node 21+).
const parseExact = parseJsonExact;

function stringifyExact(value: unknown, space?: number): string {
  const raw = JSON as unknown as { rawJSON(text: string): unknown };
  return JSON.stringify(value, (_key, item: unknown) => (typeof item === "bigint" ? raw.rawJSON(item.toString()) : item),
    space);
}

/** What a JavaScript caller hands the args codec: numbers. A bigint becomes its (rounded) number, which the codec must
 * then refuse as unsafe. */
function asJsNumbers(value: Json | undefined): Json | undefined {
  if (typeof value === "bigint") return Number(value);
  if (Array.isArray(value)) return value.map((item) => asJsNumbers(item) as Json);
  if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, asJsNumbers(item) as Json]));
  return value;
}

function parseJson(text: string, what: string): Json {
  try {
    return parseExact(text);
  } catch (err) {
    throw new Error(`${what} is not valid JSON: ${String(err)}`);
  }
}

// ---------------------------------------------------------------------------------------------
// Substitution + matchers (runner_contract.substitution / runner_contract.matchers)
// ---------------------------------------------------------------------------------------------

const VAR_GLOBAL = /\$\{([A-Za-z0-9_]+)\}/g;
const VAR_WHOLE = /^\$\{([A-Za-z0-9_]+)\}$/;

function asText(value: Json): string {
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  throw new VectorFailure(`cannot interpolate ${jsonType(value)} into text`);
}

function substitute(value: Json, vars: Map<string, Json>): Json {
  const lookup = (name: string): Json => {
    const found = vars.get(name);
    if (found === undefined) throw new VectorFailure(`unknown variable \${${name}}`);
    return found;
  };
  if (typeof value === "string") {
    const whole = VAR_WHOLE.exec(value);
    if (whole?.[1] !== undefined) return lookup(whole[1]);
    return value.replace(VAR_GLOBAL, (_all, name: string) => asText(lookup(name)));
  }
  if (Array.isArray(value)) return value.map((item) => substitute(item, vars));
  if (isObject(value)) {
    const out = Object.create(null) as JsonObject;
    for (const [key, item] of Object.entries(value)) {
      out[key] = key === "$regex" ? item : substitute(item, vars);
    }
    return out;
  }
  return value;
}

function jsonType(value: Json): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value === "object" ? "object" : typeof value === "bigint" ? "number" : typeof value;
}

function show(value: Json | undefined): string {
  return (stringifyExact(value) ?? "undefined").slice(0, 300);
}

function match(expected: Json, actual: Json, path = "$"): void {
  const fail = (msg: string): never => {
    throw new VectorFailure(`${path}: ${msg} (expected ${show(expected)}, got ${show(actual)})`);
  };
  if (isObject(expected)) {
    const keys = Object.keys(expected);
    const ops = keys.filter((key) => key.startsWith("$"));
    if (ops.length > 0) {
      if (ops.length !== keys.length) fail("matcher object mixes operators and plain keys");
      for (const op of ops) {
        const arg = expected[op] as Json;
        if (op === "$exact") {
          if (!isObject(arg) || !isObject(actual)) return fail("not an object");
          const want = Object.keys(arg).sort();
          const got = Object.keys(actual).sort();
          if (want.length !== got.length || want.some((key, i) => key !== got[i])) {
            fail(`key set differs: want [${want.join(",")}] got [${got.join(",")}]`);
          }
          for (const key of want) match(arg[key] as Json, actual[key] as Json, `${path}.${key}`);
        } else if (op === "$regex") {
          if (typeof arg !== "string" || typeof actual !== "string" || !new RegExp(arg).test(actual)) {
            fail("regex mismatch");
          }
        } else if (op === "$type") {
          if (jsonType(actual) !== arg) fail(`type is ${jsonType(actual)}`);
        } else if (op === "$len") {
          if (!Array.isArray(actual) || actual.length !== arg) fail("array length mismatch");
        } else if (op === "$contains") {
          if (!Array.isArray(arg) || !Array.isArray(actual)) return fail("not an array");
          arg.forEach((want, i) => {
            const found = actual.some((got) => {
              try {
                match(want, got, `${path}[contains ${i}]`);
                return true;
              } catch (err) {
                if (err instanceof VectorFailure) return false;
                throw err;
              }
            });
            if (!found) fail(`no element matches ${show(want)}`);
          });
        } else {
          fail(`unknown matcher operator ${op}`);
        }
      }
      return;
    }
    if (!isObject(actual)) return fail("not an object");
    for (const key of keys) {
      if (!(key in actual)) fail(`missing key "${key}"`);
      match(expected[key] as Json, actual[key] as Json, `${path}.${key}`);
    }
    return;
  }
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) return fail("array mismatch");
    expected.forEach((want, i) => match(want, actual[i] as Json, `${path}[${i}]`));
    return;
  }
  if (expected !== actual) fail(`${jsonType(expected)} mismatch`);
}

function dig(value: Json, dotted: string): Json {
  if (dotted === "") return value;
  let cur: Json = value;
  for (const part of dotted.split(".")) {
    let next: Json | undefined;
    if (Array.isArray(cur)) next = cur[Number.parseInt(part, 10)];
    else if (isObject(cur)) next = cur[part];
    if (next === undefined) throw new VectorFailure(`capture path "${dotted}": missing "${part}"`);
    cur = next;
  }
  return cur;
}

// ---------------------------------------------------------------------------------------------
// SQL execution
// ---------------------------------------------------------------------------------------------

interface SqlError {
  sqlstate: string;
  message: string;
  constraint?: string | undefined;
}

/** node-pg DatabaseError carries the SQLSTATE in `code`. */
function sqlError(err: unknown): SqlError | null {
  if (err instanceof pg.DatabaseError && typeof err.code === "string") {
    return { sqlstate: err.code, message: err.message, constraint: err.constraint };
  }
  return null;
}

function checkPlaceholders(sql: string, nparams: number): void {
  const seen = [...sql.matchAll(/\$(\d+)/g)].map((m) => Number.parseInt(m[1] ?? "0", 10));
  const ok = seen.length === nparams && seen.every((n, i) => n === i + 1);
  if (!ok) throw new VectorFailure(`placeholders [${seen.join(",")}] do not match ${nparams} params`);
}

function callSql(call: string): string {
  return `SELECT ${call} AS res, pg_catalog.pg_backend_pid() AS pid`;
}

const EXACT_JSON_TYPES = {
  getTypeParser: ((oid: number, format?: "text" | "binary") =>
    oid === pg.types.builtins.JSON || oid === pg.types.builtins.JSONB ? parseExact
      : pg.types.getTypeParser(oid, format as "text")) as typeof pg.types.getTypeParser,
};

async function connect(dsn: string): Promise<pg.Client> {
  const client = new pg.Client({ connectionString: dsn, types: EXACT_JSON_TYPES });
  await client.connect();
  return client;
}

// ---------------------------------------------------------------------------------------------
// mode = vectors
// ---------------------------------------------------------------------------------------------

interface VectorResult {
  id: string;
  ok: boolean;
  error: string | null;
}

class VectorRunner {
  private readonly clients = new Map<Role, pg.Client>();
  private readonly vars = new Map<string, Json>();
  readonly pids: Record<Role, number[]> = {
    exec: [], approver: [], worker: [], projector: [], journal_owner: [], agent_issuer: [], admin: [],
  };

  constructor(vars: JsonObject, private readonly spec: CageSpec) {
    for (const [key, value] of Object.entries(vars)) this.vars.set(key, value);
  }

  private async client(role: Role): Promise<pg.Client> {
    let client = this.clients.get(role);
    if (client === undefined) {
      client = await connect(dsnFor(role));
      this.clients.set(role, client);
    }
    return client;
  }

  private params(raw: Json | undefined): (string | null)[] {
    if (raw === undefined) return [];
    if (!Array.isArray(raw)) throw new VectorFailure("params must be an array");
    return raw.map((param) => {
      if (param === null) return null;
      if (isObject(param)) {
        const keys = Object.keys(param);
        if (keys.length !== 1 || keys[0] !== "json") throw new VectorFailure(`unsupported param ${show(param)}`);
        return stringifyExact(substitute(param["json"] as Json, this.vars));
      }
      return asText(substitute(param, this.vars));
    });
  }

  private async step(step: JsonObject): Promise<void> {
    const role = step["role"];
    if (!isRole(role)) throw new VectorFailure(`unknown role ${show(role)}`);
    const client = await this.client(role);
    const params = this.params(step["params"]);
    const expect = isObject(step["expect"]) ? step["expect"] : {};
    const call = step["call"];
    const exec = step["exec"];
    const isCall = typeof call === "string";
    const sql = isCall ? callSql(call) : typeof exec === "string" ? exec : null;
    if (sql === null) throw new VectorFailure("step has neither call nor exec");
    checkPlaceholders(sql, params.length);
    const wantErr = isObject(expect["error"]) ? expect["error"] : null;

    let result: pg.QueryResult<{ res: Json; pid: number }>;
    try {
      result = await client.query<{ res: Json; pid: number }>(sql, params);
    } catch (err) {
      const got = sqlError(err);
      if (got === null) throw err;
      if (wantErr === null) throw new VectorFailure(`unexpected error ${got.sqlstate} ${JSON.stringify(got.message)}`);
      if (got.sqlstate !== wantErr["sqlstate"]) {
        throw new VectorFailure(`SQLSTATE ${got.sqlstate} (${JSON.stringify(got.message)}) != ${show(wantErr["sqlstate"])}`);
      }
      const wantMessage = wantErr["message"];
      if (wantMessage !== undefined) match(substitute(wantMessage, this.vars), got.message, "$error.message");
      const wantConstraint = wantErr["constraint"];
      if (wantConstraint !== undefined) match(substitute(wantConstraint, this.vars), got.constraint ?? null, "$error.constraint");
      return;
    }
    if (wantErr !== null && expect["result"] === undefined) {
      throw new VectorFailure(`expected SQLSTATE ${show(wantErr["sqlstate"])} but the statement succeeded`);
    }
    if (!isCall) {
      const wantRows = expect["rowcount"];
      if (wantRows !== undefined && result.rowCount !== wantRows) {
        throw new VectorFailure(`rowcount ${String(result.rowCount)} != ${show(wantRows)}`);
      }
      return;
    }
    const row = result.rows[0];
    if (row === undefined) throw new VectorFailure("call returned no row");
    this.pids[role].push(row.pid);
    const wantResult = expect["result"];
    if (wantResult === undefined) throw new VectorFailure("call step without expect.result");
    match(substitute(wantResult, this.vars), row.res);
    const capture = step["capture"];
    if (isObject(capture)) {
      for (const [name, dotted] of Object.entries(capture)) {
        if (typeof dotted !== "string") throw new VectorFailure("capture path must be a string");
        this.vars.set(name, dig(row.res, dotted));
      }
    }
  }

  private subjectKey(vector: JsonObject): void {
    const framed = vector["framed"];
    const expect = isObject(vector["expect"]) ? vector["expect"] : {};
    if (typeof framed !== "string") throw new VectorFailure("subject_key vector without framed");
    const wantError = expect["error"] === true;
    let parts: Json;
    try {
      parts = decodeSubjectKey(framed).map((part) => [part.tag, part.value]);
    } catch (err) {
      if (wantError) return;
      throw new VectorFailure(`decode failed: ${String(err)}`);
    }
    if (wantError) throw new VectorFailure(`decoder accepted malformed key as ${show(parts)}`);
    match(expect["parts"] ?? null, parts);
  }

  private canonicalArgs(vector: JsonObject): void {
    const expected = vector["expect"];
    if (!isObject(expected)) throw new VectorFailure("canonical_args without expect");
    let args: unknown = asJsNumbers(vector["args"]);
    if (vector["repeat_x"] === true && isObject(vector["args"])) {
      args = Object.fromEntries(Object.entries(vector["args"]).map(([key, count]) => [key, "x".repeat(Number(count))]));
    }
    let canonical: string;
    let digest: string;
    try {
      if (vector["render_only"] === true) {
        canonical = renderPgJson(args);
        digest = createHash("sha256").update(canonical).digest("hex");
      } else {
        const verb = str(vector, "verb");
        canonical = canonicalArgsJson(this.spec, verb, args);
        digest = argsSha256Hex(this.spec, verb, args);
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      if (expected["error"] === reason) return;
      throw new VectorFailure(reason);
    }
    if (expected["error"] !== undefined) throw new VectorFailure("canonicalizer accepted invalid args");
    if (expected["canonical"] !== undefined) match(expected["canonical"], canonical, "$.canonical");
    match(expected["sha256"] ?? null, digest, "$.sha256");
    const capture = vector["capture_sha256"];
    if (typeof capture === "string") this.vars.set(capture, digest);
  }

  private async vector(vector: JsonObject): Promise<void> {
    if (vector["kind"] === "subject_key") {
      this.subjectKey(vector);
      return;
    }
    if (vector["kind"] === "canonical_args") {
      this.canonicalArgs(vector);
      return;
    }
    const names = vector["generate_tokens"];
    if (Array.isArray(names)) {
      for (const name of names) {
        if (typeof name !== "string") throw new VectorFailure("malformed token name");
        const { token, digest } = newBearer();
        this.vars.set(name, token);
        this.vars.set(`${name}_sha`, digest.toString("hex"));
      }
    }
    const steps = vector["steps"];
    if (!Array.isArray(steps)) throw new VectorFailure("vector without steps");
    for (const [i, step] of steps.entries()) {
      if (!isObject(step)) throw new VectorFailure(`step ${i} is not an object`);
      try {
        await this.step(step);
      } catch (err) {
        if (err instanceof VectorFailure) throw new VectorFailure(`step ${i}: ${err.message}`);
        throw err;
      }
    }
  }

  async run(vectors: Json[], profile: Profile): Promise<VectorResult[]> {
    const results: VectorResult[] = [];
    try {
      for (const vector of vectors) {
        if (!isObject(vector) || typeof vector["id"] !== "string") throw new Error("malformed vector");
        if (!selectedBy(vector, profile)) continue;
        const entry: VectorResult = { id: vector["id"], ok: true, error: null };
        try {
          await this.vector(vector);
        } catch (err) {
          if (!(err instanceof VectorFailure)) throw err;
          entry.ok = false;
          entry.error = err.message;
          // Never let one failed vector leave an open transaction behind for the next one.
          for (const client of this.clients.values()) await client.query("ROLLBACK");
        }
        results.push(entry);
      }
    } finally {
      for (const client of this.clients.values()) await client.end();
    }
    return results;
  }
}

function readVectors(): Json {
  const defaultPath = fileURLToPath(new URL("../../../conformance/vectors.json", import.meta.url));
  return parseJson(readFileSync(process.env["PGCAGE_CONF_VECTORS"] ?? defaultPath, "utf8"), "vectors file");
}

async function runVectors(): Promise<Json> {
  const doc = readVectors();
  const vars = parseJson(env("PGCAGE_CONF_VARS"), "PGCAGE_CONF_VARS");
  if (!isObject(doc) || !Array.isArray(doc["vectors"]) || !isObject(vars)) throw new Error("malformed vectors or vars");
  const profile = activeProfile();
  const runner = new VectorRunner(vars, doc["canonicalization_spec"] as unknown as CageSpec);
  const results = await runner.run(doc["vectors"], profile);
  const passed = results.filter((r) => r.ok).length;
  return {
    language: "typescript",
    driver: `pg ${pgVersion()} (node ${process.versions.node})`,
    mode: "vectors",
    profile,
    total: results.length,
    passed,
    failed: results.length - passed,
    results: results.map((r) => ({ id: r.id, ok: r.ok, error: r.error })),
    pids: runner.pids,
  };
}

function pgVersion(): string {
  try {
    const pkg = parseJson(readFileSync(new URL("../node_modules/pg/package.json", import.meta.url), "utf8"), "pg package.json");
    return isObject(pkg) && typeof pkg["version"] === "string" ? pkg["version"] : "unknown";
  } catch {
    return "unknown";
  }
}

// ---------------------------------------------------------------------------------------------
// mode = race: N concurrent submit_v1 calls against one tight tenant cap
// ---------------------------------------------------------------------------------------------

const SUBMIT_CALL =
  "pgcage_api.submit_v1($1::pg_catalog.text, $2::pg_catalog.text, $3::pg_catalog.text, $4::pg_catalog.jsonb)";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function str(spec: JsonObject, key: string): string {
  const value = spec[key];
  if (typeof value !== "string") throw new Error(`race/prepared spec: ${key} must be a string`);
  return value;
}

function num(spec: JsonObject, key: string): number {
  const value = spec[key];
  if (typeof value !== "number" || !Number.isSafeInteger(value)) throw new Error(`race/prepared spec: ${key} must be an integer`);
  return value;
}

async function runRace(): Promise<Json> {
  const spec = parseJson(env("PGCAGE_CONF_RACE"), "PGCAGE_CONF_RACE");
  if (!isObject(spec)) throw new Error("malformed race spec");
  const token = str(spec, "token");
  const prefix = str(spec, "op_prefix");
  const amount = num(spec, "amount_cents");
  const attempts = num(spec, "attempts");
  const concurrency = num(spec, "concurrency");
  const readyFile = str(spec, "ready_file");
  const goFile = str(spec, "go_file");
  const invoices = spec["invoices"];
  if (!Array.isArray(invoices) || invoices.length === 0 || !invoices.every((v) => typeof v === "string")) {
    throw new Error("race spec: invoices must be a non-empty string array");
  }

  const pool = new pg.Pool({ connectionString: dsnFor("exec"), max: concurrency });
  const pids = new Set<number>();
  const approvedOps: string[] = [];
  const errors: SqlError[] = [];
  let rejected = 0;
  let next = 0;
  let firstMs = 0;
  let lastMs = 0;
  try {
    // Open every pooled client, report ready, then wait for the harness's start signal so that all
    // languages fire together.
    // allSettled: a failed connect must not leave the others checked out, or pool.end() below never returns.
    const warm = await Promise.allSettled(Array.from({ length: concurrency }, () => pool.connect()));
    for (const w of warm) if (w.status === "fulfilled") w.value.release();
    const failed = warm.find((w): w is PromiseRejectedResult => w.status === "rejected");
    if (failed !== undefined) throw failed.reason;
    writeFileSync(readyFile, "ready\n", "utf8");
    while (!existsSync(goFile)) await sleep(1);
    firstMs = Date.now();

    const worker = async (): Promise<void> => {
      for (;;) {
        const i = next++;
        if (i >= attempts) return;
        const op = `${prefix}${String(i).padStart(4, "0")}`;
        const request = JSON.stringify({
          subject: { id: invoices[i % invoices.length] as Json },
          args: { amount_cents: amount, reason: "race" },
        });
        try {
          const res = await pool.query<{ res: Json; pid: number }>(callSql(SUBMIT_CALL), [token, "refund_invoice", op, request]);
          const row = res.rows[0];
          if (row === undefined || !isObject(row.res)) throw new Error("submit_v1 returned no row");
          pids.add(row.pid);
          if (row.res["status"] === "APPROVED") approvedOps.push(op);
          else errors.push({ sqlstate: "00000", message: `unexpected status ${show(row.res["status"])}` });
        } catch (err) {
          const got = sqlError(err);
          if (got === null) throw err;
          if (got.sqlstate === "P0402") rejected += 1;
          else errors.push(got);
        }
      }
    };
    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    lastMs = Date.now();
  } finally {
    await pool.end();
  }
  return {
    language: "typescript",
    mode: "race",
    attempts,
    approved: approvedOps.length,
    approved_ops: approvedOps,
    rejected_p0402: rejected,
    errors: errors.map((e) => ({ sqlstate: e.sqlstate, message: e.message })),
    distinct_pids: pids.size,
    first_ms: firstMs,
    last_ms: lastMs,
  };
}

// ---------------------------------------------------------------------------------------------
// mode = prepared: named vs unnamed statements across forced backend hops
// ---------------------------------------------------------------------------------------------

async function backendPid(client: pg.Client): Promise<number> {
  const res = await client.query<{ pid: number }>("SELECT pg_catalog.pg_backend_pid() AS pid");
  const pid = res.rows[0]?.pid;
  if (pid === undefined) throw new Error("pg_backend_pid() returned no row");
  return pid;
}

/**
 * Occupy backend `pid` of a 2-backend pool with one of two helper sessions and return the holder,
 * so the session under test can only be served by the other backend (deterministic hop).
 */
async function holdBackend(h1: pg.Client, h2: pg.Client, pid: number): Promise<pg.Client> {
  await h1.query("BEGIN");
  if ((await backendPid(h1)) === pid) return h1;
  await h2.query("BEGIN"); // the only backend h1 does not hold
  if ((await backendPid(h2)) !== pid) throw new Error("pool has more than two backends");
  await h1.query("COMMIT");
  return h2;
}

async function runPrepared(): Promise<Json> {
  const spec = parseJson(env("PGCAGE_CONF_PREPARED"), "PGCAGE_CONF_PREPARED");
  if (!isObject(spec)) throw new Error("malformed prepared spec");
  const strategy = str(spec, "strategy");
  if (strategy !== "named" && strategy !== "unnamed") throw new Error("strategy must be named | unnamed");
  const token = str(spec, "token");
  const calls = num(spec, "calls");
  const baseSql = callSql("agent_api.describe_v1($1::pg_catalog.text)");
  const variants = num(spec, "variants");

  const h1 = await connect(dsnFor("exec"));
  const h2 = await connect(dsnFor("exec"));
  const main = await connect(dsnFor("exec"));
  const outcomes: Json[] = [];
  try {
    // Learn the two pooled backends: while h1 holds one, h2 necessarily gets the other.
    await h1.query("BEGIN");
    await h2.query("BEGIN");
    const backends: [number, number] = [await backendPid(h1), await backendPid(h2)];
    await h1.query("COMMIT");
    await h2.query("COMMIT");

    for (let i = 0; i < calls; i++) {
      // Call i is forced onto backend i % 2: consecutive calls always hop.
      const holder = await holdBackend(h1, h2, backends[(i + 1) % 2] as number);
      try {
        const variant = Math.floor(i / 2) % variants;
        const text = `${baseSql} /* variant ${variant} */`;
        const res =
          strategy === "named"
            ? await main.query<{ res: Json; pid: number }>({ name: `pgcage_describe_probe_${variant}`, text, values: [token] })
            : await main.query<{ res: Json; pid: number }>(text, [token]);
        outcomes.push({ ok: true, pid: res.rows[0]?.pid ?? null });
      } catch (err) {
        const got = sqlError(err);
        if (got === null) throw err;
        outcomes.push({ ok: false, sqlstate: got.sqlstate, message: got.message });
      } finally {
        await holder.query("COMMIT");
      }
    }
  } finally {
    await Promise.all([main.end(), h1.end(), h2.end()]);
  }
  return { language: "typescript", mode: "prepared", strategy, outcomes };
}

// ---------------------------------------------------------------------------------------------
// mode = example: the copy-paste example code (agent_and_worker.ts) end to end
// ---------------------------------------------------------------------------------------------

async function runExample(): Promise<Json> {
  const spec = parseJson(env("PGCAGE_CONF_EXAMPLE"), "PGCAGE_CONF_EXAMPLE");
  if (!isObject(spec)) throw new Error("malformed example spec");
  const tenant = str(spec, "tenant");
  const invoice = str(spec, "invoice");
  const op = str(spec, "op");
  const amount = num(spec, "amount_cents");

  const pool = (role: Role): pg.Pool =>
    new pg.Pool({ connectionString: dsnFor(role), max: 2, connectionTimeoutMillis: 5_000 });
  const execPool = pool("exec");
  const workerPool = pool("worker");
  const projectorPool = pool("projector");
  const issuer = pool("agent_issuer");
  const admin = pool("admin");
  const providerCalls: Json[] = [];
  try {
    try {
      await setTenantLimits(admin, tenant, "money_out", { capUnits: 70_001n });
      throw new Error("override above bound was accepted");
    } catch (err) {
      const got = sqlError(err);
      if (got?.sqlstate !== "22023" || got.message !== "BAD_ARGS:OVERRIDE_MAX") throw err;
    }
    const exact = 9_223_372_036_854_775_807n;
    const limit = await setTenantLimits(admin, tenant, "webhooks", { capUnits: exact });
    if (limit.capUnits !== exact) throw new Error("int8 limit did not round trip exactly");
    await setTenantLimits(admin, tenant, "webhooks", { clearCaps: true });

    const scopes = ["verb:refund_invoice", "read:get_invoice"];
    const root = await mintAgentGrant(issuer, {
      tenantId: tenant, actor: "agent_alpha", onBehalfOf: "user_alice", label: "polyglot example",
      scopes, ttlSeconds: 300, delegable: true, maxDepth: 2,
    });
    const doc = readVectors();
    if (!isObject(doc)) throw new Error("malformed vectors");
    const cageSpec = doc["canonicalization_spec"] as unknown as CageSpec;
    const pin = argsSha256Hex(cageSpec, "refund_invoice", { amount_cents: amount, reason: "example flow" });
    const child = await delegate(execPool, root.token, {
      scopes, subject: { id: invoice }, verb: "refund_invoice", args_sha256: pin,
    });
    const childSha = createHash("sha256").update(child.token).digest("hex");
    if (child.info["grant_sha256"] !== childSha || child.grantSha256 !== childSha || JSON.stringify(child).includes("pgc1_")) {
      throw new Error("delegation reply must carry the child digest and no bearer");
    }
    // A bearer the caller generated first is the one delegated; a refusal PostgreSQL answered (an empty scope
    // list is never "inherit") rejects with the driver's error, not GrantOutcomeUnknownError.
    const pending = newBearer();
    try {
      await delegate(execPool, root.token, { scopes: [] }, pending);
      throw new Error("an empty scope list must be refused");
    } catch (err) {
      const got = sqlError(err);
      if (err instanceof GrantOutcomeUnknownError || got?.sqlstate !== "22023" || got.message !== "BAD_CAVEAT:scopes") throw err;
    }
    if ((await listDelegations(execPool, root.token))["count"] !== 2) {
      throw new Error("list_delegations_v1 must return the root and child");
    }
    const before = await agentGetInvoice(execPool, child.token, invoice);
    const submitted = await agentSubmitRefund(execPool, child.token, op, invoice, amount, "example flow");
    const uid = str(submitted, "action_uid");
    const provider = async (idemKey: string, amountCents: number): Promise<string> => {
      const ref = `re_ts_${idemKey.slice(-12)}`;
      try {
        await projectAndRecord(projectorPool, uid, 1, ref, async () => {});
        throw new Error("orphan projection unexpectedly committed");
      } catch (err) {
        const sql = err instanceof ProjectionError && err.phase === "commit" ? sqlError(err.cause) : null;
        if (sql?.sqlstate !== "23503" || sql.constraint !== "pgcage_receipt_has_journal_invoices") throw err;
      }
      providerCalls.push({ idem_key: idemKey, amount_cents: amountCents });
      return ref;
    };
    if (spec["provider_fails"] === true) {
      // The worker reports the transition `fail_v1` made (back to the queue, reconcile, failed, or a lost lease).
      const failed = await runOneWorkerTick(workerPool, projectorPool, async () => {
        throw new Error("provider unavailable");
      });
      await revokeSubtree(execPool, root.token, childSha);
      return { language: "typescript", mode: "example", submitted, tick1: failed === null ? null : failed.status };
    }
    if (spec["expect_lost_commit"] === true) {
      try {
        await runOneWorkerTick(workerPool, projectorPool, provider);
        throw new Error("projection COMMIT transport error was not raised");
      } catch (err) {
        if (!(err instanceof ProjectionError) || err.phase !== "commit" || sqlError(err.cause) !== null) throw err;
      }
      return { submitted, provider_calls: providerCalls, commit_reply_lost: true };
    }
    const tick1 = await runOneWorkerTick(workerPool, projectorPool, provider);
    const tick2 = await runOneWorkerTick(workerPool, projectorPool, provider);
    const after = await agentGetInvoice(execPool, child.token, invoice);
    await revokeSubtree(execPool, root.token, childSha);
    try {
      await listDelegations(execPool, child.token);
      throw new Error("revoked bearer still usable");
    } catch (err) {
      const got = sqlError(err);
      if (got?.sqlstate !== "28000" || got.message !== "GRANT_INVALID") throw err;
    }
    return {
      language: "typescript",
      mode: "example",
      child_sha256: childSha,
      before,
      submitted,
      tick1: tick1 === null ? null : tick1.status,
      tick1_provider_ref: tick1 !== null && "providerRef" in tick1 ? tick1.providerRef : null,
      tick2: tick2 === null ? null : tick2.status,
      after,
      provider_calls: providerCalls,
    };
  } finally {
    await Promise.all([execPool.end(), workerPool.end(), projectorPool.end(), issuer.end(), admin.end()]);
  }
}

async function runRecovery(): Promise<Json> {
  const worker = new pg.Pool({ connectionString: dsnFor("worker"), connectionTimeoutMillis: 5_000 });
  const projector = new pg.Pool({ connectionString: dsnFor("projector"), max: 1, connectionTimeoutMillis: 200 });
  try {
    const held = await projector.connect();
    try {
      await projectAndRecord(projector, "", 0, "", async () => {});
      throw new Error("expected a local pool acquisition timeout");
    } catch (err) {
      if (!(err instanceof ProjectionError) || err.phase !== "acquire") throw err;
    } finally {
      held.release();
    }
    let providerCalls = 0;
    const provider = async (): Promise<string> => {
      providerCalls++;
      throw new Error("recovery dispatched to provider again");
    };
    const first = await runOneWorkerTick(worker, projector, provider);
    const second = await runOneWorkerTick(worker, projector, provider);
    return { tick1: first?.status ?? null, tick2: second?.status ?? null, provider_calls: providerCalls };
  } finally {
    await Promise.all([worker.end(), projector.end()]);
  }
}

// ---------------------------------------------------------------------------------------------

async function main(): Promise<number> {
  const mode = process.env["PGCAGE_CONF_MODE"] ?? "vectors";
  let report: Json;
  if (mode === "vectors") report = await runVectors();
  else if (mode === "race") report = await runRace();
  else if (mode === "prepared") report = await runPrepared();
  else if (mode === "example") report = await runExample();
  else if (mode === "recovery") report = await runRecovery();
  else throw new Error(`unknown PGCAGE_CONF_MODE ${mode}`);

  const text = `${stringifyExact(report, 2)}\n`;
  const out = process.env["PGCAGE_CONF_REPORT"];
  if (out !== undefined && out !== "") writeFileSync(out, text, "utf8");
  else process.stdout.write(text);
  return isObject(report) && typeof report["failed"] === "number" && report["failed"] > 0 ? 1 : 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    process.stderr.write(`conformance runner crashed: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
    process.exitCode = 2;
  },
);
