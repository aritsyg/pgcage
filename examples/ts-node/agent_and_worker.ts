/**
 * pgcage v0.7.0 TypeScript (`pg`) agent + worker + atomic projector example.
 * Zero Python runtime required in production: calls frozen `*_v1` SQL entrypoints
 * directly with 1-statement `::pg_catalog.*` casts.
 *
 * Transaction-pooler safe (PgBouncer `pool_mode = transaction`): every call is one unnamed
 * statement, no session state is kept, and the only multi-statement unit (the projector
 * transaction) runs inside an explicit BEGIN ... COMMIT on one checked-out client.
 * `conformance_runner.ts` proves the same wire contract against `conformance/vectors.json`.
 */
import type { Pool, PoolClient } from "pg";

export interface KeyPart {
  tag: "i2" | "i4" | "i8" | "u" | "t";
  value: string;
}

const VALID_TAGS = new Set(["i2", "i4", "i8", "u", "t"]);

/** JSON returned by the `*_v1` entrypoints (jsonb); an integer beyond 2^53 is a bigint (`parseJsonExact`). */
export type Json = null | boolean | number | bigint | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

/** JSON text with every integer a double cannot hold (|n| > 2^53) kept exact, as a bigint from its own digits: a
 * `bigint` cap or budget figure in a reply is never rounded. Needs the reviver's source text (Node 21+). */
export function parseJsonExact(text: string): Json {
  return JSON.parse(text, (_key, value: unknown, context?: { source?: string }) => {
    // An integer literal wider than a double arrives as Infinity, which is not an integer either: read its digits too.
    if (typeof value !== "number" || Number.isSafeInteger(value) || (Number.isFinite(value) && !Number.isInteger(value))) return value;
    if (context?.source === undefined) throw new Error("an integer beyond 2^53 needs Node 21+ to be read exactly");
    return /^-?\d+$/.test(context.source) ? BigInt(context.source) : value;
  }) as Json;
}

/** `pgcage_api.claim_v1` item (SQL NULL when nothing is claimable). */
export interface ClaimedItem {
  action_uid: string;
  claim_generation: number;
  /** Deterministic business-bound `pgcage_v1_<sha256>` key: pass it to the provider as Idempotency-Key. */
  provider_idem_key: string;
  amount: number;
  args: JsonObject;
  subject_key: string | null;
  recovery_only: boolean;
  has_projection_receipt: boolean;
  projection_provider_ref: string | null;
}

/** `pgcage_api.recheck_v1` result. */
export interface RecheckResult {
  ok: boolean;
  reason?: string;
}

/** `pgcage_api.projection_tuple_v1` result (authoritative values for the app-table projection). */
export interface ProjectionTuple {
  action_uid: string;
  tenant_id: string;
  subject_key: string;
  amount: number;
}

/** `pgcage_api.record_projection_v1` result. */
export interface ProjectionReceipt {
  status: "RECORDED" | "REPLAY";
}

export type WorkerTickResult =
  | null
  | { status: "EXECUTED" | "STALE_LEASE"; uid: string; providerRef: string }
  | { status: FailStatus; uid: string; error?: string };

/** What `pgcage_api.fail_v1` recorded, or STALE_LEASE when it returned NULL (the lease was lost): never a
 * transition PostgreSQL did not make. `error` is the reason this worker sent, when the provider failed. */
export type FailStatus = "RECONCILE_REQUIRED" | "FAILED" | "APPROVED" | "STALE_LEASE";

async function failAction(workerPool: Pool, uid: string, gen: number, reason: string, permanent: boolean,
  uncertain: boolean): Promise<FailStatus> {
  const { status } = firstRow((await workerPool.query<{ status: FailStatus | null }>(
    `SELECT pgcage_api.fail_v1($1::pg_catalog.uuid, $2::pg_catalog.int4, $3::pg_catalog.text, $4::pg_catalog.bool,
       $5::pg_catalog.bool) AS status`,
    [uid, gen, reason, permanent, uncertain])).rows, "fail_v1");
  return status ?? "STALE_LEASE";
}

/** The one reason a failed provider call records (the Go example sends the same text). */
export const PROVIDER_OUTCOME_UNCERTAIN = "provider outcome uncertain";

function firstRow<T>(rows: T[], what: string): T {
  const row = rows[0];
  if (row === undefined) throw new Error(`${what} returned no row`);
  return row;
}

/**
 * Strictly decode pgcage's v1 UTF-8 byte-length-framed `subject_key`
 * (`1|<tag>:<bytelen>:<utf8_bytes>|...`).
 */
export function decodeSubjectKey(framed: string): KeyPart[] {
  if (!framed.startsWith("1|") || /[\ud800-\udfff]/u.test(framed)) {
    throw new Error(`invalid subject_key framing: ${framed}`);
  }
  const buf = Buffer.from(framed, "utf8");
  if (buf.length > 1100) throw new Error("subject_key exceeds 1100 bytes");
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const out: KeyPart[] = [];
  let pos = 2;
  while (pos < buf.length) {
    const c1 = buf.indexOf(0x3a /* ':' */, pos);
    if (c1 < 0) throw new Error(`malformed subject_key tag at byte ${pos}`);
    const tag = buf.subarray(pos, c1).toString("latin1");
    if (!VALID_TAGS.has(tag)) throw new Error(`unknown subject_key tag: ${tag}`);
    pos = c1 + 1;

    const c2 = buf.indexOf(0x3a /* ':' */, pos);
    if (c2 < 0) throw new Error(`malformed subject_key length at byte ${pos}`);
    const lenStr = buf.subarray(pos, c2).toString("latin1");
    // Exactly PostgreSQL's `pgcage._decode_subject_parts`: canonical decimal, no leading zero.
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(lenStr)) {
      throw new Error(`non-numeric subject_key length at byte ${pos}`);
    }
    const nbytes = Number.parseInt(lenStr, 10);
    pos = c2 + 1;

    if (!Number.isSafeInteger(nbytes) || nbytes > buf.length - pos) {
      throw new Error(`truncated subject_key value at byte ${pos}`);
    }
    const value = decoder.decode(buf.subarray(pos, pos + nbytes));
    pos += nbytes;
    out.push({ tag: tag as KeyPart["tag"], value });

    if (pos < buf.length) {
      if (buf[pos] !== 0x7c /* '|' */) {
        throw new Error(`expected '|' separator at byte ${pos}`);
      }
      pos += 1;
      if (pos === buf.length) {
        throw new Error("trailing '|' in subject_key");
      }
    }
  }
  if (out.length === 0 || out.length > 4) throw new Error("subject_key requires 1..4 components");
  return out;
}

// Note: org_id is derived strictly from the grant token; p_key and subject take non-tenant key columns only ({ id }).
export async function agentGetInvoice(
  execPool: Pool,
  grantToken: string,
  invoiceId: string,
): Promise<JsonObject> {
  // Read as text and parsed exactly, as agentSubmitRefund does: an int8 column above 2^53 stays a bigint.
  const { rows } = await execPool.query<{ res: string }>(
    `SELECT agent_api.get_v1(
       $1::pg_catalog.text,
       'get_invoice'::pg_catalog.text,
       $2::pg_catalog.jsonb
     )::pg_catalog.text AS res`,
    [grantToken, JSON.stringify({ id: invoiceId })],
  );
  return parseJsonExact(firstRow(rows, "get_v1").res) as JsonObject;
}

export async function agentSubmitRefund(
  execPool: Pool,
  grantToken: string,
  operationId: string,
  invoiceId: string,
  amountCents: number,
  reason: string,
): Promise<JsonObject> {
  if (!Number.isSafeInteger(amountCents) || amountCents < 1) {
    throw new Error("amountCents must be a positive safe integer");
  }
  // Read as text and parsed exactly: node-postgres' own jsonb parser rounds a `bigint` such as budget_cap_units.
  const { rows } = await execPool.query<{ res: string }>(
    `SELECT pgcage_api.submit_v1(
       $1::pg_catalog.text,
       'refund_invoice'::pg_catalog.text,
       $2::pg_catalog.text,
       $3::pg_catalog.jsonb
     )::pg_catalog.text AS res`,
    [
      grantToken,
      operationId,
      JSON.stringify({
        subject: { id: invoiceId },
        args: { amount_cents: amountCents, reason },
      }),
    ],
  );
  return parseJsonExact(firstRow(rows, "submit_v1").res) as JsonObject;
}

export async function runOneWorkerTick(
  workerPool: Pool,
  projectorPool: Pool,
  executeProviderRefund: (idemKey: string, amountCents: number) => Promise<string>,
): Promise<WorkerTickResult> {
  const claimed = (
    await workerPool.query<{ item: ClaimedItem | null }>(
      `SELECT pgcage_api.claim_v1('refund_invoice'::pg_catalog.text, 30::pg_catalog.int4) AS item`,
    )
  ).rows[0]?.item;
  if (!claimed) return null;

  const {
    action_uid: uid,
    claim_generation: gen,
    provider_idem_key: idem,
    amount,
    recovery_only: recoveryOnly,
    has_projection_receipt: hasReceipt,
    projection_provider_ref: receiptRef,
  } = claimed;

  // If a prior worker crashed AFTER atomic projection but BEFORE finish_v1, finish directly with the recorded ref!
  if (recoveryOnly && hasReceipt && typeof receiptRef === "string" && receiptRef.length > 0) {
    const fin = (
      await workerPool.query<{ ok: boolean }>(
        `SELECT pgcage_api.finish_v1($1::pg_catalog.uuid, $2::pg_catalog.int4, $3::pg_catalog.text) AS ok`,
        [uid, gen, receiptRef],
      )
    ).rows[0]?.ok;
    return { status: fin ? "EXECUTED" : "STALE_LEASE", uid, providerRef: receiptRef };
  }

  // Fail closed on reclaimed / recovery_only items unless a provider recovery lookup is wired.
  if (recoveryOnly) {
    return { status: await failAction(workerPool, uid, gen, "reclaimed_uncertain_needs_reconcile", true, true), uid };
  }

  const recheck = firstRow(
    (
      await workerPool.query<{ chk: RecheckResult }>(
        `SELECT pgcage_api.recheck_v1($1::pg_catalog.uuid, $2::pg_catalog.int4) AS chk`,
        [uid, gen],
      )
    ).rows,
    "recheck_v1",
  ).chk;
  if (!recheck.ok) {
    return { status: await failAction(workerPool, uid, gen, "recheck_blocked", false, false), uid };
  }

  let providerRef: string;
  try {
    providerRef = await executeProviderRefund(idem, Number(amount));
  } catch {
    // Provider outcome may be uncertain: pass uncertain=true so budget stays reserved. The ledger (and
    // whoever reads it: approvers, backups) gets a fixed reason, never the provider's error text, which
    // can carry credentials, request bodies or customer data. Log the original in the provider
    // integration, redacted, if you need it.
    const status = await failAction(workerPool, uid, gen, PROVIDER_OUTCOME_UNCERTAIN, false, true);
    return { status, uid, error: PROVIDER_OUTCOME_UNCERTAIN };
  }

  await projectAndRecord(projectorPool, uid, gen, providerRef, postRefund);

  const finished = (
    await workerPool.query<{ ok: boolean }>(
      `SELECT pgcage_api.finish_v1($1::pg_catalog.uuid, $2::pg_catalog.int4, $3::pg_catalog.text) AS ok`,
      [uid, gen, providerRef],
    )
  ).rows[0]?.ok;
  return { status: finished ? "EXECUTED" : "STALE_LEASE", uid, providerRef };
}


export class ProjectionError extends Error {
  constructor(readonly phase: "acquire" | "begin" | "tuple" | "receipt" | "posting" | "commit", cause: unknown) {
    super(`projection failed during ${phase}`, { cause });
  }
}

export async function projectAndRecord(
  projectorPool: Pool, uid: string, gen: number, providerRef: string,
  post: (client: PoolClient, tuple: ProjectionTuple, generation: number, ref: string) => Promise<void>,
): Promise<ProjectionReceipt["status"]> {
  let phase: ProjectionError["phase"] = "acquire";
  let client: PoolClient | undefined;
  let discard: Error | undefined;
  const connectionError = (error: Error): void => { discard = error; };
  try {
    client = await projectorPool.connect();
    client.on("error", connectionError);
    phase = "begin";
    // Pinned: record_projection_v1 refuses a stricter isolation (55000), whatever the role or database default.
    await client.query("BEGIN ISOLATION LEVEL READ COMMITTED");
    phase = "tuple";
    const tup = firstRow(
      (await client.query<{ tup: ProjectionTuple }>(
        `SELECT pgcage_api.projection_tuple_v1($1::pg_catalog.uuid) AS tup`,
        [uid],
      )).rows,
      "projection_tuple_v1",
    ).tup;
    phase = "receipt";
    const rec = firstRow(
      (await client.query<{ rec: ProjectionReceipt }>(
        `SELECT pgcage_api.record_projection_v1($1::pg_catalog.uuid, $2::pg_catalog.int4, $3::pg_catalog.text) AS rec`,
        [uid, gen, providerRef],
      )).rows,
      "record_projection_v1",
    ).rec;
    if (rec.status !== "RECORDED" && rec.status !== "REPLAY") throw new Error("unexpected projection status");
    if (rec.status === "RECORDED") {
      phase = "posting";
      await post(client, tup, gen, providerRef);
    }
    phase = "commit";
    // An aborted transaction (a posting callback that swallowed a statement error) answers COMMIT with ROLLBACK.
    const done = await client.query("COMMIT");
    if (done.command !== "COMMIT") throw new Error(`PostgreSQL answered COMMIT with ${done.command}`);
    return rec.status;
  } catch (err) {
    if (client !== undefined && discard === undefined) {
      try {
        await client.query("ROLLBACK");
      } catch (cleanupError) {
        discard = cleanupError instanceof Error ? cleanupError : new Error("projection rollback failed");
      }
    }
    throw new ProjectionError(phase, err);
  } finally {
    client?.release(discard);
    client?.off("error", connectionError);
  }
}

async function postRefund(client: PoolClient, tup: ProjectionTuple, gen: number, providerRef: string): Promise<void> {
  const [orgPart, invPart, ...extra] = decodeSubjectKey(tup.subject_key);
  if (orgPart?.tag !== "u" || invPart?.tag !== "u" || extra.length !== 0 || orgPart.value !== tup.tenant_id
      || !Number.isSafeInteger(tup.amount)) {
    throw new Error("expected invoice subject with authoritative tenant UUID and safe integer amount");
  }
  const updated = await client.query(
    `UPDATE billing.invoices
        SET refunded_cents = refunded_cents + $1::pg_catalog.int8
      WHERE org_id = $2::pg_catalog.uuid AND id = $3::pg_catalog.uuid`,
    [tup.amount, tup.tenant_id, invPart.value],
  );
  if (updated.rowCount !== 1) throw new Error(`expected 1 updated invoice row, got ${updated.rowCount}`);
  const inserted = await client.query(
    `INSERT INTO billing.invoice_refunds
       (action_uid, org_id, invoice_id, tenant_id, subject_key, amount_cents, claim_generation, provider_ref)
     VALUES ($1::pg_catalog.uuid, $2::pg_catalog.uuid, $3::pg_catalog.uuid, $4::pg_catalog.text,
             $5::pg_catalog.text, $6::pg_catalog.int8, $7::pg_catalog.int4, $8::pg_catalog.text)`,
    [tup.action_uid, tup.tenant_id, invPart.value, tup.tenant_id, tup.subject_key, tup.amount, gen, providerRef],
  );
  if (inserted.rowCount !== 1) throw new Error(`expected 1 journal row, got ${inserted.rowCount}`);
}
