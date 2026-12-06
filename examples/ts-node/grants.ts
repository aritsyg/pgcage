import { createHash, randomBytes } from "node:crypto";
import pg from "pg";
import type { Client, Pool } from "pg";
import type { JsonObject } from "./agent_and_worker.js";

type Connection = Client | Pool;

export interface Grant {
  /** Keep the bearer in memory and deliver it only to the authorized caller. */
  readonly token: string;
  /** Non-secret: SHA-256 of the bearer, the grant's id in listings and for `revokeSubtree`. */
  readonly grantSha256: string;
  readonly info: JsonObject;
}

/** A bearer generated (and retained) by the caller BEFORE the mint or delegation is sent. */
export interface PendingBearer {
  token: string;
  digest: Buffer;
}

/**
 * The mint or delegation was sent, but no answer from PostgreSQL arrived (the connection broke, the
 * pool gave up, the process was interrupted): the grant may or may not exist. `grantSha256` names it
 * without being a secret, so the caller can look it up in its subtree (`listDelegations`) and revoke an
 * orphan (`revokeSubtree`) instead of blindly minting another grant that takes another child slot.
 * A refusal PostgreSQL answered (a `pg.DatabaseError` with a SQLSTATE) is rethrown unchanged instead.
 */
export class GrantOutcomeUnknownError extends Error {
  constructor(readonly grantSha256: string, cause: unknown) {
    super(`grant outcome unknown (grant_sha256 ${grantSha256}): no answer from PostgreSQL`, { cause });
    this.name = "GrantOutcomeUnknownError";
  }
}

export interface MintAgentGrantOptions {
  /** `null` (or `""`): no tenant, bound as SQL NULL. */
  tenantId: string | null;
  actor: string;
  /** Absent, `null` or `""`: no human principal (SQL NULL), valid unless the cage requires one. */
  onBehalfOf?: string | null;
  label?: string | null;
  scopes: readonly string[];
  ttlSeconds: number;
  poolCaps?: Readonly<Record<string, number>>;
  delegable: boolean;
  maxDepth: number;
}

export interface DelegationCaveats {
  scopes?: readonly string[];
  ttl_seconds?: number;
  amount_max?: number;
  max_uses?: number;
  pool_caps?: Readonly<Record<string, number>>;
  force_human?: boolean;
  subject_key?: string;
  subject?: JsonObject;
  verb?: string;
  args_sha256?: string;
  delegable?: boolean;
  max_depth?: number;
  label?: string;
}

async function grantRpc(db: Connection | pg.PoolClient, sql: string, params: unknown[]): Promise<JsonObject> {
  const row = (await db.query<{ res: JsonObject }>(sql, params)).rows[0];
  if (row === undefined) throw new Error("grant RPC returned no row");
  return row.res;
}

export function newBearer(): PendingBearer {
  const token = "pgc1_" + randomBytes(32).toString("base64url");
  return { token, digest: createHash("sha256").update(token, "utf8").digest() };
}

/** A connection lost mid-statement (class 08, PgBouncer's `08P01 server conn crashed?` included, or 57P01-57P03):
 * the statement may have committed - as Python's `connection_lost`. */
function connectionLost(code: string | undefined): boolean {
  return code !== undefined && (code.startsWith("08") || code === "57P01" || code === "57P02" || code === "57P03");
}

async function issueGrant(db: Connection, sql: string, params: (digest: Buffer) => unknown[],
  pending: PendingBearer = newBearer()): Promise<Grant> {
  const { token, digest } = pending;
  const grantSha256 = digest.toString("hex");
  // Parameters are built first (a bigint in the caveats is a local TypeError), then a pool's connection is taken: a
  // full pool or a connect timeout sent nothing, so their errors are thrown as they are, never as an unknown outcome.
  const values = params(digest);
  const client = db instanceof pg.Pool ? await db.connect() : undefined;
  const conn = client ?? (db as Client);
  // A checked-out client (or a caller's own Client) may have no 'error' listener: a socket that breaks mid-statement
  // would emit an unhandled 'error' event and end the process. It is captured here; the query's own rejection
  // reports the failure.
  let broken: Error | undefined;
  const onError = (err: Error): void => { broken = err; };
  const listening = conn instanceof pg.Client;
  if (listening) conn.on("error", onError);
  let info: JsonObject;
  let failure: unknown;
  try {
    info = await grantRpc(conn, sql, values);
  } catch (err) {
    failure = err;
    // PostgreSQL answered: the statement rolled back. A lost connection answered nothing about it.
    if (err instanceof pg.DatabaseError && !connectionLost(err.code)) throw err;
    throw new GrantOutcomeUnknownError(grantSha256, err);
  } finally {
    // A connection that broke mid-statement (a socket error, or 08* / 57P01-57P03) is discarded, not handed to the
    // next caller; the listener stays on the lost connection, which may still report its end.
    const lost = failure instanceof Error && (!(failure instanceof pg.DatabaseError) || connectionLost(failure.code));
    const discard = broken ?? (lost ? (failure as Error) : undefined);
    client?.release(discard);
    if (listening && discard === undefined) conn.off("error", onError);
  }
  // Keep the token out of ordinary JSON serialization and object inspection.
  return Object.defineProperty({ grantSha256, info }, "token", { value: token }) as Grant;
}

/** `pending`: a bearer from `newBearer()` the caller keeps, so even a lost reply leaves it holding the token. */
export function mintAgentGrant(issuer: Connection, opts: MintAgentGrantOptions, pending?: PendingBearer): Promise<Grant> {
  return issueGrant(issuer,
    `SELECT pgcage_api.mint_agent_grant_v1(
       $1::pg_catalog.bytea, $2::pg_catalog.text, $3::pg_catalog.text, $4::pg_catalog.text[],
       $5::pg_catalog.int4, $6::pg_catalog.jsonb, $7::pg_catalog.text, $8::pg_catalog.text,
       $9::pg_catalog.bool, $10::pg_catalog.int4) AS res`,
    (digest) => [digest, opts.tenantId || null, opts.actor, opts.scopes, opts.ttlSeconds,
      opts.poolCaps === undefined ? null : JSON.stringify(opts.poolCaps),
      opts.onBehalfOf || null, opts.label || null, opts.delegable, opts.maxDepth], pending);
}

/** See `mintAgentGrant` for `pending`; a `GrantOutcomeUnknownError` carries the child's `grantSha256`. */
export function delegate(exec: Connection, parentToken: string, caveats: DelegationCaveats,
  pending?: PendingBearer): Promise<Grant> {
  return issueGrant(exec,
    `SELECT pgcage_api.delegate_v1($1::pg_catalog.text, $2::pg_catalog.bytea, $3::pg_catalog.jsonb) AS res`,
    (digest) => [parentToken, digest, JSON.stringify(caveats)], pending);
}

export function listDelegations(exec: Connection, token: string): Promise<JsonObject> {
  return grantRpc(exec, `SELECT pgcage_api.list_delegations_v1($1::pg_catalog.text) AS res`, [token]);
}

export function revokeSubtree(exec: Connection, token: string, targetSha256: string): Promise<JsonObject> {
  if (!/^[0-9a-f]{64}$/.test(targetSha256)) throw new Error("expected a lowercase SHA-256 digest");
  return grantRpc(exec, `SELECT pgcage_api.revoke_subtree_v1($1::pg_catalog.text, $2::pg_catalog.bytea) AS res`,
    [token, Buffer.from(targetSha256, "hex")]);
}

export interface TenantLimits {
  capUnits?: bigint;
  capCount?: number;
  paused?: boolean;
  reason?: string;
  clearCaps?: boolean;
}

export interface TenantLimitsResult {
  tenantId: string;
  pool: string;
  capUnits: bigint | null;
  capCount: number | null;
  paused: boolean;
}

/** The server returns SQLSTATE 22023 and reason BAD_ARGS:OVERRIDE_MAX on bound violations. */
export async function setTenantLimits(admin: Connection, tenant: string, pool: string,
  opts: TenantLimits): Promise<TenantLimitsResult> {
  const row = (await admin.query<{
    tenant_id: string; pool: string; cap_units: string | null; cap_count: number | null; paused: boolean;
  }>(
    `WITH limits AS MATERIALIZED (
       SELECT pgcage_api.set_tenant_limits_v1(
         $1::pg_catalog.text, $2::pg_catalog.text, $3::pg_catalog.int8, $4::pg_catalog.int4,
         $5::pg_catalog.bool, $6::pg_catalog.text, $7::pg_catalog.bool) AS res
     )
     SELECT res OPERATOR(pg_catalog.->>) 'tenant_id' AS tenant_id, res OPERATOR(pg_catalog.->>) 'pool' AS pool, res OPERATOR(pg_catalog.->>) 'cap_units' AS cap_units,
            (res OPERATOR(pg_catalog.->>) 'cap_count')::pg_catalog.int4 AS cap_count, (res OPERATOR(pg_catalog.->>) 'paused')::pg_catalog.bool AS paused
     FROM limits`,
    [tenant, pool, opts.capUnits, opts.capCount, opts.paused, opts.reason ?? "", opts.clearCaps ?? false],
  )).rows[0];
  if (row === undefined) throw new Error("set_tenant_limits_v1 returned no row");
  return {
    tenantId: row.tenant_id, pool: row.pool, capUnits: row.cap_units === null ? null : BigInt(row.cap_units),
    capCount: row.cap_count, paused: row.paused,
  };
}
