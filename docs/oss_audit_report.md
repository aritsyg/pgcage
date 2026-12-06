# `pgcage audit` on four real OSS schemas

pgcage 0.7.0 · Monday 30 November 2026 · PostgreSQL 18.7

We ran `pgcage audit` against four upstream application schemas, unmodified and pinned by SHA-256. Each schema was replayed into a fresh, disposable PostgreSQL 18.7 cluster by `oss_schemas/load_schema.py`. Every audit ran inside one `REPEATABLE READ READ ONLY` transaction. In all four, `txid_current_if_assigned()` was still NULL at the end (`xid_assigned: false`): the audit wrote nothing. No audit raised a warning, crashed or left a process behind: `pgrep -c postgres` returned 0 after every run.

The full JSON reports, with every list, and the terminal output are in [`oss_audit/`](oss_audit/). The same four replays run as live tests in `tests/test_audit.py::test_live_audit_*`.

```sh
python3 -I oss_schemas/load_schema.py documenso --exec .venv/bin/python -m pgcage.cli audit --json-out docs/oss_audit/documenso.json
python3 -I oss_schemas/load_schema.py calcom    --exec .venv/bin/python -m pgcage.cli audit --json-out docs/oss_audit/calcom.json
python3 -I oss_schemas/load_schema.py basejump  --exec .venv/bin/python -m pgcage.cli audit --role anon --role authenticated --json-out docs/oss_audit/basejump.json
python3 -I oss_schemas/load_schema.py supabase-starter --exec .venv/bin/python -m pgcage.cli audit --role anon --role authenticated --json-out docs/oss_audit/supabase-starter.json
```

The loader provides `PGHOST`, `PGPORT`, `PGUSER` and `PGDATABASE`, so the audit needed no DSN: it used the libpq environment fallback.

## Results at a glance

| | Documenso | Cal.com | Basejump | Supabase Stripe Starter |
| --- | ---: | ---: | ---: | ---: |
| Tables audited (schemas) | 58 (public) | 102 (public) | 7 (basejump 6, auth 1) | 6 (public 5, auth 1) |
| Views audited | 0 | 2 | 0 | 0 |
| **A1** tables without RLS (`HIGH write / WARN read / INFO unexposed`) | 58 (`0 / 0 / 58`) | 102 (`0 / 0 / 102`) | 1 (`0 / 0 / 1`, `auth.users`) | 1 (`0 / 0 / 1`, `auth.users`) |
| **A1** RLS on, 0 policies | 0 | 0 | 0 | **1** (`public.customers`) |
| **A1** unconditional policies (`write / select`) | 0 (`0 / 0`) | 0 (`0 / 0`) | 1 (`0 / 1`: `basejump.config`, `authenticated`) | **2** (`0 / 2`: `products`, `prices`; `PUBLIC`) |
| **A1** `security_invoker=false` views bypassing RLS / owner bypass | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| Policies | 0 | 0 | 13 | 5 |
| **A2** PUBLIC table writes | 0 | 0 | 0 | 0 |
| **A2** `anon`: `TRUNCATE` RLS bypass / `TRIGGER`·`MAINTAIN` capabilities | — | — | 0 / 0 | **5 tables** / **5 tables** |
| **A2** `authenticated`: `TRUNCATE` RLS bypass / `TRIGGER`·`MAINTAIN` capabilities | — | — | 0 / 0 | **5 tables** / **5 tables** |
| **A2** default ACLs granting to `anon` / `authenticated` | — | — | 11 / 11 | 12 / 12 |
| **A3** SECURITY DEFINER (non-extension) | 0 | 0 | 9 | 1 |
| **A3** missing `search_path` / missing trailing `pg_temp` | 0 / 0 | 0 / 0 | 0 / **9** | **1** (`handle_new_user()`) / 0 |
| **A3** untrusted writable schema in path | 0 | 0 | 0 | 0 |
| **A3** RPC-exposed SECURITY DEFINER (callable by audited roles) | 0 | 0 | **7** (`authenticated`) | 0 (trigger-only) |
| **A4** `ON DELETE CASCADE` FKs | 55 | 134 | 6 | 0 |
| **A4** user triggers (SECURITY DEFINER / INVOKER) | 0 | 7 (0 / 7) | 8 (2 / 6) | 1 (1 / 0) |
| Routines in snapshot (extension-owned) | 72 (68) | 9 (0) | 78 (47) | 2 (0) |
| Snapshot time (fresh cold cluster) | 113.8 ms | 176.6 ms | 71.2 ms | 105.4 ms |

`—` means not applicable: those schemas have no `anon` or `authenticated` role, so the audit covered `PUBLIC` only. Snapshot times above reflect cold fresh-cluster runs under `audit` mode (which inspects views, role-membership `SET ROLE` graphs, and per-role reach across all principals).

### Cross-check against the corpus inventory

These counts match the external pinned corpus inventory (`oss_schemas/INVENTORY.md`, not vendored in this repository; set `PGCAGE_OSS_SCHEMAS_DIR` to replay locally) exactly for the scope the inventory counts:

- Tables, RLS, policies: 58 / 102 / 6 / 5 tables, 0 / 0 / 13 / 5 policies.
- Cascade FKs: 55 / 134 / 6 / 0.
- User triggers: 0 / 7 / 8 / 1.
- SECURITY DEFINER routines: 0 / 0 / 9 / 1. Missing `search_path`: 0 / 0 / 0 / 1.

There are two scope differences, and both are explained:

1. **Schemas.** The audit covers every non-system schema. It therefore also reports the local `auth.users` table that the Supabase bootstrap creates, as "without RLS" (`INFO unexposed`) in Basejump and in the Supabase starter. The inventory counts `public` (and `basejump`) only.
2. **Cascades.** A4 also reports `ON UPDATE CASCADE` and `SET NULL` / `SET DEFAULT` actions. Prisma emits `ON UPDATE CASCADE` on almost every FK, so A4 lists 73 / 179 FKs with some cascading action in total for Documenso / Cal.com. The `ON DELETE CASCADE` subset is the inventory's 55 / 134.

## Findings by schema

### Documenso (e-signature, Prisma)

- **A1:** all 58 application tables have RLS disabled, including `public."Account"`, `public."ApiToken"` and `public."Passkey"`. Because `PUBLIC` has zero table grants, v0.7.0 classifies them as `INFO unexposed` (all 58 still enumerated): isolation rests entirely on the application connection, so a leaked app credential reads every tenant's documents.
- **A2:** clean for `PUBLIC`. There are no table, sequence or schema `CREATE` privileges, and no default ACLs. `public` is trusted: only `pg_database_owner` may create in it.
- **A3:** no SECURITY DEFINER routines. 68 of the 72 routines belong to `pg_trgm` / `pgcrypto` and are excluded from A3 by default.
- **A4:** 55 `ON DELETE CASCADE` FKs. One example is `public."Envelope"` → `public."Recipient"`: deleting an envelope removes its recipients. No triggers.

### Cal.com (scheduling, Prisma)

- **A1:** all 102 tables have RLS disabled (`INFO unexposed` for `PUBLIC`), including `public."Booking"`, `public."Credential"` and `public.users`. Its 2 views do not wrap RLS tables (`0 definer views`).
- **A2:** clean for `PUBLIC`, with no table privileges and no default ACLs.
- **A3:** no SECURITY DEFINER routines. The 9 PUBLIC-executable routines (booking denormalization helpers) are all invoker routines.
- **A4:** 134 `ON DELETE CASCADE` FKs and 7 invoker triggers. The triggers maintain booking denormalization and membership roles, for example `public."Booking"/booking_denorm_booking_insert_update_trigger` and `public."Membership"/membership_role_change_trigger`.

### Basejump (multi-tenant Supabase framework), `--role anon --role authenticated`

- **A1:** all 6 `basejump.*` tables enforce RLS, with 13 policies. One policy is unconditional `SELECT` by design: `basejump.config` "Basejump settings can be read by authenticated users" (`USING (true)` for `authenticated`, `0 write / 1 select`).
- **A2:**
  - `authenticated` can `SELECT` all 6 tables and write to 3 (`account_user`, `accounts`, `invitations`). All 3 are RLS-gated and none is truncatable.
  - `anon` reaches nothing.
  - Both roles inherit 11 default ACLs from the Supabase bootstrap, for tables and sequences created by `postgres` in `public`. 4 of them grant table writes.
- **A3:** **all 9 SECURITY DEFINER routines** pin a `search_path` without a trailing `pg_temp`, and **7 of the 9 are RPC-exposed** (non-trigger functions executable by `authenticated` with schema `USAGE`):
  - `search_path=public` (5 routines): `basejump.add_current_user_to_new_account()` (trigger), `basejump.get_accounts_with_role(...)`, `basejump.has_role_on_account(...)`, `basejump.run_new_user_setup()` (trigger), `public.update_account_user_role(...)`.
  - `search_path=public, basejump` (3 routines): `public.accept_invitation(text)`, `public.get_account_billing_status(uuid)`, `public.lookup_invitation(text)`.
  - `search_path=basejump` (1 routine): `public.get_account_members(uuid,integer,integer)`.

  PostgreSQL searches `pg_temp` first for relation and type names whenever the path does not list it. So any caller with `TEMP` on the database (PostgreSQL's default, granted to `PUBLIC`) can shadow an unqualified table or type these definers use. The fix is `SET search_path = public, pg_temp` (or `basejump, pg_temp`). No schema in these paths is writable by `PUBLIC`, `anon` or `authenticated`, so no routine gets the "untrusted writable schema" reason.
- **A4:** 6 `ON DELETE CASCADE` FKs and 8 triggers. 2 triggers call SECURITY DEFINER functions: the signup trigger `auth.users/on_auth_user_created` → `basejump.run_new_user_setup()`, and `basejump.accounts/basejump_add_current_user_to_new_account`. 6 are invoker timestamp / slug / tracking triggers.

### Supabase Stripe Starter (`nextjs-subscription-payments`), `--role anon --role authenticated`

- **A1:**
  - `public.customers` has **RLS enabled and zero policies**. That denies every row to non-owners, as upstream intends (`-- No policies as this is a private table that the user must not have access to.`). But see A2: `anon` can still `TRUNCATE` this "private" table.
  - `public.products` and `public.prices` have **unconditional `SELECT`** `"Allow public read-only access."` policies (`FOR SELECT USING (true)` for `PUBLIC`, `0 write / 2 select`).
- **A2:** `anon` **and** `authenticated` each hold **all eight table privileges on all five RLS tables**. v0.7.0 separates **`TRUNCATE`** (direct RLS bypass — row-level security never filters `TRUNCATE`) from **`TRIGGER` / `MAINTAIN`** (elevated DDL/maintenance capabilities). At the PostgreSQL role layer, any session or exposed RPC running as `anon` can `TRUNCATE public.subscriptions` regardless of row-level policies (whether an anonymous HTTP key reaches `TRUNCATE` depends on the exposed API/RPC surface). These grants come from the modeled Supabase default privileges, and A2 shows those too: 12 default ACLs per role, including table writes and function `EXECUTE`. Fix: `REVOKE TRUNCATE, TRIGGER, MAINTAIN ON ALL TABLES IN SCHEMA public FROM anon, authenticated` and the matching `ALTER DEFAULT PRIVILEGES`.
- **A3:** `public.handle_new_user()` is SECURITY DEFINER with **no `search_path` at all**. Because it is a trigger function (`RETURNS trigger`), v0.7.0 classifies it as `0 RPC-exposed` while still flagging its unsafe `search_path`. Fix: `ALTER FUNCTION public.handle_new_user() SET search_path = public, pg_temp`.
- **A4:** no cascades. There is 1 SECURITY DEFINER trigger: `auth.users/on_auth_user_created`.

## How to read the rules

| Rule | Reports | Why it matters |
| --- | --- | --- |
| A1_RLS_POSTURE | 3-tier exposure-weighted tables without RLS (`HIGH write` / `WARN read` / `INFO unexposed`, all enumerated), RLS-on tables with 0 policies, unconditional `USING (true)` / `USING (1=1)` / `WITH CHECK (true)` policies split by `write` vs `select`, `security_invoker=false` views (including nested views) bypassing RLS, and table-owner RLS bypass without `FORCE` | the row-level isolation actually in force, weighted by real principal reach |
| A2_GRANT_EXPOSURE | per principal: reach counts, `TRUNCATE` RLS bypass on RLS tables, `TRIGGER` / `MAINTAIN` elevated table capabilities, direct/unguarded writes, schema `CREATE`, default ACLs, `SUPERUSER` / `BYPASSRLS` / `CREATEROLE` / predefined privileged roles, and transitive `SET ROLE` escalations | what a database session or exposed RPC running as that role can do regardless of policies |
| A3_SECDEF_HYGIENE | non-extension SECURITY DEFINER routines whose path is missing, lacks an explicit trailing `pg_temp`, or names a schema someone else can `CREATE` in — plus non-trigger RPC-exposed definers callable by `PUBLIC` or audited roles | name-resolution hijacks and directly callable privileged entrypoints; classified by the same function as `pgcage check` H5 |
| A4_CASCADE_AND_TRIGGERS | cascading FKs, user triggers (definer vs invoker) | blast radius of deletes, and code that runs implicitly |

Extension-owned tables and routines are excluded unless `--include-extensions` is given. The audit never reads cage data, even when a database happens to contain tables named `pgcage.install_meta` or `pgcage.grants`.
