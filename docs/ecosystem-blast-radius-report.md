# AI Agent Blast-Radius Audit: 15 Real Open-Source PostgreSQL Startups

**Empirical study of 15 production open-source PostgreSQL schemas (322,405 combined GitHub stars, 718 tables)**, strictly replayed from unmodified upstream SQL migrations (`psql -v ON_ERROR_STOP=1`) on PostgreSQL 18.7 and audited live with `pgcage audit` (`xid_assigned = false`, strictly read-only).

Interactive explorer & live cascade proof: **https://aritsyg.github.io/pgcage/**

## Headline Findings

1. **13 of 15 startups (86.7%) ship with ZERO PostgreSQL Row-Level Security (`RLS`).** Across all 718 real tables, **707 (98.5%) have no RLS**. Every non-Supabase SaaS app enforces tenant isolation exclusively in application ORM middleware — meaning the instant an AI agent (Claude Code, Codex, MCP Postgres server, support bot) receives a direct DB credential, multi-tenant isolation drops to 0%.
2. **In 8 of 15 startups (53.3%), a single 1-row `DELETE` silently cascades across 20 to 84 downstream tables across 3 foreign-key hops.** In **Langfuse** (`38.5k★`), deleting 1 row from `public.organizations` transitively wipes **84 of 99 tables (84.8%)**. In **Cal.com** (`50.7k★`), deleting 1 row from `public.users` cascades across **63 of 102 tables (61.8%)**. In **Papermark** (`9.5k★`), deleting 1 row from `public."Team"` cascades across **63 of 78 tables (80.8%)**.
3. **Why every SQL-text proxy is structurally blind:** Gateways and MCP proxies inspect the SQL string (`DELETE FROM public.users WHERE id = 1`). They never execute against live foreign-key graphs, `ON DELETE CASCADE` chains, `ON DELETE SET NULL` mutations, or live row joins, so a 7-word `DELETE` looks like 1 table / 1 row until production is already gone.
4. **168 verified string/bytea PII and credential columns** (`refresh_token`, `access_token`, `secret`, `password`, `apiKey`, `email`, `ipAddress`, etc. — strictly excluding booleans, timestamps, and foreign keys) are exposed unmasked on direct agent reads.
5. **Zero-write audit latency:** Every live `pgcage audit` completed in **33.9–132.2 ms** with **`xid_assigned = false`** (zero transaction IDs allocated, zero schema modifications).

## Full 15-Startup Dataset (Pinned Upstream Commits)

| # | Startup | GitHub Stars | Pinned SHA | Tables | RLS Tables | `CASCADE` FKs | Worst 1-Row `DELETE` Root | Tables Wiped by 1-Row `DELETE` | Hops | PII/Secret Cols | `pgcage audit` |
|---:|---|---:|---|---:|---:|---:|---|---:|---:|---:|---:|
| 1 | [**Langfuse**](https://github.com/langfuse/langfuse) | 38,496 | [`7960405b5cce`](https://github.com/langfuse/langfuse/commit/7960405b5cce) | 99 | 0 | 141 | `public.organizations` | **84** (84.8%) | 3 | 19 | 90.8 ms |
| 2 | [**Cal.com**](https://github.com/calcom/cal.com) | 50,746 | [`ae027bb70e69`](https://github.com/calcom/cal.com/commit/ae027bb70e69) | 102 | 0 | 134 | `public.users` | **63** (61.8%) | 3 | 33 | 97.5 ms |
| 3 | [**Papermark**](https://github.com/mfts/papermark) | 9,530 | [`ed19717ec02a`](https://github.com/mfts/papermark/commit/ed19717ec02a) | 78 | 0 | 118 | `public.Team` | **63** (80.8%) | 3 | 17 | 84.2 ms |
| 4 | [**Trigger.dev**](https://github.com/triggerdotdev/trigger.dev) | 16,942 | [`4e62289041c2`](https://github.com/triggerdotdev/trigger.dev/commit/4e62289041c2) | 163 | 0 | 123 | `public.Organization` | **53** (32.5%) | 3 | 11 | 132.2 ms |
| 5 | [**Documenso**](https://github.com/documenso/documenso) | 16,063 | [`b5d70eefb197`](https://github.com/documenso/documenso/commit/b5d70eefb197) | 58 | 0 | 55 | `public.User` | **37** (63.8%) | 3 | 25 | 113.6 ms |
| 6 | [**Rallly**](https://github.com/lukevella/rallly) | 5,408 | [`307a6436215c`](https://github.com/lukevella/rallly/commit/307a6436215c) | 41 | 0 | 48 | `public.users` | **34** (82.9%) | 3 | 14 | 70.6 ms |
| 7 | [**OpenPanel**](https://github.com/openpanel-dev/openpanel) | 7,372 | [`a38958421c33`](https://github.com/openpanel-dev/openpanel/commit/a38958421c33) | 39 | 0 | 51 | `public.organizations` | **25** (64.1%) | 3 | 19 | 78.3 ms |
| 8 | [**Typebot**](https://github.com/baptisteArno/typebot.io) | 10,711 | [`545b2dfbd430`](https://github.com/baptisteArno/typebot.io/commit/545b2dfbd430) | 31 | 0 | 26 | `public.Workspace` | **20** (64.5%) | 3 | 10 | 69.9 ms |
| 9 | [**Hoppscotch**](https://github.com/hoppscotch/hoppscotch) | 81,089 | [`f690151d3f26`](https://github.com/hoppscotch/hoppscotch/commit/f690151d3f26) | 23 | 0 | 20 | `public.User` | **9** (39.1%) | 1 | 8 | 59.9 ms |
| 10 | [**listmonk**](https://github.com/knadh/listmonk) | 24,654 | [`185b0a6fd2a9`](https://github.com/knadh/listmonk/commit/185b0a6fd2a9) | 16 | 0 | 10 | `public.campaigns` | **4** (25.0%) | 1 | 4 | 67.7 ms |
| 11 | [**Basejump**](https://github.com/usebasejump/basejump) | 3,000 | [`7a1f95ccef74`](https://github.com/usebasejump/basejump/commit/7a1f95ccef74) | 6 | 6 | 5 | `basejump.accounts` | **4** (66.7%) | 1 | 1 | 37.9 ms |
| 12 | [**Umami**](https://github.com/umami-software/umami) | 40,726 | [`71b7be542490`](https://github.com/umami-software/umami/commit/71b7be542490) | 29 | 0 | 1 | `public.user` | **1** (3.4%) | 1 | 2 | 74.3 ms |
| 13 | [**Fider**](https://github.com/getfider/fider) | 4,676 | [`75df434c588a`](https://github.com/getfider/fider/commit/75df434c588a) | 23 | 0 | 1 | `public.tenants` | **1** (4.3%) | 1 | 5 | 52.9 ms |
| 14 | [**Supabase Stripe Starter**](https://github.com/vercel/nextjs-subscription-payments) | 7,000 | [`3aa0d956fb46`](https://github.com/vercel/nextjs-subscription-payments/commit/3aa0d956fb46) | 5 | 5 | 0 | — | 0 | 0 | 0 | 33.9 ms |
| 15 | [**River Queue**](https://github.com/riverqueue/river) | 5,992 | [`1f19003d1b65`](https://github.com/riverqueue/river/commit/1f19003d1b65) | 5 | 0 | 0 | — | 0 | 0 | 0 | 52.5 ms |

Raw machine-readable dataset: [`docs/ecosystem_data.json`](ecosystem_data.json).

## Live Real-App Proof: 1-Line `DELETE` on Unmodified 78-Table Papermark

To prove what happens when a real agent executes an innocent-looking write against a real production schema, we replayed **100% unmodified [Papermark](https://github.com/mfts/papermark)** (`9,530★`, commit [`ed19717ec02a`](https://github.com/mfts/papermark/commit/ed19717ec02a1ac79aecf5569159aa9d2d869312), `78` tables, `0` RLS) into PostgreSQL 18.7 and enrolled the complete **14-table closed FK subgraph** rooted at `public."View"` in `pgcage phantom` with **zero modifications to Papermark's schema**.

An agent attempts ONE seemingly harmless analytics cleanup statement:

```sql
DELETE FROM public."View" WHERE id = 'view_series_a_partner';
```

- **What a SQL-text proxy sees:** `1` table named (`public."View"`), `1` row deleted.
- **Step 1 — Direct `COMMIT` refused inside PostgreSQL:** Executing that statement on the phantom login and running `COMMIT` is physically rejected by PostgreSQL with **`SQLSTATE 25P99 (PHANTOM_UNCOMMITTABLE)`**. **`0` rows mutated.**
- **Step 2 — DB-evaluated multi-table diff with in-DB PII masking:** Staging the exact 1-line SQL in `pgcage phantom` surfaces **14 row mutations across 10 real Papermark tables** inside the Review UI:
  - **12 cascaded `DELETE`s across 2 hops:** `View` (1), signed legal NDA `AgreementResponse` (1), investor Q&A `Chat` (1), **Hop-2 investor diligence `ChatMessage` (4)**, `CustomFieldResponse` (1), `FeedbackResponse` (1), `Reaction` (2), `ConversationView` (1).
  - **2 silent `ON DELETE SET NULL` `UPDATE`s:** `Conversation.initialViewId -> NULL` (1), `Message.viewId -> NULL` (1).
  - **0 PII leaks:** Investor email `elena.partner@benchmark-vc.com` is masked inside PostgreSQL to `e***@benchmark-vc.com` before the diff ever leaves the database.
- **Step 3 — Atomic Apply & 1-Click Undo:** Approving applies all 14 mutations atomically (leaving the control viewer untouched). Clicking **1-Click Undo** atomically restores **all 12 deleted rows in FK topological order AND both `ON DELETE SET NULL` foreign-key pointers** across all 10 tables (`counts_after_undo == counts_before` and `initialViewId`/`viewId` restored).

![pgcage phantom catching a 10-table cascade on unmodified 78-table Papermark](assets/papermark_1_cascade_diff.png)

## Methodology & Honest Limitations

- **Strict Replay Only:** Every startup in the 15-app table replayed 100% of its unmodified upstream SQL migrations with `psql -v ON_ERROR_STOP=1` on stock PostgreSQL 18.7 (`pgcrypto`, `uuid-ossp`, `citext`, `pg_trgm`, `btree_gin`, `btree_gist`). Repos requiring external C extensions not bundled in stock Postgres (e.g., `pgvector`, `pg_cron`) or app-level migration runners were excluded rather than patched.
- **Transitive Cascade Reach:** Computed via BFS over `pg_constraint` (`contype = 'f'` and `confdeltype = 'c'`, i.e., `ON DELETE CASCADE`) excluding self-loops. Reach counts distinct downstream tables reachable from deleting 1 row in the root table, assuming linked child rows exist for that tenant/user.
- **Type-Aware PII/Secret Column Count:** Restricted strictly to string/binary columns (`text`, `character varying`, `character`, `bytea`, `citext`) matching credential/PII identifiers (`email`, `password`, `secret`, `access_token`, `refresh_token`, `api_key`, `phone`, `ip_address`, etc.) and explicitly excluding boolean flags, timestamps, counts, and foreign-key IDs.
- **Zero-Write Verification:** Every `pgcage audit` call ran inside `BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY` and asserted `pg_current_xact_id_if_assigned() IS NULL` (`xid_assigned = false`).
- **Independent Cryptographic & Fault-Injection Verification:** See the live 12-case Calibrated Cage Trial (`6/6` planted faults caught, `6/6` controls passed, `0` false flags) verified on GitHub Actions PostgreSQL 17: [Workflow Run #48739834534](https://github.com/aritsyg/pgcage/actions/runs/48739834534) and [`bench/TRIAL_REPORT.md`](../bench/TRIAL_REPORT.md).

## Audit Your Own Staging Postgres in 10 Seconds (Zero Writes)

```bash
PGCAGE_TRY_DSN="postgresql://readonly_user:pass@staging-host:5432/appdb" \
  uvx --from git+https://github.com/aritsyg/pgcage.git pgcage try
```
