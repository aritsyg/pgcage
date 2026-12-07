# Schema Migrations & CI Sync (`pgcage phantom sync`)

When your application runs routine DDL migrations (`ALTER TABLE ... ADD COLUMN`, `DROP COLUMN`, `RENAME COLUMN`, `ALTER COLUMN TYPE`, partition attachment, or index/constraint updates) against tables enrolled in `pgcage [phantom]`, the compiled phantom capture triggers, row-image serializers, replay helpers, and least-privilege column grants must stay in sync with the live PostgreSQL catalog.

`pgcage phantom sync` inspects enrolled `[phantom]` tables against `pgcage.phantom_tables` and `pg_catalog`, emits a structured drift report plus a deterministic single-transaction SQL update plan, and safely applies updates inside a single `READ COMMITTED` transaction protected by `pgcage.coord_lock`.

---

## Exit Code Contract (`--ci`)

| Exit code | Status | Meaning |
| --- | --- | --- |
| `0` | `in_sync` (or `synced`) | Enrolled `[phantom]` tables match compiled definitions (or `--apply` succeeded cleanly). |
| `1` | `drifted` | Safe catalog drift detected (added/dropped/renamed/retyped columns, metadata/partition updates, or PK changes matching your updated spec). Run `pgcage phantom sync --apply`. |
| `2` | `invalid` / `error` | Blocking schema invariant violation (unsupported column type such as `tsvector`, `point`, `regclass`, or custom I/O, missing/deferrable PK, PK mismatch with spec, dropped enrolled table) or connection/spec error. `--apply` refuses to mutate the database. |

---

## Quick Usage

```bash
# 1. Inspect drift in CI (read-only; exits 0 in-sync, 1 drifted, 2 invalid/error)
pgcage phantom sync \
  --dsn "$DATABASE_URL" \
  --spec pgcage.toml \
  --ci \
  --json

# 2. Emit the deterministic transactional SQL plan to disk for review / GitOps
pgcage phantom sync \
  --dsn "$DATABASE_URL" \
  --spec pgcage.toml \
  --sql-out migrations/pgcage_phantom_sync.sql

# 3. Apply the update atomically inside a single transaction
pgcage phantom sync \
  --dsn "$DATABASE_URL" \
  --spec pgcage.toml \
  --apply

# Quickstart users can pass --state-dir instead of --spec:
pgcage phantom sync \
  --dsn "$DATABASE_URL" \
  --state-dir .pgcage \
  --apply
```

If neither `--spec` nor `--state-dir` is passed, `pgcage phantom sync` reads the active canonical spec from `pgcage.spec_revisions` automatically.

---

## What `pgcage phantom sync` Detects & Updates

| Migration Event | Detected Kind | Auto-Synced by `--apply`? |
| --- | --- | --- |
| `ALTER TABLE ... ADD COLUMN` (supported type) | `column_added` | Yes — updates capture triggers, preview/propose/draft/undo routines, replay helpers, `col_meta`, and least-privilege column `GRANT`s. |
| `ALTER TABLE ... DROP COLUMN` (non-pinned) | `column_dropped` | Yes — removes column from capture/replay SQL and grants. (Blocking if still referenced by `pk`, `masks`, `tenant_column`, `writable`, or `volatile` in spec.) |
| `ALTER TABLE ... RENAME COLUMN` | `column_renamed` | Yes (detected via `pg_attribute.attnum`) — updates column references unless pinned by name in spec. |
| `ALTER TABLE ... ALTER COLUMN ... TYPE` (supported type) | `column_retyped` | Yes — recompiles casts, `typoutput`/`typinput`, and `col_meta`. |
| `ALTER TABLE ... ADD COLUMN ... tsvector` / `point` / custom I/O / extension type | `unsupported_column_type` | **No (exit 2)** — fails closed with exact column and type diagnostics. |
| `ALTER TABLE` PRIMARY KEY change | `pk_changed` / `pk_missing` | **Blocking (exit 2)** until `[phantom.tables.<key>].pk` in `pgcage.toml` is updated to match; once spec matches live PK, `--apply` syncs cleanly. |
| Partition attach/detach or deferrable constraint changes | `partitions_changed` / `compiled_drift` | Yes — refreshes `monitored_relids`, `leaf_relids`, leaf revokes, and `_ph_check_deferred_*`. |

> **Note on in-flight drafts:** Any unapplied phantom drafts created *before* an `ALTER TABLE` migration remain fail-closed: `_ph_lock_<tkey>` verifies each row's live HMAC image against the newly synced schema and refuses stale drafts with `PHANTOM_DRIFT` (`P0422`). New drafts, approvals, and atomic undos immediately include the migrated columns.

---

## Drop-in Alembic Integration

### 1. Post-Migration `env.py` Hook (Local / CD Auto-Sync)

Add a lightweight hook in `alembic/env.py` so `alembic upgrade head` automatically checks or syncs `pgcage [phantom]` after committing schema migrations:

```python
# alembic/env.py
import os
import subprocess
from alembic import context


def _sync_pgcage_phantom(database_url: str) -> None:
    mode = os.environ.get("PGCAGE_SYNC_MODE", "ci").strip().lower()
    if mode == "off":
        return
    spec_path = os.environ.get("PGCAGE_SPEC", "pgcage.toml")
    cmd = ["pgcage", "phantom", "sync", "--dsn", database_url, "--spec", spec_path]
    if mode == "apply":
        cmd.append("--apply")
    else:
        cmd.append("--ci")
    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"pgcage phantom sync exited with code {proc.returncode} "
            "(run `pgcage phantom sync --dsn ... --spec pgcage.toml --apply` or fix blocking schema drift)"
        )


def run_migrations_online() -> None:
    # ... existing Alembic engine / connection setup ...
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    # Run AFTER Alembic commits its DDL transaction:
    _sync_pgcage_phantom(str(connectable.url.render_as_string(hide_password=False)))
```

### 2. Alembic CI Workflow (GitHub Actions)

Verify migrations against an ephemeral Postgres 17/18 database on every PR, and sync during deployment:

```yaml
# .github/workflows/alembic-pgcage-sync.yml
name: Alembic + pgcage phantom sync
on: [pull_request]

jobs:
  verify-migrations:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:18
        env:
          POSTGRES_PASSWORD: ci_password
          POSTGRES_DB: app_ci
        ports: ["5432:5432"]
        options: >-
          --health-cmd pg_isready
          --health-interval 5s
          --health-timeout 5s
          --health-retries 10
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - run: uv sync --frozen
      - name: Run Alembic migrations
        env:
          DATABASE_URL: postgresql://postgres:ci_password@127.0.0.1:5432/app_ci
          PGCAGE_SYNC_MODE: off
        run: uv run alembic upgrade head
      - name: Check pgcage phantom drift (fails on exit 1 drift or exit 2 invalid type)
        env:
          PGCAGE_ADMIN_DSN: postgresql://postgres:ci_password@127.0.0.1:5432/app_ci
        run: |
          # In PR CI: detect whether migrations introduced drift or unsupported column types.
          # Exit 0 = clean, Exit 1 = needs `pgcage phantom sync --apply`, Exit 2 = blocking schema error.
          set +e
          uv run pgcage phantom sync --spec pgcage.toml --ci --json > phantom-sync-report.json
          rc=$?
          set -e
          cat phantom-sync-report.json
          if [ "$rc" -eq 2 ]; then
            echo "::error::Migration violates pgcage phantom schema invariants (exit 2)."
            exit 2
          fi
          if [ "$rc" -eq 1 ]; then
            echo "Safe drift detected; verifying transactional --apply succeeds cleanly..."
            uv run pgcage phantom sync --spec pgcage.toml --apply
            uv run pgcage phantom sync --spec pgcage.toml --ci
          fi
```

---

## Drop-in Prisma Integration

### 1. `package.json` Migration Scripts

Pair `prisma migrate deploy` (or `prisma migrate dev`) directly with `pgcage phantom sync`:

```json
{
  "scripts": {
    "db:migrate": "prisma migrate deploy && pgcage phantom sync --dsn \"$DATABASE_URL\" --spec pgcage.toml --apply",
    "db:migrate:check": "pgcage phantom sync --dsn \"$DATABASE_URL\" --spec pgcage.toml --ci",
    "db:migrate:plan": "pgcage phantom sync --dsn \"$DATABASE_URL\" --spec pgcage.toml --sql-out prisma/pgcage_phantom_sync.sql"
  }
}
```

### 2. Prisma CI Gate (GitHub Actions)

```yaml
# .github/workflows/prisma-pgcage-sync.yml
name: Prisma + pgcage phantom sync
on: [pull_request]

jobs:
  prisma-sync-check:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:18
        env:
          POSTGRES_PASSWORD: ci_password
          POSTGRES_DB: app_ci
        ports: ["5432:5432"]
        options: >-
          --health-cmd pg_isready
          --health-interval 5s
          --health-timeout 5s
          --health-retries 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - run: npm ci
      - run: pipx install pgcage
      - name: Deploy Prisma migrations & verify pgcage phantom sync
        env:
          DATABASE_URL: postgresql://postgres:ci_password@127.0.0.1:5432/app_ci
        run: |
          npx prisma migrate deploy
          # Fails immediately (exit 2) on unsupported column types or unapproved PK changes;
          # verifies safe DDL migrations sync cleanly and re-checks with --ci (exit 0):
          set +e
          pgcage phantom sync --dsn "$DATABASE_URL" --spec pgcage.toml --ci
          rc=$?
          set -e
          if [ "$rc" -eq 2 ]; then
            exit 2
          elif [ "$rc" -eq 1 ]; then
            pgcage phantom sync --dsn "$DATABASE_URL" --spec pgcage.toml --apply
            pgcage phantom sync --dsn "$DATABASE_URL" --spec pgcage.toml --ci
          fi
```

---

## Production Deploy Sequence

1. **Before deploy (CI / staging):** Run `pgcage phantom sync --dsn "$STAGING_ADMIN_DSN" --spec pgcage.toml --ci` after staging migrations. Confirm exit `0` (no drift) or exit `1` (applyable drift — never exit `2`).
2. **During deploy (CD):** Immediately after `alembic upgrade head` or `npx prisma migrate deploy`, run:
   ```bash
   pgcage phantom sync --dsn "$PROD_ADMIN_DSN" --spec pgcage.toml --apply
   ```
3. **Post-deploy verification:** Confirm exit `0` from `pgcage phantom sync --dsn "$PROD_ADMIN_DSN" --spec pgcage.toml --ci` and re-capture your attestation lock if using `pgcage check --lock`.
