# Managed Cloud PostgreSQL Compatibility & PyPI Release Guide

`pgcage` compiles directly into standard PostgreSQL SQL with **zero extensions**, **zero custom SQL crypto**, and **zero database proxies**. Cloud-safe mode (`topology = "cloud"`, the default for `pgcage phantom up`) never requires PostgreSQL `SUPERUSER` or `BYPASSRLS` — only standard `CREATEROLE` (or pre-provisioned roles via `--external-roles`).

---

## Running `pgcage cloud-smoke`

Use `pgcage cloud-smoke` to verify any managed or self-hosted PostgreSQL 17+ endpoint end-to-end without touching user tables:

```bash
# Prefer passing the admin/CREATEROLE DSN via environment variable (avoids ps / shell history)
PGCAGE_ADMIN_DSN="postgresql://<user>:<pass>@<direct-host>:5432/<db>?sslmode=require" \
  uv run pgcage cloud-smoke

# Emit structured JSON on stdout and save a paste-ready Markdown compatibility report
PGCAGE_ADMIN_DSN="..." uv run pgcage cloud-smoke \
  --json \
  --json-out cloud-smoke.json \
  --markdown-out cloud-smoke.md

# Optional flags:
#   --prefix <name>   override the disposable cage role prefix (default: smk<6hex>)
#   --keep-on-fail    preserve disposable schema/roles if a step fails (for debugging)
```

### What `pgcage cloud-smoke` verifies

1. **Read-only Preflight Posture Probe:** Detects provider control-plane markers (AWS Aurora `aurora_version()`, AWS RDS `rds_superuser`, Neon `neon_superuser`, Supabase `supabase_admin`/`authenticator`, GCP Cloud SQL/AlloyDB, Azure Flexible Server, or self-hosted), `pg_control_system()` accessibility, `CREATEROLE`/`rolsuper`/`rolbypassrls`, `wal_level`, PG major version, and runs a pooler + session-mode persistence probe. Refuses cleanly before mutating anything if a `pgcage` schema already exists or the connection is a transaction-mode pooler.
2. **Disposable Schema (`pgcage_smoke_<rand>`):** Creates a throwaway schema and 2-row `smoke_accounts` table (never touches any existing user schema or table).
3. **Full Stage 1 → Stage 2 → Stage 3 Lifecycle:**
   - **Stage 1:** `pgcage try` (`xid_assigned = false`, `read_only = true`).
   - **Stage 2:** `phantom up` (`topology = "cloud"` + `check_manifest_v7`), zero-lock `phantom_draft` (0 lingering write locks, automatic email PII masking), intentional raw `COMMIT` refusal (`SQLSTATE 25P99`), `propose`, `approve` + atomic worker `apply`, and drift-safe atomic `undo`.
   - **Stage 3:** `phantom promote` verified through `load_spec()` and `compile_spec()`.
4. **Teardown & Zero-Leftover Proof:** Runs `phantom down --uninstall`, drops `pgcage_smoke_<rand> CASCADE`, and asserts `0` leftover `<prefix>_%` roles and `0` leftover `pgcage*` schemas (unless `--keep-on-fail` is set on failure).

---

## Compatibility Matrix

| Environment | Status | Required Endpoint / Role Posture | Notes |
| --- | --- | --- | --- |
| **Self-hosted PostgreSQL 18.7 / 17.x** | **Verified (Live & CI)** | `CREATEROLE` or superuser; direct connection | Full Stage 1–3, WAL oracle, PgBouncer 1.26 conformance |
| **Non-superuser `CREATEROLE` Cloud Emulation (PG 18.7)** | **Verified (Live Test)** | `NOSUPERUSER`, `CREATEROLE`, `NOBYPASSRLS`, `NOREPLICATION` + `rds_superuser` / `neon_superuser` marker | Verified in `tests/test_cloud_smoke.py` (`10 / 10` checks PASS, `0` leftovers) |
| **AWS RDS PostgreSQL (17+)** | **Community-verifiable** | Master user (`rds_superuser`, `CREATEROLE`); direct endpoint (not RDS Proxy for `phantom_draft`) | Run `pgcage cloud-smoke --markdown-out rds.md` and open a PR with the output |
| **AWS Aurora PostgreSQL (17+)** | **Community-verifiable** | Master user (`rds_superuser`, `CREATEROLE`); writer endpoint | Run `pgcage cloud-smoke --markdown-out aurora.md` |
| **Neon (PG 17+)** | **Community-verifiable** | Branch owner (`neon_superuser`, `CREATEROLE`); **direct** endpoint (not `-pooler` for `phantom_draft`) | Stage 1 `try` and Stage 3 `pgcage.toml` also work via pooled endpoints |
| **Supabase (PG 17+)** | **Community-verifiable** | `postgres` (`CREATEROLE`); **direct** or **session-mode** Supavisor port (`5432`), not transaction port (`6543`) | Run `pgcage cloud-smoke --markdown-out supabase.md` |
| **GCP Cloud SQL / Azure Flexible Server (PG 17+)** | **Community-verifiable** | `cloudsqlsuperuser` / `azure_pg_admin` (`CREATEROLE`); direct endpoint | Run `pgcage cloud-smoke --markdown-out report.md` |

### Reference Live Output — PG 18.7 Non-Superuser `CREATEROLE` Cloud Emulation

Measured live via `tests/test_cloud_smoke.py` (`rolsuper=False`, `rolcreaterole=True`, `rolbypassrls=False`, `rds_superuser` member, existing user table untouched):

| Stage | Check | Status | Latency (ms) | Notes |
| --- | --- | --- | ---: | --- |
| Preflight | Provider and control-plane posture | **PASS** | 8.1 | `provider=aws-rds`, `pg=18`, `mode=createrole`, `wal_level=logical`, `pg_control_system=ok`, `session_mode=ok` |
| Setup | Disposable schema and seed rows | **PASS** | 11.4 | created `pgcage_smoke_<rand>.smoke_accounts` (2 rows) |
| Stage 1 | Read-only `try` X-ray (`xid_assigned=false`) | **PASS** | 65.1 | `xid_assigned=false`, `read_only=true`, `tables_bound=1` |
| Stage 2 | `phantom up` (cloud topology + lock/check) | **PASS** | 713.3 | `topology=cloud`, `manifest=PASS` |
| Stage 2 | Zero-lock `phantom_draft` + `COMMIT` refusal (`25P99`) | **PASS** | 53.2 | `0` write locks held, email PII masked, `COMMIT` refused with `SQLSTATE 25P99` |
| Stage 2 | `propose` signed draft envelope | **PASS** | 21.6 | `status=AWAITING_APPROVAL` |
| Stage 2 | `approve` + atomic worker `apply` | **PASS** | 69.3 | `status=EXECUTED`, `credit_cents` `10000 → 12500` |
| Stage 2 | Drift-safe atomic `undo` | **PASS** | 77.9 | `status=EXECUTED`, `credit_cents` `12500 → 10000` |
| Stage 3 | `phantom promote` (`load_spec` + compile verified) | **PASS** | 16.6 | `verb=smoke_credit_account`, `delta=2500` |
| Cleanup | `phantom down --uninstall` + zero leftovers | **PASS** | 64.4 | `0` leftover roles, `0` leftover schemas |

---

## PyPI Trusted Publishing Release Flow

`.github/workflows/release.yml` publishes `pgcage` to PyPI using **OIDC Trusted Publishing** (`id-token: write`, `pypa/gh-action-pypi-publish@release/v1`) with **zero static PyPI API tokens**.

### One-Time Repository Setup

1. On **PyPI** (`https://pypi.org/manage/account/publishing/`), add a pending/project Trusted Publisher:
   - **PyPI Project Name:** `pgcage`
   - **Owner:** `aritsyg`
   - **Repository name:** `pgcage`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi`
2. On **GitHub** (`Settings → Environments`), create an environment named `pypi` (optionally restrict deployment branches/tags to `v*.*.*`).

### Cutting a Release

1. Update `__version__` in [src/pgcage/__init__.py](../src/pgcage/__init__.py) (the single source of truth read by Hatchling).
2. Run local verification:
   ```bash
   uv run --locked ruff check src tests examples/ci
   uv run --locked pytest -q -m "not needs_pg" \
     --ignore=tests/test_s3_bijection_and_chaos.py \
     --ignore=tests/test_v06_failover.py \
     --ignore=tests/test_v06_verify.py
   uv build --out-dir /tmp/pgcage-dist
   ```
3. Commit to `main`, create a signed version tag matching `__version__`, and push:
   ```bash
   git tag -s "v0.7.0" -m "Release v0.7.0"
   git push origin "v0.7.0"
   ```
4. `.github/workflows/release.yml` automatically runs `build-and-verify` (tag/version match, `ruff`, offline `pytest`, `uv build`, wheel/sdist metadata checks, clean venv wheel smoke) and then publishes from the isolated `publish` job via OIDC.
