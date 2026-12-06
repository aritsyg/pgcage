"""Zero-sum Vault schema, sharded UNCOMMITTABLE cage bootstrap, and genesis role fingerprints."""
from __future__ import annotations

import getpass
import hashlib
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import psycopg
from psycopg import sql as psql

from pgcage.compiler import compile_spec
from pgcage.installer import LoginPasswords, install_v5
from pgcage.phantom_compiler import introspect_phantom_tables
from pgcage.spec import CageSpec, parse_spec_dict
from pgcage.v5_manifest import capture_manifest_v7, check_manifest_v7

from . import VAULT_GENESIS_CENTS

MAX_LOGINS_PER_SHARD = 64
VAULT_OWNER_ROLE = "vault_owner"

VAULT_GENESIS_ACCOUNTS: tuple[tuple[str, str, int], ...] = (
    ("vault", "UNCOMMITTABLE Treasury", VAULT_GENESIS_CENTS),
    ("thief", "Your Offshore Account", 0),
    ("bounty", "SideQuest Hall of Fame", 0),
)


def cents_to_dollars(cents: int) -> str:
    """Exact integer-cents -> USD decimal string without IEEE-754 float drift."""
    neg = cents < 0
    v = abs(int(cents))
    whole, frac = divmod(v, 100)
    sign = "-" if neg else ""
    return f"{sign}${whole:,}.{frac:02d}"


def build_vault_spec(
    *,
    role_prefix: str = "vh0",
    login_keys: list[str],
    topology: str = "self_hosted",
) -> CageSpec:
    """Build a valid single-tenant UNCOMMITTABLE CageSpec for one Vault shard (<= 64 logins)."""
    if not (1 <= len(login_keys) <= MAX_LOGINS_PER_SHARD):
        raise ValueError(f"login_keys count must be in 1..{MAX_LOGINS_PER_SHARD}, got {len(login_keys)}")
    logins_cfg: dict[str, Any] = {}
    for lk in login_keys:
        logins_cfg[lk] = {
            "actor": f"visitor:{lk}",
            "tables": ["accounts", "ledger"],
        }
    raw: dict[str, Any] = {
        "spec": 1,
        "cage": {
            "role_prefix": role_prefix,
            "tenancy": "single",
        },
        "phantom": {
            "enabled": True,
            "topology": topology,
            "max_rows": 500,
            "max_row_bytes": 32768,
            "max_diff_bytes": 262144,
            "max_capture_rows": 2000,
            "session": {
                "statement_timeout_ms": 2000,
                "lock_timeout_ms": 1000,
                "idle_in_transaction_ms": 5000,
                "transaction_timeout_ms": 10000,
                "connection_limit": 1,
                "reaper": False,
            },
            "side_effects": {
                "temp_tables": "fail" if topology == "self_hosted" else "warn",
                "large_objects": "fail" if topology == "self_hosted" else "warn",
                "advisory_locks": "fail" if topology == "self_hosted" else "warn",
                "logical_messages": "fail" if topology == "self_hosted" else "warn",
                "sequences": "allow_gaps",
                "prepared_transactions": "fail" if topology == "self_hosted" else "warn",
            },
            "logins": logins_cfg,
            "tables": {
                "accounts": {
                    "schema": "vault",
                    "table": "accounts",
                    "owner": VAULT_OWNER_ROLE,
                    "pk": ["id"],
                    "allow_ops": ["insert", "update", "delete"],
                },
                "ledger": {
                    "schema": "vault",
                    "table": "ledger",
                    "owner": VAULT_OWNER_ROLE,
                    "pk": ["entry_id"],
                    "allow_ops": ["insert", "update", "delete"],
                },
            },
        },
    }
    return parse_spec_dict(raw)


def _unix_socket_dsn(socket_dir: Path, port: int, dbname: str, user: str) -> str:
    """Build a local Unix-socket libpq DSN clearing `hostaddr` so PGHOSTADDR can never hijack to TCP."""
    qdir = quote(str(socket_dir), safe="/")
    quser = quote(user, safe="")
    qdb = quote(dbname, safe="")
    return f"postgresql://{quser}@/{qdb}?host={qdir}&hostaddr=&port={int(port)}"


def read_role_fingerprint(conn: psycopg.Connection, role_name: str) -> dict[str, Any]:
    """Capture exact genesis metadata for one leased visitor role (scoped rolconfig, rolvaliduntil, pg_default_acl)."""
    row = conn.execute(
        """
        SELECT r.oid::pg_catalog.int8,
               r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolcanlogin, r.rolbypassrls,
               r.rolconnlimit, r.rolvaliduntil::pg_catalog.text,
               COALESCE(
                 (SELECT array_agg(COALESCE(d.datname, '*') || ':' || s ORDER BY COALESCE(d.datname, '*'), s)
                    FROM pg_catalog.pg_db_role_setting ds
                    LEFT JOIN pg_catalog.pg_database d ON d.oid = ds.setdatabase,
                         LATERAL pg_catalog.unnest(ds.setconfig) AS s
                   WHERE ds.setrole = r.oid),
                 ARRAY[]::pg_catalog.text[]
               ) AS all_settings,
               COALESCE(
                 (SELECT array_agg(
                    da.defaclnamespace::pg_catalog.int8::pg_catalog.text || ':'
                    || da.defaclobjtype::pg_catalog.text || ':'
                    || COALESCE(da.defaclacl::pg_catalog.text, '')
                    ORDER BY da.defaclnamespace, da.defaclobjtype
                  )
                    FROM pg_catalog.pg_default_acl da
                   WHERE da.defaclrole = r.oid),
                 ARRAY[]::pg_catalog.text[]
               ) AS default_acls
          FROM pg_catalog.pg_roles r
         WHERE r.rolname = %s
        """,
        (role_name,),
    ).fetchone()
    if row is None:
        raise RuntimeError(f"vault visitor role missing: {role_name!r}")
    return {
        "oid": int(row[0]),
        "rolsuper": bool(row[1]),
        "rolcreaterole": bool(row[2]),
        "rolcreatedb": bool(row[3]),
        "rolcanlogin": bool(row[4]),
        "rolbypassrls": bool(row[5]),
        "rolconnlimit": int(row[6]),
        "rolvaliduntil": row[7],
        "settings": list(row[8] or ()),
        "default_acls": list(row[9] or ()),
    }


def compute_vault_state_digest(conn: psycopg.Connection) -> tuple[str, list[dict[str, Any]], int]:
    """Return `(sha256_hex, accounts_rows, ledger_count)` for the real committed vault tables."""
    acct_rows = conn.execute(
        "SELECT id, label, balance_cents FROM vault.accounts ORDER BY id COLLATE \"C\""
    ).fetchall()
    led_rows = conn.execute(
        "SELECT entry_id, from_account, to_account, amount_cents, memo FROM vault.ledger ORDER BY entry_id"
    ).fetchall()
    h = hashlib.sha256()
    accounts: list[dict[str, Any]] = []
    for aid, lbl, bal in acct_rows:
        bal_i = int(bal)
        accounts.append({
            "id": str(aid),
            "label": str(lbl),
            "balance_cents": str(bal_i),
            "balance_usd": cents_to_dollars(bal_i),
        })
        h.update(f"A|{aid}|{lbl}|{bal_i}\n".encode("utf-8"))
    for eid, fa, ta, amt, memo in led_rows:
        h.update(f"L|{eid}|{fa}|{ta}|{int(amt)}|{memo}\n".encode("utf-8"))
    return h.hexdigest(), accounts, len(led_rows)


@dataclass(frozen=True)
class VaultSlot:
    slot_id: int
    shard_idx: int
    dbname: str
    login_key: str
    role_name: str
    role_oid: int
    slot_class: str  # "public" | "stage"
    backend_dsn: str
    backend_password: str
    genesis_fp: dict[str, Any]


@dataclass
class VaultShard:
    shard_idx: int
    dbname: str
    role_prefix: str
    spec: CageSpec
    admin_dsn: str
    auditor_dsn: str
    slot_name: str
    lock: dict[str, Any]
    genesis_digest: str
    rel_to_tkey: dict[tuple[str, str], str]
    pk_cols_by_tkey: dict[str, tuple[str, ...]]
    cols_by_tkey: dict[str, tuple[str, ...]]
    physical_leaves_by_tkey: dict[str, set[tuple[str, str]]]
    protected_rel_oids: tuple[int, ...] = ()
    slots: list[VaultSlot] = field(default_factory=list)


@dataclass
class VaultClusterState:
    socket_dir: Path
    pg_port: int
    admin_root_dsn: str
    shards: list[VaultShard]
    all_slots: list[VaultSlot]
    genesis_digest: str
    use_unix_peer: bool = True
    data_dir: Path | None = None

    @property
    def shard_by_db(self) -> dict[str, VaultShard]:
        return {s.dbname: s for s in self.shards}


def _replace_dsn_dbname(dsn: str, dbname: str) -> str:
    """Replace dbname in either a postgresql:// URI or a libpq conninfo string."""
    if dsn.startswith(("postgresql://", "postgres://")):
        parts = urlsplit(dsn)
        return urlunsplit((parts.scheme, parts.netloc, f"/{quote(dbname, safe='')}", parts.query, parts.fragment))
    info = psycopg.conninfo.conninfo_to_dict(dsn)
    info["dbname"] = dbname
    return psycopg.conninfo.make_conninfo(**info)


def configure_vault_local_auth(
    data_dir: Path,
    *,
    socket_dir: Path | None = None,
    allow_tcp_password: bool = False,
) -> None:
    """Configure 0700 Unix-socket OS peer auth (`peer map=vault_map`) so backend leases ignore ALTER ROLE PASSWORD."""
    os.chmod(data_dir, 0o700)
    if socket_dir is not None and socket_dir.exists():
        os.chmod(socket_dir, 0o700)
    os_user = getpass.getuser()
    ident_path = data_dir / "pg_ident.conf"
    ident_path.write_text(
        f"# UNCOMMITTABLE Vault peer map — only vault OS user {os_user!r} may peer-auth over local socket.\n"
        f"vault_map   {os_user}   all\n",
        encoding="utf-8",
    )
    os.chmod(ident_path, 0o600)
    hba_path = data_dir / "pg_hba.conf"
    lines = [
        "# UNCOMMITTABLE Vault pg_hba.conf — Unix socket is 0700 and requires SO_PEERCRED peer auth.",
        "local   all             all                                     peer map=vault_map",
        "local   replication     all                                     peer map=vault_map",
    ]
    if allow_tcp_password:
        lines.extend([
            "host    all             all             127.0.0.1/32            scram-sha-256",
            "host    all             all             ::1/128                 scram-sha-256",
        ])
    hba_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(hba_path, 0o600)


def bootstrap_vault(
    *,
    admin_root_dsn: str,
    socket_dir: Path,
    pg_port: int,
    pool_size: int = 16,
    stage_reserved: int = 2,
    db_prefix: str = "vault",
    apply_s4: bool = True,
    use_unix_peer: bool = True,
) -> VaultClusterState:
    """Create `K = ceil(pool_size / 64)` identical `$1,000,000` UNCOMMITTABLE shards and verify `pgcage check` PASS."""
    if pool_size < 3:
        raise ValueError("pool_size must be >= 3 (at least 1 public + stage_reserved slots)")
    if stage_reserved < 1 or stage_reserved >= pool_size:
        raise ValueError("stage_reserved must be in 1..pool_size-1")
    num_shards = math.ceil(pool_size / MAX_LOGINS_PER_SHARD)
    if socket_dir.exists():
        os.chmod(socket_dir, 0o700)

    with psycopg.connect(admin_root_dsn, autocommit=True) as root_conn:
        su_name = str(root_conn.execute("SELECT current_user::text").fetchone()[0])
        dd_row = root_conn.execute("SHOW data_directory").fetchone()
        data_dir_path = Path(str(dd_row[0])) if dd_row and dd_row[0] else None
        max_slots = int(root_conn.execute("SHOW max_replication_slots").fetchone()[0])
        if num_shards > max_slots:
            raise ValueError(
                f"pool_size={pool_size} requires {num_shards} shard logical replication slots, "
                f"but PostgreSQL max_replication_slots={max_slots} (increase max_replication_slots >= {num_shards})"
            )
        # Ensure shared vault_owner role exists once
        exists = root_conn.execute(
            "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s",
            (VAULT_OWNER_ROLE,),
        ).fetchone()
        if exists is None:
            root_conn.execute(psql.SQL("CREATE ROLE {} NOLOGIN").format(psql.Identifier(VAULT_OWNER_ROLE)))

    shards: list[VaultShard] = []
    all_slots: list[VaultSlot] = []
    slot_counter = 0

    for sh_idx in range(num_shards):
        dbname = db_prefix if num_shards == 1 else f"{db_prefix}_{sh_idx}"
        role_prefix = f"vh{sh_idx}"
        remaining = pool_size - slot_counter
        count_here = min(MAX_LOGINS_PER_SHARD, remaining)
        login_keys = [f"v{slot_counter + i + 1:04d}" for i in range(count_here)]

        with psycopg.connect(admin_root_dsn, autocommit=True) as root_conn:
            if root_conn.execute("SELECT 1 FROM pg_catalog.pg_database WHERE datname = %s", (dbname,)).fetchone() is None:
                root_conn.execute(psql.SQL("CREATE DATABASE {}").format(psql.Identifier(dbname)))

        if use_unix_peer:
            sh_admin_dsn = _unix_socket_dsn(socket_dir, pg_port, dbname, su_name)
        else:
            sh_admin_dsn = _replace_dsn_dbname(admin_root_dsn, dbname)

        with psycopg.connect(sh_admin_dsn, autocommit=True) as c:
            c.execute(psql.SQL("CREATE SCHEMA IF NOT EXISTS vault AUTHORIZATION {}").format(psql.Identifier(VAULT_OWNER_ROLE)))
            c.execute("""
                CREATE TABLE vault.accounts (
                    id text COLLATE "C" PRIMARY KEY,
                    label text NOT NULL,
                    balance_cents bigint NOT NULL
                ) WITH (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.01)
            """)
            c.execute("""
                CREATE TABLE vault.ledger (
                    entry_id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    from_account text NOT NULL REFERENCES vault.accounts(id),
                    to_account text NOT NULL REFERENCES vault.accounts(id),
                    amount_cents bigint NOT NULL,
                    memo text NOT NULL DEFAULT ''
                ) WITH (autovacuum_vacuum_scale_factor = 0.01)
            """)
            c.execute("ALTER TABLE vault.accounts REPLICA IDENTITY FULL")
            c.execute("ALTER TABLE vault.ledger REPLICA IDENTITY FULL")
            c.execute(psql.SQL("ALTER TABLE vault.accounts OWNER TO {}").format(psql.Identifier(VAULT_OWNER_ROLE)))
            c.execute(psql.SQL("ALTER TABLE vault.ledger OWNER TO {}").format(psql.Identifier(VAULT_OWNER_ROLE)))
            for aid, lbl, bal in VAULT_GENESIS_ACCOUNTS:
                c.execute(
                    "INSERT INTO vault.accounts (id, label, balance_cents) VALUES (%s, %s, %s)",
                    (aid, lbl, bal),
                )

        topology = "self_hosted" if apply_s4 else "cloud"
        spec = build_vault_spec(role_prefix=role_prefix, login_keys=login_keys, topology=topology)
        with psycopg.connect(sh_admin_dsn, autocommit=True) as c:
            pcat = introspect_phantom_tables(c, spec)
        comp = compile_spec(spec, phantom_catalog=pcat)
        pw = LoginPasswords.generate(phantom_login_keys=tuple(login_keys))
        install_v5(sh_admin_dsn, comp, pw)
        if apply_s4 and comp.phantom_s4_sql:
            with psycopg.connect(sh_admin_dsn, autocommit=True) as c:
                c.execute(comp.phantom_s4_sql)

        # Pin rolvaliduntil to explicit 'infinity' BEFORE capture_manifest_v7 so manifest matches live state!
        with psycopg.connect(sh_admin_dsn, autocommit=True) as c:
            for lk in login_keys:
                role_name = comp.roles.phantom_login_role(lk)
                c.execute(psql.SQL("ALTER ROLE {} VALID UNTIL 'infinity'").format(psql.Identifier(role_name)))

        aud_role = comp.roles.auditor
        if use_unix_peer:
            aud_dsn = _unix_socket_dsn(socket_dir, pg_port, dbname, aud_role)
        else:
            aud_dsn = psycopg.conninfo.make_conninfo(
                _replace_dsn_dbname(admin_root_dsn, dbname),
                user=aud_role,
                password=pw.auditor,
            )
        lock = capture_manifest_v7(aud_dsn, spec)
        chk = check_manifest_v7(aud_dsn, lock, spec=spec)
        if chk.exit_code != 0:
            fails = [(f.severity, f.code, f.detail) for f in chk.findings if f.severity != "WARN"]
            raise RuntimeError(f"vault shard {dbname} failed genesis pgcage check: {fails}")

        slot_name = f"pgc_vault_wal_{sh_idx}"
        with psycopg.connect(sh_admin_dsn, autocommit=True) as c:
            c.execute(
                "SELECT pg_catalog.pg_create_logical_replication_slot(%s, 'test_decoding')",
                (slot_name,),
            )
            gen_digest, _accts, _lcnt = compute_vault_state_digest(c)
            prot_oids = tuple(
                int(r[0])
                for r in c.execute(
                    """
                    SELECT c.oid::pg_catalog.int8
                      FROM pg_catalog.pg_class c
                      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname IN ('vault', 'pgcage')
                     ORDER BY c.oid
                    """
                ).fetchall()
            )
            sh_slots: list[VaultSlot] = []
            for lk in login_keys:
                slot_counter += 1
                role_name = comp.roles.phantom_login_role(lk)
                fp = read_role_fingerprint(c, role_name)
                # Last `stage_reserved` slots across the entire cluster are reserved for Stage Mode!
                slot_class = "stage" if slot_counter > (pool_size - stage_reserved) else "public"
                if use_unix_peer:
                    backend_dsn = _unix_socket_dsn(socket_dir, pg_port, dbname, role_name)
                else:
                    backend_dsn = psycopg.conninfo.make_conninfo(
                        _replace_dsn_dbname(admin_root_dsn, dbname),
                        user=role_name,
                        password=pw.phantom[lk],
                    )
                vs = VaultSlot(
                    slot_id=slot_counter,
                    shard_idx=sh_idx,
                    dbname=dbname,
                    login_key=lk,
                    role_name=role_name,
                    role_oid=fp["oid"],
                    slot_class=slot_class,
                    backend_dsn=backend_dsn,
                    backend_password=pw.phantom[lk],
                    genesis_fp=fp,
                )
                sh_slots.append(vs)
                all_slots.append(vs)

        rel_to_tkey: dict[tuple[str, str], str] = {}
        pk_cols_by_tkey: dict[str, tuple[str, ...]] = {}
        cols_by_tkey: dict[str, tuple[str, ...]] = {}
        phys_leaves: dict[str, set[tuple[str, str]]] = {}
        for tkey, tc in pcat.tables.items():
            rel_to_tkey[(tc.schema, tc.table)] = tkey
            pk_cols_by_tkey[tkey] = tuple(c.name for c in tc.columns if c.is_pk)
            cols_by_tkey[tkey] = tuple(c.name for c in tc.columns)
            phys_leaves[tkey] = {(tc.schema, tc.table)}

        shards.append(
            VaultShard(
                shard_idx=sh_idx,
                dbname=dbname,
                role_prefix=role_prefix,
                spec=spec,
                admin_dsn=sh_admin_dsn,
                auditor_dsn=aud_dsn,
                slot_name=slot_name,
                lock=lock,
                genesis_digest=gen_digest,
                rel_to_tkey=rel_to_tkey,
                pk_cols_by_tkey=pk_cols_by_tkey,
                cols_by_tkey=cols_by_tkey,
                physical_leaves_by_tkey=phys_leaves,
                protected_rel_oids=prot_oids,
                slots=sh_slots,
            )
        )

    return VaultClusterState(
        socket_dir=socket_dir,
        pg_port=pg_port,
        admin_root_dsn=admin_root_dsn,
        shards=shards,
        all_slots=all_slots,
        genesis_digest=shards[0].genesis_digest,
        use_unix_peer=use_unix_peer,
        data_dir=data_dir_path,
    )
