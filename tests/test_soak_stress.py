"""Track D pure verification soak & stress tests on live PostgreSQL 18.7.

1. 1,000-tenant single-backend soak test on the v0.7 spec engine (0 cross-tenant leaks across 3,000 calls on 1 backend).
2. 50x consecutive PlaygroundEngine.reset() stress test (<2s max, 0 state leakage, 0 stray processes).
"""

from __future__ import annotations

import statistics
import time

import psycopg
import pytest

from pgcage.compiler import compile_spec, introspect_spec_tables
from pgcage.installer import LoginPasswords, install_v5
from pgcage.pg_harness import create_ephemeral_pg, find_pg_bin, postgres_pids
from pgcage.playground import PlaygroundEngine
from pgcage.spec import load_preset
from pgcage.v5_runtime import PgCageV1Client, generate_token


def test_1000_tenant_pooled_soak_zero_bleed() -> None:
    """1,000 distinct tenants on ONE PgCageV1Client backend: 0 leaks, 1 connection opened."""
    n_tenants = 1000
    spec = load_preset("orders_refunds")
    with create_ephemeral_pg() as pg:
        with psycopg.connect(pg.superuser_dsn("postgres"), autocommit=True) as su:
            su.execute("CREATE DATABASE soakdb")
            su.execute("CREATE ROLE app_owner LOGIN PASSWORD 'app_pw'")
        su_dsn = pg.superuser_dsn("soakdb")
        with psycopg.connect(su_dsn, autocommit=True) as c:
            c.execute("""
                CREATE TABLE public.orders (
                    id bigserial PRIMARY KEY,
                    tenant_id text NOT NULL,
                    customer_email text NOT NULL,
                    customer_ssn text NOT NULL,
                    total_cents bigint NOT NULL,
                    refunded_cents bigint NOT NULL DEFAULT 0,
                    status text NOT NULL,
                    updated_at timestamptz NOT NULL DEFAULT now()
                );
                ALTER TABLE public.orders OWNER TO app_owner;
            """)
            c.execute("""
                INSERT INTO public.orders (tenant_id, customer_email, customer_ssn, total_cents, refunded_cents, status)
                SELECT 't_' || lpad(g::text, 4, '0'),
                       'u' || g::text || '@t' || lpad(g::text, 4, '0') || '.example',
                       '999-00-' || lpad(g::text, 4, '0'),
                       10000, 0, 'shipped'
                  FROM generate_series(1, %s) AS g
            """, (n_tenants,))

        tinfo = introspect_spec_tables(su_dsn, spec)
        comp = compile_spec(spec, table_info=tinfo)
        pw = LoginPasswords.generate()
        install_v5(su_dsn, comp, pw)
        r = comp.roles

        issuer = PgCageV1Client(pg.dsn(r.agent_issuer, pw.agent_issuer, "soakdb"))
        tokens: list[str] = []
        for i in range(1, n_tenants + 1):
            tok = generate_token()
            issuer.mint_agent_grant(
                tok, f"t_{i:04d}", f"agent_{i:04d}",
                ["read:get_order", "verb:request_refund"], ttl_seconds=900,
            )
            tokens.append(tok)

        t0 = time.perf_counter()
        latencies_ms: list[float] = []
        with psycopg.connect(pg.dsn(r.exec, pw.exec, "soakdb"), autocommit=True, prepare_threshold=None) as conn:
            pid0 = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
            client = PgCageV1Client(connection=conn)
            for i in range(1, n_tenants + 1):
                tok = tokens[i - 1]
                other_id = (i % n_tenants) + 1
                ts = time.perf_counter()
                own_res = client.get(tok, "get_order", {"id": str(i)})
                with pytest.raises(psycopg.Error) as cross_exc:
                    client.get(tok, "get_order", {"id": str(other_id)})
                ref = client.submit(tok, "request_refund", f"soak_op_{i:04d}", subject={"id": str(i)}, args={"amount_cents": 2000, "reason": "soak"})
                latencies_ms.append((time.perf_counter() - ts) * 1000)
                own = own_res["row"] if isinstance(own_res, dict) and "row" in own_res else own_res
                assert own["id"] == i and own["tenant_id"] == f"t_{i:04d}"
                assert "customer_ssn" not in own
                assert cross_exc.value.sqlstate == "P0404", f"CROSS-TENANT BLEED: tenant t_{i:04d} read order #{other_id}"
                assert ref["status"] == "APPROVED"
            assert conn.execute("SELECT pg_backend_pid()").fetchone()[0] == pid0

        elapsed = time.perf_counter() - t0
        p50 = statistics.median(latencies_ms)
        print(
            f"\n[SOAK 1000-TENANT] 3,000 calls (1,000 tenants) on 1 backend in {elapsed:.2f}s "
            f"({3000 / elapsed:.0f} tx/s, 3-call cycle p50={p50:.2f} ms, 0 leaks)"
        )


def test_50x_clean_playground_reset_stress() -> None:
    """50 consecutive PlaygroundEngine resets stay fast (<2s), clean, and leak 0 postgres processes."""
    bin_dir, _ = find_pg_bin()
    baseline = set(postgres_pids(bin_dir))
    engine = PlaygroundEngine.start()
    reset_times: list[float] = []
    try:
        for i in range(50):
            if i % 10 == 0:
                engine.run_heist_step("legit_refund")
                assert engine.simulator.effect_count() == 1
            snap = engine.reset()
            ms = float(snap["reset_ms"])
            reset_times.append(ms)
            assert ms < 2000.0, f"reset #{i + 1} took {ms:.1f} ms (>= 2000 ms)"
            assert snap["budget"]["total_used_cents"] == 0
            assert snap["simulator"]["effect_count"] == 0
            assert snap["trace"] == []
            assert snap["pending_approvals"] == []
    finally:
        engine.close()

    stray = set(postgres_pids(bin_dir)) - baseline
    assert not stray, f"stray postgres processes after 50x reset stress: {sorted(stray)}"
    print(
        f"\n[STRESS 50x RESET] median={statistics.median(reset_times) * 1000:.1f} ms, "
        f"max={max(reset_times) * 1000:.1f} ms, stray_pids=0"
    )
