"""Shared pytest configuration and stray-Postgres guard."""

from __future__ import annotations

from typing import Callable, Iterator

import psycopg
import pytest

from pgcage.pg_harness import find_pg_bin, live_cluster_pids, postgres_pids

_PG_ONLY_MODULES = frozenset({
    "test_playground",
    "test_r8_closure",
    "test_soak_stress",
    "test_v06_oss_adoption",
    "test_v08_mcp_agent_example",
})
_PG_FIXTURES = frozenset({"bare", "pg"})


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Auto-tag tests requiring a live Postgres binary with @pytest.mark.needs_pg."""
    mark = pytest.mark.needs_pg
    for item in items:
        mod = item.module.__name__.rsplit(".", 1)[-1] if getattr(item, "module", None) else ""
        fixtures = set(getattr(item, "fixturenames", ()))
        if mod in _PG_ONLY_MODULES or (fixtures & _PG_FIXTURES):
            item.add_marker(mark)


@pytest.fixture(scope="session", autouse=True)
def zero_stray_postgres() -> Iterator[None]:
    try:
        bin_dir, _ = find_pg_bin()
    except RuntimeError:
        bin_dir = None
    before = set(postgres_pids(bin_dir)) if bin_dir is not None else set()
    yield
    assert not live_cluster_pids(), f"clusters still running: {live_cluster_pids()}"
    if bin_dir is not None:
        leaked = set(postgres_pids(bin_dir)) - before
        assert not leaked, f"stray postgres processes after the test session: {sorted(leaked)}"


def sqlstate(fn: Callable[[], object]) -> str:
    try:
        fn()
    except psycopg.Error as exc:
        return exc.sqlstate or "?"
    return "OK"


def error_of(fn: Callable[[], object]) -> psycopg.Error:
    with pytest.raises(psycopg.Error) as exc:
        fn()
    return exc.value
