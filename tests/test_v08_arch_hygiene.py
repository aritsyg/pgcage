"""Offline architectural hygiene tests: golden SQL invariants & legacy v0.4 import boundary."""

from __future__ import annotations

import ast
import hashlib
import json
import tomllib
from pathlib import Path

from pgcage.compiler import compile_spec
from pgcage.spec import PRESET_NAMES, load_preset, parse_spec_dict, preset_toml_text

SRC_DIR = Path(__file__).resolve().parent.parent / "src" / "pgcage"

REMOVED_LEGACY_V04_MODULES = frozenset({
    "sql_builder",
    "manifest",
    "executor",
    "worker",
    "prover",
    "escapes",
    "fixtures",
    "results",
})


def test_modern_modules_never_import_legacy_v04_modules() -> None:
    """Ensure removed legacy v0.4 modules are absent and never imported anywhere in `src/pgcage`."""
    present = sorted(m for m in REMOVED_LEGACY_V04_MODULES if (SRC_DIR / f"{m}.py").exists())
    assert not present, f"Removed legacy v0.4 modules reappeared: {present}"
    violations: list[str] = []
    for path in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.module:
                    top = node.module.split(".")[0]
                    if top in REMOVED_LEGACY_V04_MODULES:
                        violations.append(f"{path.name}:{node.lineno} imports from {node.module}")
                elif node.level > 0:
                    for alias in node.names:
                        if alias.name in REMOVED_LEGACY_V04_MODULES:
                            violations.append(f"{path.name}:{node.lineno} imports .{alias.name}")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    if len(parts) >= 2 and parts[0] == "pgcage" and parts[1] in REMOVED_LEGACY_V04_MODULES:
                        violations.append(f"{path.name}:{node.lineno} imports {alias.name}")
    assert not violations, "Legacy v0.4 import boundary violated:\n" + "\n".join(violations)


def test_compiled_sql_enforces_wave2_structural_invariants_offline() -> None:
    """Verify every shipped preset compiles deterministically with Wave 2 structural fences and zero advisory locks."""
    for name in PRESET_NAMES:
        spec = load_preset(name)
        c1 = compile_spec(spec)
        c2 = compile_spec(spec)
        assert c1.compiled_sha256 == c2.compiled_sha256
        assert hashlib.sha256(c1.full_install_sql.encode()).hexdigest() == hashlib.sha256(
            c2.full_install_sql.encode()
        ).hexdigest()

        sql = c1.full_install_sql
        # Fork 2A: private coord_lock + cutover epoch fence, zero advisory locks
        assert "pg_advisory_" not in sql, f"{name} still contains advisory lock calls"
        assert "CREATE TABLE pgcage.coord_lock ()" in sql
        assert "SPEC_REVISION_CHANGED" in sql
        # Fork 2B: session_replication_role = 'origin' fence
        assert "session_replication_role" in sql
        # Fork 1: outer DECLARE-less definer guard on bound-table presets
        if spec.tables:
            assert "DEFINER_DRIFT" in sql
            assert "agent_api._row_" in sql


def test_optional_wave2_spec_fields_zero_regression_when_omitted() -> None:
    """Empty optional Wave 2 fields (delegation disabled, empty auth_marker_roles/platform_admin_roles)
    must compile byte-identically to omitting them completely."""
    base = load_preset("saas_support")
    base_comp = compile_spec(base)
    raw = tomllib.loads(preset_toml_text("saas_support"))

    with_defaults = json.loads(json.dumps(raw))
    with_defaults["delegation"] = {"enabled": False, "max_depth": 3, "max_children_per_grant": 5}
    with_defaults["roles"] = {"auth_marker_roles": []}
    with_defaults["environment"] = {"platform_admin_roles": []}

    parsed = parse_spec_dict(with_defaults)
    comp = compile_spec(parsed)
    assert parsed.spec_sha256 == base.spec_sha256
    assert comp.compiled_sha256 == base_comp.compiled_sha256
    assert comp.full_install_sql == base_comp.full_install_sql
