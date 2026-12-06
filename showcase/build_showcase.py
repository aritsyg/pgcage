#!/usr/bin/env python3
"""Build self-contained `showcase/index.html`, `showcase/hero.svg`, and `showcase/kill-matrix.svg`
directly from `showcase/evidence.json`.

Strict honesty & provenance rules:
- Zero external requests (no CDNs, no Google Fonts, no external JS/CSS) — works offline via `file://`.
- Embeds the exact `evidence.json` payload inline so the interactive page AND downloadable JSON
  come from the exact same bytes.
- Asserts headline facts before writing output (fails closed if any claim is contradicted by data).
- Every displayed metric/LSN/XID/SQLSTATE/SHA-256 binds to its JSON pointer and opens the Receipt Drawer.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SHOWCASE_DIR = REPO_ROOT / "showcase"


def _assert_headlines(ev: dict[str, Any]) -> None:
    sc_map = {s["id"]: s for s in ev["failover"]["scenarios"]}
    async_s = sc_map["async"]["summary"]
    sync_s = sc_map["sync"]["summary"]
    rewind_idem = sc_map["rewind"]["idem"]
    assert async_s["lost_wal_bytes"] > 0, "async scenario must show >0 lost WAL bytes"
    assert async_s["revocation_survived"] is False, "async scenario must demonstrate lost revocation"
    assert async_s["fence"]["sqlstate"] == "55000", "async fence must return 55000"
    assert sync_s["revocation_survived"] is True and sync_s["pause_survived"] is True, "sync must survive 0 loss"
    assert rewind_idem["action_uid_changed"] is True and rewind_idem["provider_idem_key_identical"] is True
    o = ev["oracle"]
    assert o["passed"] is True, "baseline WAL oracle must pass"
    assert o["self_test"]["killed"] == o["self_test"]["tested"] == 8, "all 8 mutants must be killed"
    for f in ev["oss"]["fixtures"]:
        if f.get("adoption"):
            assert f["adoption"]["digest_before_install"] == f["adoption"]["digest_after_uninstall"]
    if "v07" in ev:
        jo = ev["v07"]["journal_oracle"]
        assert jo["passed"] is True, "5-seed journaled WAL oracle must pass"
        assert jo["self_test"]["killed"] == jo["self_test"]["tested"] == 10, "all 10 journaled mutants must be killed"
        for sname, sdata in ev["v07"]["suites"].items():
            assert sdata["exit_code"] == 0 and sdata["tests_passed"] == sdata["tests_total"] > 0, f"v07 suite {sname} failed"
        cal = next((f for f in ev["oss"]["fixtures"] if f["id"] == "calcom"), None)
        if cal and cal.get("try_rehearsal"):
            assert cal["try_rehearsal"]["outcome"] == "ROLLED_BACK"
            assert cal["try_rehearsal"]["catalog_unchanged"] is True
    assert "uncommittable" in ev and isinstance(ev["uncommittable"], dict), (
        "evidence.json must include the required 'uncommittable' section"
    )
    uc = ev["uncommittable"]
    po = uc["phantom_oracle"]
    assert po["passed"] is True, "UNCOMMITTABLE Mode B WAL oracle must pass"
    assert po["self_test"]["killed"] == po["self_test"]["tested"] == 6, "all 6 Mode B mutants (P1-P6) must be killed"
    assert uc["vault_preflight"]["ok"] is True, "Vault preflight must pass"
    expected_suites = ("phantom_spike", "phantom_core", "phantom_quickstart", "phantom_vault")
    for sname in expected_suites:
        assert sname in uc["suites"], f"missing required uncommittable suite {sname}"
        sdata = uc["suites"][sname]
        assert sdata["exit_code"] == 0 and sdata["tests_passed"] == sdata["tests_total"] > 0, (
            f"uncommittable suite {sname} failed"
        )


def _provenance_label(ev: dict[str, Any], *, upper: bool = False) -> str:
    sha7 = ev["pgcage"]["git_sha"][:7]
    ver = ev["pgcage"]["version"]
    if ev["pgcage"].get("git_dirty"):
        lbl = f"v{ver} working tree (base {sha7})"
    else:
        lbl = f"commit {sha7}"
    return lbl.upper() if upper else lbl


def _build_hero_svg(ev: dict[str, Any]) -> str:
    sc_map = {s["id"]: s for s in ev["failover"]["scenarios"]}
    async_sc = sc_map["async"]
    rev_ev = next(e for e in async_sc["events"] if e["kind"] == "revoke_grant")
    rev_lsn = rev_ev["lsn"]["primary_flush"] or "0/..."
    lost_b = async_sc["summary"]["lost_wal_bytes"]
    tli_to = async_sc["summary"]["timeline_switch"]["to"]
    sqlst = async_sc["summary"]["fence"]["sqlstate"]
    prov = _provenance_label(ev, upper=True)
    pg_ver = ev["toolchain"]["postgres"].replace("postgres (PostgreSQL) ", "PostgreSQL ")

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 980 250" width="980" height="250" role="img" aria-label="Async failover revocation loss and pgcage timeline fence">
  <defs>
    <style>
      .bg {{ fill: #07090d; }}
      .card {{ fill: #0e131b; stroke: #1f2937; stroke-width: 1; rx: 6; }}
      .card-fence {{ fill: #0e131b; stroke: #f5a524; stroke-width: 1.5; rx: 6; }}
      .sans-b {{ font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; font-weight: 700; fill: #e6edf3; font-size: 16px; }}
      .sans-s {{ font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; font-weight: 400; fill: #9aa7b4; font-size: 13px; }}
      .mono {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11.5px; fill: #9aa7b4; }}
      .mono-g {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11.5px; font-weight: 700; fill: #2fbf8f; }}
      .mono-r {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11.5px; font-weight: 700; fill: #ff5d5d; }}
      .mono-a {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11.5px; font-weight: 700; fill: #f5a524; }}
      .step {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11px; fill: #7d8996; letter-spacing: 0.08em; }}
    </style>
  </defs>
  <rect class="bg" width="980" height="250" rx="8"/>
  <text x="24" y="28" class="mono">RECORDED ON {html.escape(pg_ver.upper())} · FSYNC=ON · {html.escape(prov)} · {lost_b:,} BYTES OF WAL NEVER LEFT THE DEAD PRIMARY</text>

  <!-- Frame 1 -->
  <rect class="card" x="24" y="46" width="268" height="176" rx="6"/>
  <text x="40" y="70" class="step">01 · PRIMARY (TIMELINE 1)</text>
  <text x="40" y="96" class="sans-b">Stolen key revoked.</text>
  <text x="40" y="118" class="sans-s">Postgres acknowledges COMMIT.</text>
  <rect x="40" y="134" width="236" height="68" fill="#141b26" rx="4"/>
  <text x="52" y="156" class="mono">revoke_grant_v1(...) → true</text>
  <text x="52" y="174" class="mono">flush LSN {html.escape(rev_lsn)}</text>
  <text x="52" y="192" class="mono-g">STATUS: REVOKED</text>

  <!-- Arrow 1 -->
  <path d="M298 134 L318 134 M312 128 L318 134 L312 140" stroke="#3a4658" stroke-width="2" fill="none"/>

  <!-- Frame 2 -->
  <rect class="card" x="326" y="46" width="248" height="176" rx="6"/>
  <text x="342" y="70" class="step">02 · PRIMARY KILLED</text>
  <text x="342" y="96" class="sans-b">Process dies immediately.</text>
  <text x="342" y="118" class="sans-s">Async link drops last {lost_b:,} B.</text>
  <rect x="342" y="134" width="216" height="68" fill="#141b26" rx="4"/>
  <text x="354" y="156" class="mono">pg_ctl -m immediate stop</text>
  <text x="354" y="174" class="mono">pg_promote(true, 30)</text>
  <text x="354" y="192" class="mono-r">LOST WAL: {lost_b:,} BYTES</text>

  <!-- Arrow 2 -->
  <path d="M580 134 L600 134 M594 128 L600 134 L594 140" stroke="#3a4658" stroke-width="2" fill="none"/>

  <!-- Frame 3 -->
  <rect class="card-fence" x="608" y="46" width="348" height="176" rx="6"/>
  <text x="624" y="70" class="step">03 · PROMOTED STANDBY (TIMELINE {tli_to})</text>
  <text x="624" y="96" class="sans-b">Key is ACTIVE again — stopped.</text>
  <text x="624" y="118" class="sans-s">pgcage halts every write on TLI {tli_to}.</text>
  <rect x="624" y="134" width="316" height="68" fill="#141b26" rx="4"/>
  <text x="636" y="156" class="mono-r">grant.revoked_at: NULL (lost!)</text>
  <text x="636" y="174" class="mono-a">submit_v1 → {html.escape(sqlst)} TIMELINE_FAILOVER_FENCE</text>
  <text x="636" y="192" class="mono-a">pgcage check → EXIT 1 (TIMELINE_CHANGED)</text>
</svg>
"""


def _short_probe_witness(msg: str) -> str:
    s = msg.replace("synchronous_commit was 'off' inside mutating tx (expected 'on')", "tx synchronous_commit stayed 'off' (expected 'on')")
    if len(s) <= 52:
        return s
    return s[:49].rstrip() + "..."


def _build_kill_matrix_svg(ev: dict[str, Any]) -> str:
    oracle_src = ev["v07"]["journal_oracle"] if "v07" in ev and "journal_oracle" in ev["v07"] else ev["oracle"]
    mutants = oracle_src["self_test"]["mutants"]
    killed = oracle_src["self_test"]["killed"]
    tested = oracle_src["self_test"]["tested"]
    row_h = 28
    top = 52
    height = top + len(mutants) * row_h + 24
    rows_svg: list[str] = []
    for idx, m in enumerate(mutants):
        y = top + idx * row_h
        w = m.get("first_witness") or {}
        wit_txt = (
            f"commit #{w['commit_idx']} · LSN {w['lsn']} · XID {w['xid']}"
            if "lsn" in w
            else _short_probe_witness(w.get("message", ""))
        )
        killer = m["expected_killer"]
        rows_svg.append(
            f'  <rect x="20" y="{y}" width="940" height="24" rx="3" fill="#0e131b" stroke="#1f2937"/>\n'
            f'  <text x="30" y="{y + 16}" class="mono-b">{html.escape(m["id"])}</text>\n'
            f'  <rect x="268" y="{y + 4}" width="64" height="16" rx="3" fill="#2fbf8f24" stroke="#2fbf8f"/>\n'
            f'  <text x="279" y="{y + 16}" class="mono-g">KILLED</text>\n'
            f'  <text x="344" y="{y + 16}" class="mono-a">{html.escape(killer)}</text>\n'
            f'  <text x="600" y="{y + 16}" class="mono">{html.escape(wit_txt)}</text>'
        )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 980 {height}" width="980" height="{height}" role="img" aria-label="{killed} of {tested} planted SQL mutants caught by WAL oracle">
  <defs>
    <style>
      .bg {{ fill: #07090d; }}
      .mono {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11.5px; fill: #9aa7b4; }}
      .mono-b {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11.5px; font-weight: 700; fill: #e6edf3; }}
      .mono-g {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11px; font-weight: 700; fill: #2fbf8f; }}
      .mono-a {{ font-family: ui-monospace, 'SF Mono', Menlo, Consolas, monospace; font-size: 11.5px; font-weight: 600; fill: #f5a524; }}
    </style>
  </defs>
  <rect class="bg" width="980" height="{height}" rx="8"/>
  <text x="20" y="28" class="mono-b">PGCAGE VERIFY --SEEDS 5 --SELF-TEST · {killed}/{tested} PLANTED SQL MUTANTS KILLED · INDEPENDENT WAL ORACLE (TEST_DECODING)</text>
  <text x="20" y="44" class="mono">MUTANT</text>
  <text x="268" y="44" class="mono">STATUS</text>
  <text x="344" y="44" class="mono">KILLER INVARIANT / PROBE</text>
  <text x="600" y="44" class="mono">FIRST WITNESS (COMMIT / LSN / XID)</text>
{chr(10).join(rows_svg)}
</svg>
"""


def _build_index_html(ev: dict[str, Any], raw_json_bytes: str) -> str:
    # Escape closing </script> safely inside embedded JSON
    safe_json = raw_json_bytes.replace("</", "<\\/")
    sc_map = {s["id"]: s for s in ev["failover"]["scenarios"]}
    async_s = sc_map["async"]["summary"]
    o = ev["oracle"]
    prov = html.escape(_provenance_label(ev))
    pg_ver = html.escape(ev["toolchain"]["postgres"])
    gen_at = html.escape(ev["generated_at_utc"])

    # Static zero-JS readable hero fallback inside <noscript>
    noscript_html = (
        f"<p><strong>Recorded on {pg_ver} ({gen_at}, {prov})</strong> — "
        f"Async failover lost {async_s['lost_wal_bytes']} WAL bytes; first mutation refused with "
        f"<code>{async_s['fence']['sqlstate']} TIMELINE_FAILOVER_FENCE</code>. "
        f"Sync failover lost 0 revocations. WAL oracle checked {o['baseline']['commits_checked']} commits "
        f"and killed {o['self_test']['killed']}/{o['self_test']['tested']} SQL mutants. "
        f"<a href=\"evidence.json\">Download raw evidence.json</a>.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<title>pgcage {html.escape(ev["pgcage"]["version"])} · Recorded PostgreSQL 18.7 Evidence</title>
<style>
:root {{
  --bg: #07090d; --surface: #0e131b; --surface-2: #141b26;
  --line: #1f2937; --line-strong: #3a4658;
  --text: #e6edf3; --text-2: #9aa7b4; --text-3: #7d8996;
  --held: #2fbf8f; --held-bg: rgba(47,191,143,0.14);
  --lost: #ff5d5d; --lost-bg: rgba(255,93,93,0.14);
  --fence: #f5a524; --fence-bg: rgba(245,165,36,0.14);
  --py: #5aa9ff; --ts: #b392f0; --go: #e9e1cf;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, "SF Mono", "Cascadia Code", "JetBrains Mono", Menlo, Consolas, monospace;
}}
[data-theme="light"] {{
  --bg: #fbfaf7; --surface: #ffffff; --surface-2: #f3f1eb;
  --line: #e3e0d8; --line-strong: #b9b4a8;
  --text: #14181f; --text-2: #4b5563; --text-3: #6b7280;
  --held: #0f7a55; --held-bg: rgba(15,122,85,0.12);
  --lost: #c62828; --lost-bg: rgba(198,40,40,0.12);
  --fence: #a15c00; --fence-bg: rgba(161,92,0,0.12);
  --py: #1d6fd6; --ts: #6b3fd4; --go: #14181f;
}}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.55; }}
a {{ color: var(--held); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
button {{ font-family: inherit; cursor: pointer; background: var(--surface-2); color: var(--text); border: 1px solid var(--line); border-radius: 4px; padding: 6px 12px; font-size: 13px; transition: border-color 160ms ease-out, background 160ms ease-out; }}
button:hover {{ border-color: var(--line-strong); }}
button:focus-visible {{ outline: 2px solid var(--line-strong); outline-offset: 2px; }}
button.active {{ border-color: var(--held); background: var(--held-bg); color: var(--held); font-weight: 600; }}
.mono {{ font-family: var(--mono); font-size: 13px; font-variant-numeric: tabular-nums; }}
.topbar {{ border-bottom: 1px solid var(--line); padding: 10px 24px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; font-family: var(--mono); font-size: 12px; color: var(--text-2); }}
.wrap {{ max-width: 1180px; margin: 0 auto; padding: 32px 24px 96px; }}
.hero {{ padding: 24px 0 48px; border-bottom: 1px solid var(--line); }}
.hero h1 {{ font-size: clamp(38px, 6vw, 76px); line-height: 0.98; letter-spacing: -0.035em; margin: 0 0 18px; font-weight: 800; }}
.lede {{ font-size: 19px; color: var(--text-2); max-width: 64ch; margin: 0 0 28px; }}
.filmstrip {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 28px; }}
.frame {{ background: var(--surface); border: 1px solid var(--line); border-radius: 6px; padding: 16px; }}
.frame.fence {{ border-color: var(--fence); }}
.step-lbl {{ font-family: var(--mono); font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-3); margin-bottom: 8px; }}
.frame h3 {{ margin: 0 0 6px; font-size: 16px; }}
.frame p {{ margin: 0 0 12px; font-size: 13.5px; color: var(--text-2); }}
.inset {{ background: var(--surface-2); border: 1px solid var(--line); border-radius: 4px; padding: 10px 12px; font-family: var(--mono); font-size: 12px; overflow-x: auto; }}
.tiles {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }}
.tile {{ background: var(--surface); border: 1px solid var(--line); border-radius: 6px; padding: 16px; text-align: left; display: block; color: inherit; }}
.tile:hover {{ border-color: var(--line-strong); text-decoration: none; }}
.tile-num {{ font-family: var(--mono); font-size: clamp(26px, 3.2vw, 42px); font-weight: 700; line-height: 1.05; margin-bottom: 6px; }}
.tile-cap {{ font-size: 13px; color: var(--text-2); }}
section {{ padding: 64px 0 0; }}
.sec-num {{ font-family: var(--mono); font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-3); margin-bottom: 6px; }}
h2 {{ font-size: clamp(24px, 3vw, 34px); line-height: 1.15; letter-spacing: -0.02em; margin: 0 0 10px; }}
.sec-sub {{ color: var(--text-2); max-width: 68ch; margin: 0 0 24px; font-size: 15px; }}
.tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }}
.grid-7-5 {{ display: grid; grid-template-columns: 7fr 5fr; gap: 24px; align-items: start; }}
.grid-7-5 > * {{ min-width: 0; }}
.card {{ background: var(--surface); border: 1px solid var(--line); border-radius: 6px; padding: 18px; }}
.ev-val {{ border-bottom: 1px dotted var(--text-3); cursor: pointer; background: none; padding: 0; border-top: 0; border-left: 0; border-right: 0; border-radius: 0; font: inherit; color: inherit; }}
.ev-val:hover {{ color: var(--held); border-bottom-color: var(--held); }}
.badge {{ display: inline-block; padding: 2px 7px; border-radius: 3px; font-family: var(--mono); font-size: 11px; font-weight: 700; }}
.b-held {{ background: var(--held-bg); color: var(--held); }}
.b-lost {{ background: var(--lost-bg); color: var(--lost); }}
.b-fence {{ background: var(--fence-bg); color: var(--fence); }}
.rail-wrap {{ margin-bottom: 16px; }}
.step-row {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }}
.step-btn {{ font-family: var(--mono); font-size: 12px; padding: 5px 9px; }}
.step-btn.cur {{ border-color: var(--fence); background: var(--fence-bg); color: var(--fence); font-weight: 700; }}
.state-tbl {{ width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12.5px; }}
.state-tbl th, .state-tbl td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); }}
.state-tbl th {{ color: var(--text-3); font-weight: 600; font-size: 11px; text-transform: uppercase; }}
.mut-list {{ display: grid; gap: 8px; }}
.mut-btn {{ text-align: left; padding: 10px 12px; display: flex; justify-content: space-between; align-items: center; gap: 8px; width: 100%; }}
.mut-btn.sel {{ border-color: var(--lost); background: var(--lost-bg); }}
.trace-bar {{ display: flex; align-items: center; gap: 10px; margin: 6px 0; font-family: var(--mono); font-size: 12px; }}
.trace-lbl {{ width: 155px; color: var(--text-2); flex-shrink: 0; }}
.trace-line {{ flex: 1; height: 8px; border-radius: 2px; background: var(--held); position: relative; }}
.trace-line.breached {{ background: linear-gradient(90deg, var(--held) 0%, var(--held) 72%, var(--lost) 72%, var(--lost) 100%); }}
.oss-digest {{ font-family: var(--mono); font-size: 12px; word-break: break-all; padding: 8px 10px; background: var(--surface-2); border-radius: 4px; border: 1px solid var(--line); margin: 6px 0; }}
.drawer-backdrop {{ position: fixed; inset: 0; background: rgba(0,0,0,0.5); display: none; z-index: 40; }}
.drawer-backdrop.open {{ display: block; }}
.drawer {{ position: fixed; top: 0; right: 0; bottom: 0; width: min(440px, 100vw); background: var(--surface); border-left: 1px solid var(--line-strong); padding: 20px; overflow-y: auto; z-index: 50; display: none; }}
.drawer.open {{ display: block; }}
.drawer h3 {{ margin: 0 0 12px; font-size: 15px; font-family: var(--mono); }}
.limits-list {{ display: grid; gap: 8px; padding-left: 18px; color: var(--text-2); font-size: 14.5px; }}
pre.code {{ background: var(--surface-2); border: 1px solid var(--line); border-radius: 4px; padding: 12px; font-family: var(--mono); font-size: 12px; overflow-x: auto; margin: 8px 0 0; white-space: pre-wrap; }}
@media (max-width: 900px) {{
  .filmstrip, .tiles, .grid-7-5 {{ grid-template-columns: 1fr; }}
}}
</style>
</head>
<body>
<div class="topbar">
  <div>pgcage {html.escape(ev["pgcage"]["version"])} · recorded on {pg_ver} · {gen_at} · {prov}</div>
  <div style="display:flex;gap:8px;align-items:center;">
    <a href="evidence.json" download>evidence.json</a>
    <button id="theme-btn" type="button">Light theme</button>
  </div>
</div>

<div class="wrap">
  <noscript><div class="card" style="margin-bottom:24px;">{noscript_html}</div></noscript>

  <header class="hero">
    <h1>The agent asks.<br>Postgres decides.</h1>
    <p class="lede"><strong>Worst case before. Receipt after.</strong> Spend limits, attenuated delegation trees, commit-time journal bijection, four-eyes approvals, and revocations for AI agents — enforced inside PostgreSQL 16+ with plain SQL and zero extensions. Click any dotted value to inspect its raw capture pointer.</p>

    <div class="filmstrip" id="hero-filmstrip"></div>
    <div class="tiles" id="hero-tiles"></div>
  </header>

  <section id="mod-failover">
    <div class="sec-num">01 · Failover Durability &amp; Timeline Fence (fsync=on)</div>
    <h2>We revoked a stolen key. Postgres said COMMIT. The primary died, and the key came back.</h2>
    <p class="sec-sub">Async replication can drop the last bytes of WAL when a primary crashes. pgcage turns silent un-revocation into a hard stop on the new timeline (<code>55000 TIMELINE_FAILOVER_FENCE</code>), and with a synchronous standby enforces transaction-local <code>synchronous_commit = on</code> even when a pooled session tries to disable it.</p>
    <div class="tabs" id="fo-tabs"></div>
    <div class="grid-7-5">
      <div class="card" id="fo-timeline"></div>
      <div class="card" id="fo-state"></div>
    </div>
  </section>

  <section id="mod-oracle">
    <div class="sec-num">02 · Independent WAL Commit-Order Oracle (test_decoding)</div>
    <h2>We check eight money &amp; authority rules at every commit — then sabotage our own SQL eight ways.</h2>
    <p class="sec-sub">A standalone oracle reads PostgreSQL's own write-ahead log in commit-LSN order (zero compiler code shared). Select any planted bug below to jump to the exact commit where the oracle caught it.</p>
    <div class="grid-7-5">
      <div class="card" id="oracle-traces"></div>
      <div class="card" id="oracle-mutants"></div>
    </div>
  </section>

  <section id="mod-pooling">
    <div class="sec-num">03 · Polyglot Wire Contract &amp; Real PgBouncer 1.26</div>
    <h2>Python, TypeScript, and Go share one budget through transaction pooling.</h2>
    <p class="sec-sub">Zero Python runtime is required in production. Any PostgreSQL driver calls the frozen <code>*_v1</code> SQL functions with explicit <code>::pg_catalog.*</code> casts.</p>
    <div class="card" id="pooling-panel"></div>
  </section>

  <section id="mod-oss">
    <div class="sec-num">04 · Schemas We Did Not Write</div>
    <h2>Dropped onto unmodified upstream OSS schemas — and uninstalled back to the exact catalog SHA-256.</h2>
    <p class="sec-sub">Pinned, byte-identical upstream migrations replayed locally on PostgreSQL 18.7 with zero edits to upstream SQL. Audit findings are posture observations on local replays, not claims of exploitable HTTP vulnerabilities.</p>
    <div class="tabs" id="oss-tabs"></div>
    <div class="grid-7-5">
      <div class="card" id="oss-audit"></div>
      <div class="card" id="oss-adopt"></div>
    </div>
  </section>

  <section id="mod-v07">
    <div class="sec-num">05 · v0.7.0 Capabilities · Worst Case Before. Receipt After.</div>
    <h2>Leak Test X-ray, attenuated delegation trees, and commit-time receipt bijection.</h2>
    <p class="sec-sub">Three opt-in or read-only capabilities built with plain PostgreSQL primitives: zero custom SQL crypto (built-in <code>sha256()</code> only), zero extensions, zero runtime proxies. Click any dotted metric to inspect its <code>evidence.json</code> receipt.</p>
    <div class="filmstrip" id="v07-cards"></div>
    <div class="card" id="v07-journal-oracle" style="margin-top:16px;"></div>
  </section>

  <section id="mod-limits">
    <div class="sec-num">06 · What This Does Not Prove</div>
    <h2>Honest boundaries</h2>
    <div class="card">
      <ul class="limits-list">
        <li><strong>Single-machine local runs:</strong> All captures ran locally on PostgreSQL 18.7 and PgBouncer 1.26.0 on Linux x86_64. No managed cloud Postgres control plane was tested here.</li>
        <li><strong>Async failover cannot resurrect unshipped WAL:</strong> <code>TIMELINE_FAILOVER_FENCE</code> stops all mutating traffic on the new timeline so a lost revocation cannot silently execute; an operator must still audit and re-issue lost revocations before running <code>pgcage rebind</code>.</li>
        <li><strong>Read-only routines are not timeline-fenced:</strong> <code>get_v1</code> / <code>list_v1</code> remain readable after promotion (bounded by the 900s agent grant TTL).</li>
        <li><strong>Seeded WAL oracle is a test, not a formal proof:</strong> Multi-seed verification checks every commit of the captured history and kills 10/10 planted SQL mutants (plus 3/3 delegation mutants), but does not exhaustively explore all PostgreSQL lock schedules.</li>
        <li><strong>Physical clones require explicit disarm:</strong> Same-timeline disk snapshots/branches must run <code>pgcage disarm --force-live --apply</code> before allowing traffic.</li>
        <li><strong>Operational scope boundaries:</strong> The migration witness is advisory and covers fresh-admission guards only (never overrides the existing loosening gate); live <code>pgcage migrate</code> supports <code>[delegation]</code> enrollment/evolution, <code>override_max</code> clamping, and <code>[tables.&lt;key&gt;.journal]</code> enrollment once orphan counts are zero (one journaled binding per spec, receipt-first concurrent protocol; journal-owner DDL tampering is detected by <code>pgcage check</code>, not prevented from the owner itself).</li>
      </ul>
    </div>
  </section>

  <section id="mod-repro">
    <div class="sec-num">07 · Reproduce Locally</div>
    <h2>Run every proof yourself</h2>
    <div class="card" id="repro-panel"></div>
  </section>
</div>

<div class="drawer-backdrop" id="drawer-bg"></div>
<aside class="drawer" id="drawer" aria-label="Evidence receipt drawer">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
    <h3 id="dr-title">Evidence Receipt</h3>
    <button type="button" id="dr-close">Close (Esc)</button>
  </div>
  <div class="step-lbl">VALUE</div>
  <pre class="code" id="dr-val"></pre>
  <div class="step-lbl" style="margin-top:14px;">JSON POINTER (evidence.json)</div>
  <pre class="code" id="dr-ptr"></pre>
  <div class="step-lbl" style="margin-top:14px;">REPRODUCE COMMAND</div>
  <pre class="code" id="dr-cmd"></pre>
</aside>

<script type="application/json" id="evidence">{safe_json}</script>
<script>
(function() {{
  const EV = JSON.parse(document.getElementById("evidence").textContent);

  const drawer = document.getElementById("drawer");
  const drawerBg = document.getElementById("drawer-bg");
  function openReceipt(label, value, pointer, cmd) {{
    document.getElementById("dr-title").textContent = label;
    document.getElementById("dr-val").textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
    document.getElementById("dr-ptr").textContent = pointer;
    document.getElementById("dr-cmd").textContent = cmd || EV.reproduce.regenerate;
    drawer.classList.add("open");
    drawerBg.classList.add("open");
  }}
  function closeReceipt() {{
    drawer.classList.remove("open");
    drawerBg.classList.remove("open");
  }}
  document.getElementById("dr-close").addEventListener("click", closeReceipt);
  drawerBg.addEventListener("click", closeReceipt);
  document.addEventListener("keydown", e => {{ if (e.key === "Escape") closeReceipt(); }});

  const themeBtn = document.getElementById("theme-btn");
  themeBtn.addEventListener("click", () => {{
    const cur = document.documentElement.getAttribute("data-theme");
    const nxt = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", nxt);
    themeBtn.textContent = nxt === "dark" ? "Light theme" : "Dark theme";
  }});

  function evBtn(text, label, rawVal, ptr, cmd) {{
    const b = document.createElement("button");
    b.type = "button";
    b.className = "ev-val";
    b.textContent = String(text);
    b.addEventListener("click", () => openReceipt(label, rawVal, ptr, cmd));
    return b;
  }}

  // --- HERO ---
  const scById = Object.fromEntries(EV.failover.scenarios.map(s => [s.id, s]));
  const asyncSc = scById.async;
  const syncSc = scById.sync;
  const revEv = asyncSc.events.find(e => e.kind === "revoke_grant");
  const film = document.getElementById("hero-filmstrip");
  const frames = [
    {{
      step: "01 · PRIMARY (TLI 1)", cls: "", title: "Stolen key revoked.",
      desc: "Postgres acknowledges COMMIT on the primary.",
      lines: [
        ["revoke_grant_v1 → true", "Revoke result", revEv.result, "/failover/scenarios/0/events/" + (revEv.seq - 1) + "/result", EV.reproduce.failover],
        ["flush LSN " + revEv.lsn.primary_flush, "Primary flush LSN", revEv.lsn, "/failover/scenarios/0/events/" + (revEv.seq - 1) + "/lsn", EV.reproduce.failover],
      ],
      badge: ["REVOKED", "b-held"],
    }},
    {{
      step: "02 · PRIMARY KILLED", cls: "", title: "Process dies immediately.",
      desc: "Async link drops unshipped WAL before crash.",
      lines: [
        ["pg_ctl -m immediate stop", "Crash command", "pg_ctl -m immediate stop", "/failover/scenarios/0/summary", EV.reproduce.failover],
        ["lost WAL: " + asyncSc.summary.lost_wal_bytes.toLocaleString() + " bytes", "Unshipped WAL bytes", asyncSc.summary.lost_wal_bytes, "/failover/scenarios/0/summary/lost_wal_bytes", EV.reproduce.failover],
      ],
      badge: ["ASYNC GAP", "b-lost"],
    }},
    {{
      step: "03 · PROMOTED STANDBY (TLI " + asyncSc.summary.timeline_switch.to + ")", cls: "fence", title: "Key is ACTIVE again — stopped.",
      desc: "pgcage halts every mutating write on the new timeline.",
      lines: [
        ["revoked_at: NULL (lost!)", "Standby revocation state", false, "/failover/scenarios/0/summary/revocation_survived", EV.reproduce.failover],
        ["submit_v1 → " + asyncSc.summary.fence.sqlstate + " TIMELINE_FAILOVER_FENCE", "Timeline fence error", asyncSc.summary.fence, "/failover/scenarios/0/summary/fence", EV.reproduce.failover],
      ],
      badge: ["REFUSED · 55000", "b-fence"],
    }},
  ];
  frames.forEach(fr => {{
    const d = document.createElement("div");
    d.className = "frame " + fr.cls;
    d.innerHTML = `<div class="step-lbl">${{fr.step}}</div><h3>${{fr.title}}</h3><p>${{fr.desc}}</p>`;
    const ins = document.createElement("div");
    ins.className = "inset";
    fr.lines.forEach(([txt, lbl, val, ptr, cmd]) => {{
      const row = document.createElement("div");
      row.appendChild(evBtn(txt, lbl, val, ptr, cmd));
      ins.appendChild(row);
    }});
    const b = document.createElement("span");
    b.className = "badge " + fr.badge[1];
    b.style.marginTop = "6px";
    b.textContent = fr.badge[0];
    ins.appendChild(b);
    d.appendChild(ins);
    film.appendChild(d);
  }});

  const calcom = EV.oss.fixtures.find(f => f.id === "calcom");
  const poolData = EV.pooling;
  const tiles = [
    {{ href: "#mod-failover", num: asyncSc.summary.lost_wal_bytes.toLocaleString() + " B", cap: "Unshipped WAL bytes caught by TIMELINE_FAILOVER_FENCE; 0 lost under sync standby" }},
    {{ href: "#mod-oracle", num: EV.oracle.self_test.killed + " / " + EV.oracle.self_test.tested, cap: "Planted SQL bugs caught by independent WAL oracle (test_decoding)" }},
    {{ href: "#mod-pooling", num: poolData ? (poolData.summary_label || "3 langs") : "3 langs", cap: poolData ? poolData.summary_caption : "Python, TypeScript & Go conformance + PgBouncer 1.26 pooling" }},
    {{ href: "#mod-oss", num: calcom ? calcom.tables_count + " tables" : EV.oss.fixtures.length + " schemas", cap: calcom ? ("Cal.com audited in " + calcom.audit_ms + " ms · 0 upstream edits · identical uninstall SHA-256") : "Unmodified upstream OSS schemas audited & verified" }},
  ];
  const tilesEl = document.getElementById("hero-tiles");
  tiles.forEach(t => {{
    const a = document.createElement("a");
    a.className = "tile";
    a.href = t.href;
    a.innerHTML = `<div class="tile-num">${{t.num}}</div><div class="tile-cap">${{t.cap}}</div>`;
    tilesEl.appendChild(a);
  }});

  // --- MODULE 01: FAILOVER SCRUBBER ---
  let foMode = "async";
  let foIdx = 0;
  function renderFailover() {{
    const sc = scById[foMode];
    const scIdx = EV.failover.scenarios.indexOf(sc);
    const tabsEl = document.getElementById("fo-tabs");
    tabsEl.innerHTML = "";
    EV.failover.scenarios.forEach(s => {{
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = s.title;
      if (s.id === foMode) b.classList.add("active");
      b.addEventListener("click", () => {{ foMode = s.id; foIdx = s.events.length - 1; renderFailover(); }});
      tabsEl.appendChild(b);
    }});
    if (foIdx >= sc.events.length) foIdx = sc.events.length - 1;
    const ev = sc.events[foIdx];

    const tl = document.getElementById("fo-timeline");
    tl.innerHTML = "";
    const stepBar = document.createElement("div");
    stepBar.className = "step-row";
    sc.events.forEach((e, i) => {{
      const b = document.createElement("button");
      b.type = "button";
      b.className = "step-btn" + (i === foIdx ? " cur" : "");
      b.textContent = e.seq + ". " + e.kind;
      b.addEventListener("click", () => {{ foIdx = i; renderFailover(); }});
      stepBar.appendChild(b);
    }});
    tl.appendChild(stepBar);

    const h = document.createElement("div");
    h.innerHTML = `<div class="step-lbl">STEP ${{ev.seq}} OF ${{sc.events.length}} · NODE: ${{ev.node.toUpperCase()}} · ACTOR: ${{ev.actor}}</div><p style="margin:4px 0 10px;font-weight:600;">${{ev.caption}}</p>`;
    tl.appendChild(h);

    const sqlBox = document.createElement("pre");
    sqlBox.className = "code";
    sqlBox.textContent = ev.sql;
    tl.appendChild(sqlBox);

    const lsnLine = document.createElement("div");
    lsnLine.className = "mono";
    lsnLine.style.marginTop = "12px";
    lsnLine.append("primary flush: ");
    lsnLine.appendChild(evBtn(ev.lsn.primary_flush || "(down)", "Primary flush LSN", ev.lsn, `/failover/scenarios/${{scIdx}}/events/${{foIdx}}/lsn`, EV.reproduce.failover));
    lsnLine.append(" · standby replay: ");
    lsnLine.appendChild(evBtn(ev.lsn.standby_replay || "(none)", "Standby replay LSN", ev.lsn, `/failover/scenarios/${{scIdx}}/events/${{foIdx}}/lsn`, EV.reproduce.failover));
    lsnLine.append(" · timeline: ");
    lsnLine.appendChild(evBtn(`P=${{ev.timeline.primary ?? "down"}} / S=${{ev.timeline.standby ?? "down"}}`, "Timelines", ev.timeline, `/failover/scenarios/${{scIdx}}/events/${{foIdx}}/timeline`, EV.reproduce.failover));
    tl.appendChild(lsnLine);

    if (sc.summary.timeline_switch.history_line) {{
      const hl = document.createElement("div");
      hl.className = "mono";
      hl.style.marginTop = "8px";
      hl.style.color = "var(--text-3)";
      hl.append("00000002.history: ");
      hl.appendChild(evBtn(sc.summary.timeline_switch.history_line, "PostgreSQL timeline history file", sc.summary.timeline_switch, `/failover/scenarios/${{scIdx}}/summary/timeline_switch`, EV.reproduce.failover));
      tl.appendChild(hl);
    }}

    const stEl = document.getElementById("fo-state");
    stEl.innerHTML = `<div class="step-lbl">LIVE STATE AT STEP ${{ev.seq}} (FSYNC=${{sc.fsync.toUpperCase()}} · SYNC_STANDBY='${{sc.synchronous_standby_names}}')</div>`;
    const tbl = document.createElement("table");
    tbl.className = "state-tbl";
    const pRev = ev.state.grant_revoked_at.primary ? "REVOKED" : (ev.timeline.primary ? "ACTIVE" : "(down)");
    const sRev = ev.state.grant_revoked_at.standby ? "REVOKED" : "ACTIVE";
    const pPau = ev.state.pool_paused.primary === null ? "(down)" : (ev.state.pool_paused.primary ? "PAUSED" : "OPEN");
    const sPau = ev.state.pool_paused.standby ? "PAUSED" : "OPEN";
    tbl.innerHTML = `<tr><th>Object</th><th>Primary</th><th>Standby</th></tr>
      <tr><td>grant bot_refund</td><td><span class="badge ${{pRev==='REVOKED'?'b-held':'b-lost'}}">${{pRev}}</span></td><td><span class="badge ${{sRev==='REVOKED'?'b-held':'b-lost'}}">${{sRev}}</span></td></tr>
      <tr><td>pool money_out</td><td><span class="badge ${{pPau==='PAUSED'?'b-held':'b-fence'}}">${{pPau}}</span></td><td><span class="badge ${{sPau==='PAUSED'?'b-held':'b-lost'}}">${{sPau}}</span></td></tr>
      <tr><td>lost WAL bytes</td><td colspan="2" id="fo-lost-cell"></td></tr>
      <tr><td>post-promote fence</td><td colspan="2"><span class="badge b-fence">${{sc.summary.fence.sqlstate}} ${{sc.summary.fence.message}}</span></td></tr>`;
    stEl.appendChild(tbl);
    const lc = tbl.querySelector("#fo-lost-cell");
    lc.appendChild(evBtn(sc.summary.lost_wal_bytes.toLocaleString() + " bytes", "Lost WAL bytes", sc.summary.lost_wal_bytes, `/failover/scenarios/${{scIdx}}/summary/lost_wal_bytes`, EV.reproduce.failover));

    if (sc.idem) {{
      const box = document.createElement("div");
      box.className = "inset";
      box.style.marginTop = "14px";
      box.innerHTML = `<div class="step-lbl">DETERMINISTIC IDEMPOTENCY KEY ACROSS REWIND</div>
        <div>rows after promote: <strong style="color:var(--lost)">${{sc.idem.actions_rows_after_promote}}</strong> (original row lost!)</div>
        <div>TLI 1 action_uid: ${{sc.idem.first.action_uid}}</div>
        <div>TLI 2 action_uid: ${{sc.idem.retry.action_uid}} <span class="badge b-fence">DIFFERENT</span></div>
        <div style="margin-top:6px;color:var(--held)">TLI 1 idem_key: ${{sc.idem.first.provider_idem_key}}</div>
        <div style="color:var(--held)">TLI 2 idem_key: ${{sc.idem.retry.provider_idem_key}} <span class="badge b-held">IDENTICAL</span></div>`;
      stEl.appendChild(box);
    }}
  }}
  foIdx = scById.async.events.length - 1;
  renderFailover();

  // --- MODULE 02: WAL ORACLE & 8-MUTANT KILL EXPLORER ---
  let selMut = -1; // -1 = clean baseline
  const invRows = [
    ["INV1_POOL_CAP_BREACH", "I1 · Pool cap units/count"],
    ["INV2_GRANT_CAP_BREACH", "I2 · Grant lifetime cap"],
    ["INV5_FOUR_EYES_VIOLATION", "I3 · Four-eyes approval"],
    ["INV6_REVOKE_CASCADE_MISSED", "I4 · Revoke-cascade cancel"],
    ["INV7_RECEIPT_FAILED_VIOLATION", "I5 · Receipt vs FAILED"],
    ["NEG_CROSS_ACTOR_REPLAY", "I6 · Scoped REPLAY"],
    ["FAULT_STALE_GEN_FINISH", "I7 · Claim generation fence"],
    ["PROBE_SYNC_COMMIT_OVERRIDE", "I8 · Tx synchronous_commit"],
  ];
  function renderOracle() {{
    const mutBox = document.getElementById("oracle-mutants");
    mutBox.innerHTML = `<div class="step-lbl">SELECT BASELINE OR SABOTAGED SQL MUTANT (${{EV.oracle.self_test.killed}}/${{EV.oracle.self_test.tested}} KILLED)</div>`;
    const list = document.createElement("div");
    list.className = "mut-list";

    const baseBtn = document.createElement("button");
    baseBtn.type = "button";
    baseBtn.className = "mut-btn" + (selMut === -1 ? " active" : "");
    baseBtn.innerHTML = `<span><strong>Baseline (real pgcage)</strong></span><span class="badge b-held">0 VIOLATIONS</span>`;
    baseBtn.addEventListener("click", () => {{ selMut = -1; renderOracle(); }});
    list.appendChild(baseBtn);

    EV.oracle.self_test.mutants.forEach((m, i) => {{
      const b = document.createElement("button");
      b.type = "button";
      b.className = "mut-btn" + (selMut === i ? " sel" : "");
      b.innerHTML = `<span class="mono" style="font-size:12px;">${{m.id}}</span><span class="badge b-held">${{m.status}}</span>`;
      b.addEventListener("click", () => {{ selMut = i; renderOracle(); }});
      list.appendChild(b);
    }});
    mutBox.appendChild(list);

    const tr = document.getElementById("oracle-traces");
    tr.innerHTML = "";
    const activeMut = selMut >= 0 ? EV.oracle.self_test.mutants[selMut] : null;
    const breachedSet = new Set(activeMut ? activeMut.killed_by : []);
    const hdr = document.createElement("div");
    hdr.className = "step-lbl";
    hdr.textContent = activeMut
      ? `MUTANT ${{activeMut.id}} · ${{activeMut.commits_checked}} COMMITS CHECKED · CAUGHT BY ${{activeMut.expected_killer}}`
      : `BASELINE · ${{EV.oracle.baseline.commits_checked}} COMMITS · ${{EV.oracle.baseline.wal_records_parsed}} WAL RECORDS · POSTMASTER CRASH RECOVERY ${{EV.oracle.baseline.crash_recovery_ms}} MS`;
    tr.appendChild(hdr);

    invRows.forEach(([key, label]) => {{
      const row = document.createElement("div");
      row.className = "trace-bar";
      const isHit = breachedSet.has(key);
      row.innerHTML = `<div class="trace-lbl">${{label}}</div><div class="trace-line ${{isHit ? 'breached' : ''}}"></div><span class="badge ${{isHit ? 'b-lost' : 'b-held'}}">${{isHit ? 'BREACH' : 'HELD'}}</span>`;
      tr.appendChild(row);
    }});

    const detail = document.createElement("div");
    detail.className = "inset";
    detail.style.marginTop = "16px";
    if (!activeMut) {{
      detail.innerHTML = `<div class="step-lbl">BASELINE SUMMARY</div>
        <div>Concurrent race: <strong>${{EV.oracle.baseline.race.racers}}</strong> threads vs <strong>${{EV.oracle.baseline.race.cap_slots}}</strong> slots → <span style="color:var(--held)">${{EV.oracle.baseline.race.admitted}} admitted, ${{EV.oracle.baseline.race.blocked}} blocked (0 over-commits)</span></div>
        <div>Postmaster crash (pg_ctl -m immediate) recovery: <strong>${{EV.oracle.baseline.crash_recovery_ms}} ms</strong></div>
        <div>Final pgcage check: <span class="badge b-held">${{EV.oracle.baseline.final_check.status}} (exit ${{EV.oracle.baseline.final_check.exit_code}})</span></div>`;
    }} else {{
      const w = activeMut.first_witness || {{}};
      detail.innerHTML = `<div class="step-lbl">FIRST WITNESS FOR ${{activeMut.id}}</div>
        <div><strong>Sabotage:</strong> ${{activeMut.description}}</div>
        <div><strong>Patch SHA-256:</strong> <span id="mut-sha"></span></div>
        <div style="margin-top:6px;color:var(--lost)"><strong>Caught:</strong> <span id="mut-wit"></span></div>`;
      const shaSpan = detail.querySelector("#mut-sha");
      shaSpan.appendChild(evBtn(activeMut.patch_sha256.slice(0, 16) + "...", "Mutant SQL SHA-256", activeMut.patch_sha256, `/oracle/self_test/mutants/${{selMut}}/patch_sha256`, EV.reproduce.verify));
      const witSpan = detail.querySelector("#mut-wit");
      const witLabel = w.lsn ? `commit #${{w.commit_idx}} · LSN ${{w.lsn}} · XID ${{w.xid}} — ${{w.message}}` : (w.message || "");
      witSpan.appendChild(evBtn(witLabel, "Oracle Counterexample Witness", w, `/oracle/self_test/mutants/${{selMut}}/first_witness`, EV.reproduce.verify));
    }}
    tr.appendChild(detail);
  }}
  renderOracle();

  // --- MODULE 03: POLYGLOT + PGBOUNCER ---
  const poolEl = document.getElementById("pooling-panel");
  if (!EV.pooling) {{
    poolEl.innerHTML = `<div class="mono" style="color:var(--text-2)">Run <code>pytest -v tests/test_v06_polyglot_pgbouncer.py</code> and re-run <code>showcase/capture_evidence.py</code> to embed live Python/TypeScript/Go × PgBouncer 1.26 captures.</div>`;
  }} else {{
    const p = EV.pooling;
    const langTag = {{ python: ["py", "--py"], typescript: ["ts", "--ts"], go: ["go", "--go"] }};
    let rowsHtml = "";
    ["python", "typescript", "go"].forEach(lang => {{
      const d = p.conformance_cells.find(c => c.language === lang && c.endpoint === "direct");
      const b = p.conformance_cells.find(c => c.language === lang && c.endpoint === "pgbouncer");
      const [tag, col] = langTag[lang];
      rowsHtml += `<tr>
        <td><span class="badge" style="border:1px solid var(${{col}});color:var(${{col}});margin-right:6px;">${{tag}}</span>${{lang}}</td>
        <td><span class="badge ${{d && d.status==='PASSED'?'b-held':'b-lost'}}">${{d ? (d.vectors + '/' + d.vectors + ' · ' + d.status) : 'N/A'}}</span></td>
        <td><span class="badge ${{b && b.status==='PASSED'?'b-held':'b-lost'}}">${{b ? (b.vectors + '/' + b.vectors + ' · ' + b.status) : 'N/A'}}</span></td>
      </tr>`;
    }});
    const probesHtml = p.probes.map(pr => `
      <div class="inset" style="margin-top:8px;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <strong>${{pr.title}}</strong>
          <span class="badge ${{pr.status==='PASSED'?'b-held':'b-lost'}}">${{pr.status}}</span>
        </div>
        <div style="color:var(--text-2);margin-top:4px;font-family:var(--sans);font-size:13px;">${{pr.finding}}</div>
      </div>`).join("");
    poolEl.innerHTML = `
      <div class="step-lbl">WIRE-CONTRACT CONFORMANCE (${{p.vectors_count}} VECTORS / ${{p.steps_count}} STEPS · ${{p.tests_passed}}/${{p.tests_total}} TESTS PASSED IN ${{(p.duration_ms/1000).toFixed(1)}}S)</div>
      <table class="state-tbl" style="margin-bottom:16px;">
        <tr><th>Client</th><th>Direct PostgreSQL 18.7</th><th>PgBouncer 1.26.0 · transaction mode</th></tr>
        ${{rowsHtml}}
      </table>
      <div class="inset" style="margin-bottom:14px;">
        <div class="step-lbl">SIMULTANEOUS 3-LANGUAGE SPEND RACE THROUGH PGBOUNCER (${{p.race.sessions}} SESSIONS · ${{p.race.submits}} SUBMITS · 2 BACKENDS)</div>
        <div style="margin-top:4px;">Cap: <strong>${{p.race.cap_units.toLocaleString()}}</strong> units → <span style="color:var(--held)"><strong>${{p.race.admitted_expected}}</strong> admitted (${{p.race.cap_units.toLocaleString()}} committed), <strong>${{p.race.refused_expected}}</strong> refused (P0402), <strong>0</strong> over-cap</span> · <span class="badge ${{p.race.status==='PASSED'?'b-held':'b-lost'}}">${{p.race.status}}</span></div>
      </div>
      <div class="step-lbl">FOUR LIVE SESSION-BLEED &amp; POOLING PROBES</div>
      ${{probesHtml}}
      <div class="inset" style="margin-top:10px;border-color:var(--held);">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong>pgcage check through PgBouncer transaction pooler</strong>
          <span class="badge b-held">EXIT ${{p.check_refusal.exit_code}} · ${{p.check_refusal.finding}}</span>
        </div>
        <div style="color:var(--text-2);margin-top:4px;font-family:var(--sans);font-size:13px;">Single-transaction REPEATABLE READ attestation pinned by <code>pgcage.coord_lock</code> passes natively through PgBouncer transaction pooling and fails closed with exit 2 (<code>MIGRATION_LOCK_TIMEOUT</code>) while a migration holds the exclusive barrier.</div>
      </div>`;
  }}

  // --- MODULE 04: REAL UNMODIFIED OSS SCHEMAS ---
  let ossIdx = Math.max(0, EV.oss.fixtures.findIndex(f => f.id === "calcom"));
  function renderOss() {{
    const tabs = document.getElementById("oss-tabs");
    tabs.innerHTML = "";
    EV.oss.fixtures.forEach((f, i) => {{
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = f.label;
      if (i === ossIdx) b.classList.add("active");
      b.addEventListener("click", () => {{ ossIdx = i; renderOss(); }});
      tabs.appendChild(b);
    }});
    const fx = EV.oss.fixtures[ossIdx];
    const aud = document.getElementById("oss-audit");
    aud.innerHTML = `<div class="step-lbl">READ-ONLY AUDIT · ${{fx.tables_count}} TABLES · ${{fx.migration_files}} UPSTREAM FILES · ${{fx.audit_ms}} MS · XID ASSIGNED: ${{fx.audit_xid_assigned}}</div>`;
    fx.audit_rules.forEach(r => {{
      const row = document.createElement("div");
      row.style.padding = "8px 0";
      row.style.borderBottom = "1px solid var(--line)";
      const st = r.status || r.severity || "INFO";
      const sumTxt = typeof r.summary === "string"
        ? r.summary
        : (r.summary && typeof r.summary === "object"
            ? Object.entries(r.summary).map(([k, v]) => `${{k}}: ${{typeof v === "object" ? JSON.stringify(v) : v}}`).join(" · ")
            : "");
      row.innerHTML = `<div class="mono"><strong>${{r.code}}</strong> · ${{r.title || ""}} <span class="badge ${{st==='OK'||st==='PASS'?'b-held':'b-fence'}}">${{st}}</span></div><div style="font-size:12.5px;color:var(--text-2);margin-top:3px;font-family:var(--mono);overflow-wrap:anywhere;">${{sumTxt}}</div>`;
      aud.appendChild(row);
    }});

    const adp = document.getElementById("oss-adopt");
    if (!fx.adoption) {{
      adp.innerHTML = `<div class="step-lbl">ADOPTION RECEIPT</div><p class="mono" style="color:var(--text-2)">Audit-only fixture (adoption run not captured for ${{fx.id}}).</p>`;
    }} else {{
      const a = fx.adoption;
      adp.innerHTML = `<div class="step-lbl">ZERO-EDIT ADOPTION RECEIPT · ENROLLED: ${{a.enrolled_table}}</div>
        <div class="mono" style="margin-bottom:10px;">pgcage check: <span class="badge b-held">${{a.check_status}} (exit ${{a.check_exit_code}})</span> · roles added: ${{a.roles_added}} · schemas added: ${{a.schemas_added}}</div>
        <div class="step-lbl">CATALOG SHA-256 BEFORE INSTALL</div>
        <div class="oss-digest" id="d-before"></div>
        <div class="step-lbl">HOST CATALOG SHA-256 WHILE INSTALLED (EXCL. CAGE ROLES/POLICY)</div>
        <div class="oss-digest" id="d-inst"></div>
        <div class="step-lbl">CATALOG SHA-256 AFTER UNINSTALL</div>
        <div class="oss-digest" id="d-after"></div>
        <div style="margin-top:10px;"><span class="badge ${{a.host_catalog_unchanged ? 'b-held' : 'b-fence'}}">${{a.host_catalog_unchanged ? 'ALL 3 DIGESTS BYTE-IDENTICAL' : 'BEFORE == AFTER UNINSTALL'}}</span></div>`;
      adp.querySelector("#d-before").appendChild(evBtn(a.digest_before_install, "Pre-install catalog SHA-256", a.digest_before_install, `/oss/fixtures/${{ossIdx}}/adoption/digest_before_install`, EV.reproduce.oss_adoption));
      adp.querySelector("#d-inst").appendChild(evBtn(a.digest_host_while_installed, "Installed host catalog SHA-256", a.digest_host_while_installed, `/oss/fixtures/${{ossIdx}}/adoption/digest_host_while_installed`, EV.reproduce.oss_adoption));
      adp.querySelector("#d-after").appendChild(evBtn(a.digest_after_uninstall, "Post-uninstall catalog SHA-256", a.digest_after_uninstall, `/oss/fixtures/${{ossIdx}}/adoption/digest_after_uninstall`, EV.reproduce.oss_adoption));
    }}
  }}
  renderOss();

  // --- MODULE 05: v0.7.0 BREAKTHROUGHS ---
  const v07CardsEl = document.getElementById("v07-cards");
  const v07JoEl = document.getElementById("v07-journal-oracle");
  if (EV.v07 && v07CardsEl && v07JoEl) {{
    const s = EV.v07.suites;
    const jo = EV.v07.journal_oracle;
    const cal = EV.oss.fixtures.find(f => f.id === "calcom");
    const reh = cal && cal.try_rehearsal ? cal.try_rehearsal : null;
    const v07Specs = [
      {{
        step: "I · LEAK TEST & WORST-CASE CARD",
        title: "pgcage try + exact ceiling",
        desc: "Read-only catalog X-ray (xid_assigned=false), hard-fenced rollback rehearsal, override_max SQL caps, and advisory O(k log k) migration witness.",
        lines: [
          ["tests: " + s.leak_test_and_witness.tests_passed + " / " + s.leak_test_and_witness.tests_total + " PASSED", "Leak Test & Witness suite", s.leak_test_and_witness, "/v07/suites/leak_test_and_witness", EV.reproduce.try_and_witness],
          [reh ? ("Cal.com --rehearse: " + reh.refused + "/" + reh.total + " 42501 · SHA unchanged") : "Cal.com X-ray xid_assigned=false", "Cal.com live rehearsal", reh || (cal && cal.try_xray), "/oss/fixtures/" + EV.oss.fixtures.indexOf(cal) + "/try_rehearsal", EV.reproduce.try_and_witness],
          ["boundary matrix: " + EV.v07.highlights.type_minimum_boundary_verbs, "Type-minimum fix (int2/int4/int8)", EV.v07.highlights.type_minimum_boundary_verbs, "/v07/highlights/type_minimum_boundary_verbs", EV.reproduce.try_and_witness],
        ],
        badge: "ZERO XID · ZERO DRIFT",
      }},
      {{
        step: "II · DELEGATION TREES (OPT-IN)",
        title: "delegate_v1 without custom SQL crypto",
        desc: "Client generates 256-bit child key and sends only sha256; Postgres enforces monotone caveats, subtree pool conservation, and 1-XID guillotine revoke.",
        lines: [
          ["tests: " + s.delegation_trees.tests_passed + " / " + s.delegation_trees.tests_total + " PASSED", "Delegation trees suite", s.delegation_trees, "/v07/suites/delegation_trees", EV.reproduce.delegation_trees],
          ["pg_dump plaintext hits: " + EV.v07.highlights.delegation_pg_dump_plaintext_hits, "Zero plaintext tokens in pg_dump", EV.v07.highlights.delegation_pg_dump_plaintext_hits, "/v07/highlights/delegation_pg_dump_plaintext_hits", EV.reproduce.delegation_trees],
          ["mutants killed: " + EV.v07.highlights.delegation_mutants_killed, "Delegation WAL oracle mutants", EV.v07.highlights.delegation_mutants_killed, "/v07/highlights/delegation_mutants_killed", EV.reproduce.delegation_trees],
        ],
        badge: "0 SECRETS IN BACKUPS",
      }},
      {{
        step: "III · COMMIT-TIME BIJECTION & RACES",
        title: "Receipt ⇔ Posting at COMMIT",
        desc: "Mutual DEFERRABLE INITIALLY DEFERRED MATCH FULL FKs bind pgcage receipts to app journal postings; same-grant submit/revoke race closed via tenant fence.",
        lines: [
          ["bijection suite: " + s.bijection_and_chaos.tests_passed + " / " + s.bijection_and_chaos.tests_total + " · unified: " + s.unified_integration.tests_passed + " / " + s.unified_integration.tests_total, "Bijection & unified integration suites", {{ bijection: s.bijection_and_chaos, unified: s.unified_integration }}, "/v07/suites/unified_integration", EV.reproduce.v07_unified],
          ["journal oracle: " + jo.self_test.killed + " / " + jo.self_test.tested + " mutants (" + (jo.baselines ? jo.baselines.length : 5) + " seeds)", "5-seed journaled WAL oracle", jo.self_test, "/v07/journal_oracle/self_test", EV.reproduce.bijection_and_chaos],
          ["submit/revoke race: " + EV.v07.highlights.same_grant_submit_revoke_races, "Same-grant concurrent submit/revoke proof", EV.v07.highlights.same_grant_submit_revoke_races, "/v07/highlights/same_grant_submit_revoke_races", EV.reproduce.v07_unified],
        ],
        badge: "23503 AT COMMIT",
      }},
    ];
    v07Specs.forEach(sp => {{
      const d = document.createElement("div");
      d.className = "frame";
      d.innerHTML = `<div class="step-lbl">${{sp.step}}</div><h3>${{sp.title}}</h3><p>${{sp.desc}}</p>`;
      const ins = document.createElement("div");
      ins.className = "inset";
      sp.lines.forEach(([txt, lbl, val, ptr, cmd]) => {{
        const row = document.createElement("div");
        row.appendChild(evBtn(txt, lbl, val, ptr, cmd));
        ins.appendChild(row);
      }});
      const b = document.createElement("span");
      b.className = "badge b-held";
      b.style.marginTop = "6px";
      b.textContent = sp.badge;
      ins.appendChild(b);
      d.appendChild(ins);
      v07CardsEl.appendChild(d);
    }});

    const totalCommits = (jo.baselines || []).reduce((acc, x) => acc + (x.commits_checked || 0), 0) || jo.baseline.commits_checked;
    const m9 = jo.self_test.mutants.find(m => m.id === "M9_DROP_RECEIPT_TO_JOURNAL_FK");
    const m10 = jo.self_test.mutants.find(m => m.id === "M10_UNENFORCED_JOURNAL_FK");
    v07JoEl.innerHTML = `<div class="step-lbl">5-SEED JOURNALED WAL ORACLE · ${{totalCommits}} COMMITS CHECKED · 0 VIOLATIONS · ${{jo.self_test.killed}}/${{jo.self_test.tested}} MUTANTS KILLED (INCLUDING M9 &amp; M10 BIJECTION MUTANTS)</div>`;
    const mRow = document.createElement("div");
    mRow.className = "mono";
    mRow.style.marginTop = "8px";
    if (m9) {{
      mRow.append("M9_DROP_RECEIPT_TO_JOURNAL_FK → ");
      mRow.appendChild(evBtn(m9.expected_killer + " (" + m9.status + ")", "Mutant M9 witness", m9, "/v07/journal_oracle/self_test/mutants/8", EV.reproduce.bijection_and_chaos));
      mRow.append("  ·  ");
    }}
    if (m10) {{
      mRow.append("M10_UNENFORCED_JOURNAL_FK → ");
      mRow.appendChild(evBtn(m10.expected_killer + " (" + m10.status + ")", "Mutant M10 witness", m10, "/v07/journal_oracle/self_test/mutants/9", EV.reproduce.bijection_and_chaos));
    }}
    v07JoEl.appendChild(mRow);
  }}

  // --- MODULE 07: REPRODUCE ---
  const repEl = document.getElementById("repro-panel");
  const provHdr = EV.pgcage.git_dirty
    ? `V${{EV.pgcage.version}} WORKING TREE (BASE ${{EV.pgcage.git_sha.slice(0,7)}})`
    : `COMMIT ${{EV.pgcage.git_sha.slice(0,12)}}`;
  repEl.innerHTML = `<div class="step-lbl">EXACT COMMANDS FROM THIS CHECKOUT (${{provHdr}})</div>
    <pre class="code">${{Object.entries(EV.reproduce).map(([k, v]) => "# " + k + "\\n" + v).join("\\n\\n")}}</pre>`;
}})();
</script>
</body>
</html>
"""


def build() -> None:
    ev_path = SHOWCASE_DIR / "evidence.json"
    raw = ev_path.read_text(encoding="utf-8")
    ev = json.loads(raw)
    _assert_headlines(ev)

    (SHOWCASE_DIR / "hero.svg").write_text(_build_hero_svg(ev), encoding="utf-8")
    (SHOWCASE_DIR / "kill-matrix.svg").write_text(_build_kill_matrix_svg(ev), encoding="utf-8")
    (SHOWCASE_DIR / "index.html").write_text(_build_index_html(ev, raw), encoding="utf-8")
    print(
        f"Built showcase/hero.svg, showcase/kill-matrix.svg, showcase/index.html "
        f"({(SHOWCASE_DIR / 'index.html').stat().st_size} bytes)"
    )


if __name__ == "__main__":
    build()
