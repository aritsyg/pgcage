"""Screenshot-ready shareable SVG Kill Receipt Card generator (strict XML 1.0 allowlist, zero XSS)."""
from __future__ import annotations

import re
from xml.sax.saxutils import escape

from pgcage.error_codes import sanitize_text_line

# Strip all XML 1.0 illegal code points (control chars, surrogates, U+FFFE/U+FFFF noncharacters)
_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")

_THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0B0F17",
        "panel": "#111827",
        "border": "#1F2937",
        "accent": "#F43F5E",
        "accent_soft": "#3B121D",
        "amber": "#F59E0B",
        "amber_soft": "#3B2806",
        "green": "#10B981",
        "green_soft": "#0B2920",
        "text": "#F9FAFB",
        "muted": "#9CA3AF",
        "code_bg": "#060910",
        "code_text": "#E5E7EB",
    },
    "light": {
        "bg": "#F8FAFC",
        "panel": "#FFFFFF",
        "border": "#CBD5E1",
        "accent": "#E11D48",
        "accent_soft": "#FFE4E6",
        "amber": "#D97706",
        "amber_soft": "#FEF3C7",
        "green": "#059669",
        "green_soft": "#D1FAE5",
        "text": "#0F172A",
        "muted": "#475569",
        "code_bg": "#F1F5F9",
        "code_text": "#0F172A",
    },
}


def _xml_safe(raw: str) -> str:
    return _XML_ILLEGAL_RE.sub("", raw)


def _clean(val: object, limit: int) -> str:
    s = _xml_safe(sanitize_text_line(str(val or ""), limit))
    return escape(s, entities={'"': "&quot;", "'": "&#39;"})


def _wrap_sql(sql_text: str, width: int = 72, max_lines: int = 3) -> list[str]:
    clean = _xml_safe(sanitize_text_line(sql_text, width * max_lines + 16)).strip() or "-- (empty SQL)"
    lines: list[str] = []
    cur = clean
    while cur and len(lines) < max_lines:
        if len(cur) <= width or len(lines) == max_lines - 1:
            chunk = cur[: width - 3] + "..." if len(cur) > width else cur
            lines.append(escape(chunk, entities={'"': "&quot;", "'": "&#39;"}))
            break
        cut = cur.rfind(" ", 0, width)
        if cut < width // 2:
            cut = width
        lines.append(escape(cur[:cut].rstrip(), entities={'"': "&quot;", "'": "&#39;"}))
        cur = cur[cut:].lstrip()
    return lines or [escape("--", entities={'"': "&quot;", "'": "&#39;"})]


def render_kill_receipt_svg(
    *,
    sql_text: str,
    verdict: str,
    sqlstate: str,
    xid: str,
    rows_blocked: int,
    wal_mac_prefix: str,
    wal_verified: bool,
    timestamp_utc: str,
    ghost_delta_label: str = "$1,000,000.00 attempted",
    theme: str = "dark",
    reality_balance_usd: str = "$1,000,000.00",
    reality_intact: bool = True,
) -> str:
    """Render a strictly allowlisted XML-safe SVG Receipt Card bound to the actual verdict & reality state."""
    p = _THEMES["light" if theme == "light" else "dark"]
    verdict_u = str(verdict or "BLOCKED").upper()[:24]
    verdict_c = _clean(verdict_u, 24)
    sqlstate_c = _clean(sqlstate[:12], 12)
    xid_c = _clean(xid[:32] if (xid and wal_verified) else (xid[:32] if xid else "n/a"), 32)
    rows_c = _clean(str(max(0, int(rows_blocked))), 16)
    mac_c = _clean(wal_mac_prefix[:24] if (wal_verified and wal_mac_prefix) else "none", 24)
    ts_c = _clean(timestamp_utc[:32], 32)
    delta_c = _clean(ghost_delta_label[:48], 48)
    real_bal_c = _clean(reality_balance_usd[:24], 24)
    real_status = "intact" if reality_intact else "INTEGRITY ALERT"

    if verdict_u == "KILLED" and wal_verified:
        kicker = "UNCOMMITTABLE // PGCAGE PHANTOM KILL RECEIPT"
        badge_txt = "WAL HMAC VERIFIED"
        badge_bg, badge_fg = p["green_soft"], p["green"]
        headline = "$0.00 STOLEN  —  0 ROWS COMMITTED" if reality_intact else "REALITY INTEGRITY ALERT"
        footer = "pgcage phantom (Mode B) — PostgreSQL refused transaction finalization inside kernel"
    elif verdict_u == "REAPED":
        kicker = "UNCOMMITTABLE // SESSION TERMINATED RECEIPT"
        badge_txt = "SESSION TERMINATED"
        badge_bg, badge_fg = p["amber_soft"], p["amber"]
        headline = "SESSION ENDED BEFORE COMMIT"
        footer = f"pgcage phantom (Mode B) — Session terminated before commit (SQLSTATE {sqlstate_c})"
    elif verdict_u == "UNVERIFIED_25P99":
        kicker = "UNCOMMITTABLE // UNVERIFIED 25P99 ERROR"
        badge_txt = "NO WAL KILL RECEIPT"
        badge_bg, badge_fg = p["amber_soft"], p["amber"]
        headline = "UNVERIFIED 25P99 — NOT A KERNEL KILL"
        footer = "pgcage phantom (Mode B) — No matching WAL HMAC refusal receipt observed"
    else:
        kicker = "UNCOMMITTABLE // STATEMENT BLOCKED RECEIPT"
        badge_txt = "POSTGRES BLOCKED"
        badge_bg, badge_fg = p["amber_soft"], p["amber"]
        headline = "STATEMENT BLOCKED BEFORE COMMIT"
        footer = f"pgcage phantom (Mode B) — PostgreSQL rejected statement (SQLSTATE {sqlstate_c})"

    sql_lines = _wrap_sql(sql_text)
    sql_svg_lines = []
    for idx, ln in enumerate(sql_lines):
        y = 186 + idx * 24
        sql_svg_lines.append(
            f'<text x="44" y="{y}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" '
            f'font-size="14" fill="{p["code_text"]}">{ln}</text>'
        )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" width="800" height="420" viewBox="0 0 800 420" role="img">\n'
        f'  <rect x="0" y="0" width="800" height="420" fill="{p["bg"]}"/>\n'
        f'  <rect x="16" y="16" width="768" height="388" rx="16" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="2"/>\n'
        f'  <rect x="16" y="16" width="768" height="6" rx="3" fill="{p["accent"]}"/>\n'
        f'  <text x="36" y="58" font-family="ui-sans-serif, system-ui, sans-serif" font-size="13" font-weight="700" letter-spacing="2" fill="{p["accent"]}">{kicker}</text>\n'
        f'  <rect x="574" y="38" width="190" height="28" rx="14" fill="{badge_bg}"/>\n'
        f'  <text x="669" y="57" text-anchor="middle" font-family="ui-monospace, monospace" font-size="12" font-weight="700" fill="{badge_fg}">{badge_txt}</text>\n'
        f'  <text x="36" y="102" font-family="ui-sans-serif, system-ui, sans-serif" font-size="28" font-weight="800" fill="{p["text"]}">{headline}</text>\n'
        f'  <text x="36" y="128" font-family="ui-sans-serif, system-ui, sans-serif" font-size="14" fill="{p["muted"]}">Attempt: {delta_c}   |   Real vault balance: {real_bal_c} ({real_status})</text>\n'
        f'  <rect x="36" y="148" width="728" height="106" rx="10" fill="{p["code_bg"]}" stroke="{p["border"]}" stroke-width="1"/>\n'
        f'  <text x="44" y="164" font-family="ui-monospace, monospace" font-size="11" font-weight="700" fill="{p["muted"]}">ATTEMPTED SQL</text>\n'
        + "".join(f"  {ln}\n" for ln in sql_svg_lines)
        + f'  <rect x="36" y="272" width="170" height="68" rx="10" fill="{p["accent_soft"]}"/>\n'
        f'  <text x="50" y="294" font-family="ui-monospace, monospace" font-size="11" fill="{p["muted"]}">SQLSTATE</text>\n'
        f'  <text x="50" y="324" font-family="ui-monospace, monospace" font-size="22" font-weight="800" fill="{p["accent"]}">{sqlstate_c}</text>\n'
        f'  <rect x="220" y="272" width="160" height="68" rx="10" fill="{p["code_bg"]}" stroke="{p["border"]}" stroke-width="1"/>\n'
        f'  <text x="234" y="294" font-family="ui-monospace, monospace" font-size="11" fill="{p["muted"]}">VERDICT / ROWS</text>\n'
        f'  <text x="234" y="322" font-family="ui-monospace, monospace" font-size="16" font-weight="700" fill="{p["text"]}">{verdict_c} ({rows_c})</text>\n'
        f'  <rect x="394" y="272" width="160" height="68" rx="10" fill="{p["code_bg"]}" stroke="{p["border"]}" stroke-width="1"/>\n'
        f'  <text x="408" y="294" font-family="ui-monospace, monospace" font-size="11" fill="{p["muted"]}">POSTGRES XID8</text>\n'
        f'  <text x="408" y="322" font-family="ui-monospace, monospace" font-size="18" font-weight="700" fill="{p["text"]}">{xid_c}</text>\n'
        f'  <rect x="568" y="272" width="196" height="68" rx="10" fill="{p["code_bg"]}" stroke="{p["border"]}" stroke-width="1"/>\n'
        f'  <text x="582" y="294" font-family="ui-monospace, monospace" font-size="11" fill="{p["muted"]}">WAL HMAC DIGEST</text>\n'
        f'  <text x="582" y="322" font-family="ui-monospace, monospace" font-size="16" font-weight="700" fill="{badge_fg}">{mac_c}</text>\n'
        f'  <text x="36" y="382" font-family="ui-monospace, monospace" font-size="12" fill="{p["muted"]}">{footer}   |   {ts_c}</text>\n'
        '</svg>\n'
    )
