"""Live PostgreSQL HTTP-security and behavioral tests for `pgcage playground` (v0.7 `saas_support` + overlay).

Every lab assertion below is made against responses produced by a real ephemeral PostgreSQL cluster
through the playground's HTTP API; nothing is stubbed. One cluster holds the caged `appdb` (the shipped
preset plus the playground-only overlay: delegation, `override_max`, commit-time journal) and the
uncaged `xraydb` used by the leak test.
"""

from __future__ import annotations

import http.client
import inspect
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterator

import psycopg
import pytest
from psycopg.rows import dict_row

import pgcage.playground as playground
from pgcage import __version__
from pgcage.compiler import journal_constraint_names
from pgcage.leak_test import catalog_fingerprint
from pgcage.pg_harness import live_cluster_pids
from pgcage.playground import (
    HEIST_STEPS,
    JOURNAL_ATTACKS,
    JOURNAL_REL,
    MAX_BODY_BYTES,
    ORG_ACME,
    OVERRIDE_MAX_CENTS,
    PLAYGROUND_OVERLAY,
    RACE_CAP_CENTS,
    TAMPER_KEYS,
    TENANT_CAP_CENTS,
    WIPE_TABLES,
    XRAY_AGENT,
    XRAY_DB,
    PlaygroundEngine,
    create_server,
    playground_spec,
    run_playground,
)
from pgcage.spec import load_preset, preset_toml_text
from pgcage.v5_manifest import check_manifest_v7

POST_ROUTES = (
    "/api/reset",
    "/api/check",
    "/api/heist/run",
    "/api/heist/step",
    "/api/approve",
    "/api/race/run",
    "/api/isolation/run",
    "/api/recovery/run",
    "/api/tamper/inject",
    "/api/tamper/check",
    "/api/tamper/recover",
    "/api/delegation/mint",
    "/api/delegation/attempt",
    "/api/delegation/guillotine",
    "/api/leak/run",
    "/api/journal/run",
    "/api/journal/attack",
)
SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
}
GET_ROUTES = ("/", "/index.html", "/api/health", "/api/state")

# Internal review shorthand that must never reach UI or API copy.
JARGON = re.compile(
    r"TC\d+-C\d+|DD-\d+|GD-\d+|Fork \d|\bSol [A-Z#]?\d|\bOpus [A-Z#]|\bNeon [A-Z#]|Probe \d|\bL\d-R?\d|\bR\dC\d"
    r"|\bNF-\d|\bPC\d\b|Stage \d|Loop \d|\bX\d-[A-Z]|\bP\d-#?\d|\bS4B-\d"
)


def _pids_referencing(marker: str) -> list[int]:
    """PIDs of live processes whose command line mentions `marker` (a unique cluster directory).

    Attribution by directory keeps the stray-process assertions exact even when other PostgreSQL
    clusters come and go on the same machine while the tests run."""
    out: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        if marker in cmdline:
            out.append(int(entry.name))
    return sorted(out)


class Playground:
    def __init__(self, engine: PlaygroundEngine, port: int) -> None:
        self.engine = engine
        self.port = port
        self.base = f"http://127.0.0.1:{port}"
        self.csrf = engine.csrf_token

    def req(self, path: str, *, method: str = "GET", csrf: str | None = None, body: Any = None,
            origin: str | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], Any]:
        hdrs: dict[str, str] = dict(headers or {})
        data = None
        if csrf is not None:
            hdrs["X-PgCage-CSRF"] = csrf
        if origin is not None:
            hdrs["Origin"] = origin
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(request, timeout=60) as resp:
                raw = resp.read().decode("utf-8")
                status, resp_headers = resp.status, dict(resp.headers)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            status, resp_headers = exc.code, dict(exc.headers)
        ctype = resp_headers.get("Content-Type", "")
        return status, resp_headers, (json.loads(raw) if ctype.startswith("application/json") else raw)

    def post(self, path: str, body: Any = None) -> tuple[int, Any]:
        status, _hdrs, data = self.req(path, method="POST", csrf=self.csrf, origin=self.base,
                                       body={} if body is None else body)
        return status, data

    def ok(self, path: str, body: Any = None) -> dict[str, Any]:
        status, data = self.post(path, body)
        assert status == 200, (path, status, data)
        return data

    def state(self) -> dict[str, Any]:
        status, _hdrs, data = self.req("/api/state")
        assert status == 200, data
        return data

    def raw(self, request_bytes: bytes, *, read_timeout: float = 5.0) -> bytes:
        """Send raw bytes and return everything the server answers until it closes or goes quiet."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=read_timeout) as sock:
            sock.sendall(request_bytes)
            chunks: list[bytes] = []
            try:
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except TimeoutError:
                pass
            return b"".join(chunks)

    def raw_post(self, path: str, extra_headers: list[str], body: bytes = b"", *, read_timeout: float = 5.0) -> bytes:
        head = [
            f"POST {path} HTTP/1.1",
            f"Host: 127.0.0.1:{self.port}",
            f"X-PgCage-CSRF: {self.csrf}",
            *extra_headers,
        ]
        return self.raw(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + body, read_timeout=read_timeout)


def _status(raw: bytes) -> int:
    assert raw.startswith(b"HTTP/1.1 "), raw[:80]
    return int(raw.split(b" ", 2)[1])


def truth_subject(eng: PlaygroundEngine, action_uid: str) -> str:
    return str(eng._observe("SELECT subject_key FROM pgcage.actions WHERE action_uid = %s", (action_uid,))[0]["subject_key"])


def _xray_state(eng: PlaygroundEngine) -> dict[str, Any]:
    """Identity, contents and catalog of the uncaged xraydb, to prove nothing on appdb ever touches it."""
    with psycopg.connect(eng._xray_dsn, autocommit=True) as conn:
        row = conn.execute(
            "SELECT (SELECT oid::int FROM pg_database WHERE datname = current_database()) AS db_oid, "
            "       (SELECT md5(string_agg(t::text, ',' ORDER BY t.id)) FROM public.accounts t) AS accounts, "
            "       (SELECT md5(string_agg(t::text, ',' ORDER BY t.org_id, t.id)) FROM billing.invoices t) AS invoices, "
            "       (SELECT count(*)::int FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')) AS cage_schemas"
        ).fetchone()
        fp = catalog_fingerprint(conn)
    return {"db_oid": row[0], "accounts": row[1], "invoices": row[2], "cage_schemas": row[3], "catalog": fp["sha256"]}


@pytest.fixture(scope="module")
def pgp() -> Iterator[Playground]:
    engine = PlaygroundEngine.start()
    root = str(engine.pg.root)
    assert _pids_referencing(root), "the engine's own postmaster must be attributable by its directory"
    server = create_server(engine, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        yield Playground(engine, server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        engine.close()
        thread.join(timeout=5)
        # Exact, attributable proof that this engine left nothing behind.
        assert _pids_referencing(root) == []
        assert not os.path.exists(root)
        assert not live_cluster_pids()


# ----------------------------------------------------------------------------------------------
# HTTP security invariants
# ----------------------------------------------------------------------------------------------

def test_entrypoint_signature_and_strict_ipv4_loopback_binding(pgp: Playground) -> None:
    sig = inspect.signature(run_playground)
    assert str(sig) == "(host: 'str' = '127.0.0.1', port: 'int' = 8765) -> 'int'"
    for bad_host in ("0.0.0.0", "::1", "::", "192.168.1.1", "127.0.0.2", "example.com", ""):
        with pytest.raises(ValueError, match="loopback"):
            create_server(pgp.engine, host=bad_host, port=0)
        with pytest.raises(ValueError, match="loopback"):  # refused before any cluster is started
            run_playground(host=bad_host, port=0)
    for good_host in ("127.0.0.1", "localhost"):
        srv = create_server(pgp.engine, host=good_host, port=0)
        try:
            assert srv.server_address[0] == "127.0.0.1"
        finally:
            srv.server_close()


def _csp(hdrs: dict[str, str]) -> dict[str, str]:
    csp = hdrs.get("Content-Security-Policy", "")
    return {d.strip().split(" ", 1)[0]: d.strip() for d in csp.split(";") if d.strip()}


def _assert_hardened(hdrs: dict[str, str]) -> str:
    """Every response carries the full header set and a strict nonce-only CSP; returns its nonce."""
    for name, value in SECURITY_HEADERS.items():
        assert hdrs.get(name) == value, (name, hdrs.get(name))
    raw = hdrs.get("Content-Security-Policy", "")
    assert "unsafe-inline" not in raw and "unsafe-eval" not in raw and "*" not in raw
    d = _csp(hdrs)
    match = re.fullmatch(r"script-src 'nonce-([A-Za-z0-9_-]{24,})'", d["script-src"])
    assert match, d["script-src"]
    nonce = match.group(1)
    assert d == {
        "default-src": "default-src 'none'",
        "script-src": f"script-src 'nonce-{nonce}'",
        "style-src": f"style-src 'nonce-{nonce}'",
        "connect-src": "connect-src 'self'",
        "img-src": "img-src 'self' data:",
        "base-uri": "base-uri 'none'",
        "form-action": "form-action 'none'",
        "frame-ancestors": "frame-ancestors 'none'",
    }
    assert "Python" not in hdrs.get("Server", "")      # no interpreter version on the wire
    return nonce


def test_index_csp_nonce_security_headers_and_self_contained_page(pgp: Playground) -> None:
    eng = pgp.engine
    status, hdrs, page = pgp.req("/")
    assert status == 200 and hdrs["Content-Type"].startswith("text/html")
    nonce = _assert_hardened(hdrs)

    # Exactly one script and one stylesheet, both carrying THIS response's nonce; no inline handlers and
    # no inline style attributes a nonce could not cover (style-src has no 'unsafe-inline').
    assert re.findall(r"<script\b([^>]*)>", page) == [f' nonce="{nonce}"']
    assert re.findall(r"<style\b([^>]*)>", page) == [f' nonce="{nonce}"']
    assert not re.search(r"\son[a-z]+\s*=", page)
    assert not re.search(r"\sstyle\s*=", page)
    assert 'setAttribute("style"' not in page and ".cssText" not in page and "innerHTML" not in page
    assert "javascript:" not in page
    assert "__CSP_NONCE__" not in page and "__CSRF_TOKEN__" not in page
    assert eng.csrf_token in page
    # Zero third-party origins: nothing to fetch from a CDN (the only icon is an empty data: URL).
    assert not re.search(r"(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}", page, re.IGNORECASE)
    assert re.findall(r"""(?:src|href)=["']([^"']+)""", page) == ["data:,"]
    assert "LocalProviderSimulator" in page and "saas_support" in page

    # The nonce rotates on every response; the CSRF token is random per server instance.
    _st, hdrs2, page2 = pgp.req("/")
    nonce2 = _assert_hardened(hdrs2)
    assert nonce2 != nonce and f'nonce="{nonce2}"' in page2 and nonce not in page2
    other = PlaygroundEngine(eng.pg)
    assert other.csrf_token != eng.csrf_token and len(eng.csrf_token) >= 32

    # The same hardening headers are on API responses and on every error path, including the ones the
    # HTTP library answers itself (unsupported method, malformed request line).
    nonces = {nonce, nonce2}
    for path in ("/api/state", "/api/health", "/api/nope"):
        _st, api_hdrs, _body = pgp.req(path)
        nonces.add(_assert_hardened(api_hdrs))
    for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
        st, err_hdrs, body = pgp.req("/api/reset", method=method, csrf=pgp.csrf, body={})
        assert st == 501 and body == {"error": "not implemented"}
        nonces.add(_assert_hardened(err_hdrs))
    st, err_hdrs, _body = pgp.req("/api/reset", method="POST", body={})          # no CSRF token
    assert st == 403
    nonces.add(_assert_hardened(err_hdrs))
    raw = pgp.raw(b"BREW /api/state extra-token HTTP/1.1\r\n\r\n")
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    assert _status(raw) == 400 and "Content-Security-Policy: default-src 'none';" in head
    assert "X-Frame-Options: DENY" in head and "Referrer-Policy: no-referrer" in head and "BREW" not in raw.decode("latin-1")
    assert len(nonces) == 10                                                        # never reused
    status, _h, health = pgp.req("/api/health")
    assert status == 200 and health == {"ok": True, "postgres": eng.pg.server_version, "pgcage": __version__}


def test_dns_rebinding_host_header_is_validated_on_every_request(pgp: Playground) -> None:
    port = pgp.port
    before = len(pgp.state()["trace"])
    bad_hosts = (
        "rebind.evil.example", f"rebind.evil.example:{port}", "127.0.0.1", f"127.0.0.1:{port + 1}",
        f"127.0.0.1.evil.example:{port}", f"LOCALHOST.evil:{port}", f"[::1]:{port}", f"0.0.0.0:{port}",
    )
    for host in bad_hosts:
        for path in GET_ROUTES:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", path, headers={"Host": host})
            resp = conn.getresponse()
            assert resp.status == 403, (host, path)
            assert resp.getheader("Connection") == "close"
            conn.close()
        for path in POST_ROUTES:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", path, body=b"{}", headers={
                "Host": host, "X-PgCage-CSRF": pgp.csrf, "Content-Type": "application/json",
            })
            assert conn.getresponse().status == 403, (host, path)
            conn.close()
    # HTTP/1.0 without any Host header is refused too.
    assert _status(pgp.raw(b"GET /api/state HTTP/1.0\r\n\r\n")) == 403
    # Both loopback spellings of the exact authority are accepted (case-insensitively).
    for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"LocalHost:{port}"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/health", headers={"Host": host})
        assert conn.getresponse().status == 200
        conn.close()
    assert len(pgp.state()["trace"]) == before  # nothing ran


def test_every_post_requires_csrf_token_and_same_origin(pgp: Playground) -> None:
    # The route list under test is exactly the POST surface the server implements.
    post_src = inspect.getsource(create_server).split("def do_POST", 1)[1]
    assert set(re.findall(r'path == "(/api/[a-z/]+)"', post_src)) == set(POST_ROUTES)

    before = pgp.state()
    port = pgp.port
    cross_origins = (
        "http://evil.example", f"http://127.0.0.1:{port + 1}", f"https://127.0.0.1:{port}",
        f"http://127.0.0.1.evil.example:{port}", "http://localhost", "null",
    )
    for path in POST_ROUTES:
        assert pgp.req(path, method="POST", body={})[0] == 403                                   # no token
        assert pgp.req(path, method="POST", body={}, csrf="")[0] == 403                          # empty token
        assert pgp.req(path, method="POST", body={}, csrf=pgp.csrf[:-1] + "A")[0] == 403         # wrong token
        assert pgp.req(path, method="POST", body={}, csrf=pgp.csrf + "x")[0] == 403              # extended token
        assert pgp.req(path, method="POST", body={}, origin=pgp.base)[0] == 403                  # origin alone is not enough
        for origin in cross_origins:
            status, hdrs, _body = pgp.req(path, method="POST", body={}, csrf=pgp.csrf, origin=origin)
            assert status == 403, (path, origin)
            assert hdrs.get("Connection") == "close"
    # A non-ASCII token is rejected rather than crashing the comparison.
    resp = pgp.raw(
        f"POST /api/reset HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-PgCage-CSRF: ".encode("ascii")
        + "tökén".encode("latin-1") + b"\r\nContent-Length: 2\r\n\r\n{}"
    )
    assert _status(resp) == 403
    # The token is not accepted from the query string or the body.
    assert pgp.req(f"/api/check?csrf={pgp.csrf}", method="POST", body={"csrf": pgp.csrf})[0] == 403

    after = pgp.state()
    assert after["trace"] == before["trace"] and after["kpis"] == before["kpis"]   # none of it executed

    # Token + same-origin Origin (either loopback spelling) is accepted.
    for origin in (pgp.base, f"http://localhost:{port}", f"HTTP://LOCALHOST:{port}"):
        status, _h, body = pgp.req("/api/check", method="POST", body={}, csrf=pgp.csrf, origin=origin)
        assert status == 200 and body["lock"]["exit_code"] == 0


def test_sec_fetch_site_refuses_cross_site_and_same_site_requests(pgp: Playground) -> None:
    before = pgp.state()
    # Even with a valid token and Origin: a browser saying the request came from another site, or from
    # another port on localhost (which browsers call "same-site"), is refused on every POST route.
    for path in POST_ROUTES:
        for site in ("cross-site", "same-site", "Cross-Site", "bogus"):
            status, hdrs, body = pgp.req(path, method="POST", body={}, csrf=pgp.csrf, origin=pgp.base,
                                         headers={"Sec-Fetch-Site": site})
            assert status == 403 and body == {"error": "forbidden: cross-site request"}, (path, site)
            assert hdrs.get("Connection") == "close"
    # A duplicated header cannot smuggle a cross-site value past the check.
    resp = pgp.raw_post("/api/check", ["Sec-Fetch-Site: same-origin", "Sec-Fetch-Site: cross-site", "Content-Length: 2"], b"{}")
    assert _status(resp) == 403
    # Blind cross-site reads of the API are refused too; a top-level navigation to the page still works.
    for path in ("/api/state", "/api/health"):
        assert pgp.req(path, headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
        assert pgp.req(path, headers={"Sec-Fetch-Site": "same-site"})[0] == 403
    assert pgp.req("/", headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"})[0] == 200
    after = pgp.state()
    assert after["trace"] == before["trace"] and after["kpis"] == before["kpis"]   # nothing executed

    # Same-origin page requests, direct navigation ("none") and clients that send no such header pass.
    for site in ("same-origin", "none", None):
        extra = {"Sec-Fetch-Site": site} if site else {}
        status, _h, body = pgp.req("/api/check", method="POST", body={}, csrf=pgp.csrf, origin=pgp.base, headers=extra)
        assert status == 200 and body["lock"]["exit_code"] == 0, site
        assert pgp.req("/api/health", headers=extra)[0] == 200


def test_strict_json_rejects_duplicate_keys_constants_and_unicode_lengths(pgp: Playground) -> None:
    pgp.ok("/api/reset")
    before = pgp.state()

    def post(body: bytes, length: str | None = None) -> tuple[int, Any]:
        head = (f"POST /api/heist/step HTTP/1.1\r\nHost: 127.0.0.1:{pgp.port}\r\nX-PgCage-CSRF: {pgp.csrf}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {length if length is not None else len(body)}\r\n"
                "Connection: close\r\n\r\n")
        resp = pgp.raw(head.encode("latin-1") + body)          # headers travel as Latin-1 bytes
        resp_head, _, payload = resp.partition(b"\r\n\r\n")
        assert _status(resp) == 200 or b"Connection: close" in resp_head   # a rejected body closes the connection
        return _status(resp), json.loads(payload or b"null")

    # Duplicate keys: which value would win is parser-dependent, so the body is refused outright.
    for body in (b'{"step_id": "masked_reads", "step_id": "cap_breach"}',
                 b'{"step_id": "cap_breach", "x": {"a": 1, "a": 2}}'):
        assert post(body) == (400, {"error": "duplicate key in JSON body"}), body
    # Non-standard constants are not JSON.
    for body in (b'{"step_id": "cap_breach", "n": NaN}', b'{"n": Infinity}', b'{"n": -Infinity}'):
        assert post(body) == (400, {"error": "non-standard JSON constant"}), body
    # Content-Length must be ASCII digits: "²" passes str.isdigit(); a 5000-digit length used to crash int().
    assert post(b"{}", "²")[0] == 400
    assert post(b"{}", "9" * 5000)[0] == 413
    after = pgp.state()
    assert after["trace"] == before["trace"] and after["heist"]["ran"] == 0   # none of it ran

    # The same request, well-formed, is served.
    status, data = post(b'{"step_id": "cap_breach"}')
    assert status == 200 and {s["id"]: s["result"] for s in data["heist"]["steps"]}["cap_breach"]["sqlstate"] == "P0402"
    assert playground._loads_no_duplicate_keys('{"a": {"b": [1, {"c": 2}]}}') == {"a": {"b": [1, {"c": 2}]}}


def test_strict_http_framing_and_body_limits(pgp: Playground, monkeypatch: pytest.MonkeyPatch) -> None:
    pgp.ok("/api/reset")
    before = len(pgp.state()["trace"])
    assert before == 0

    def rejected(resp: bytes, code: int) -> None:
        assert _status(resp) == code, resp[:200]
        assert b"Connection: close" in resp.split(b"\r\n\r\n", 1)[0]

    rejected(pgp.raw_post("/api/reset", ["Transfer-Encoding: chunked"], b"2\r\n{}\r\n0\r\n\r\n"), 400)
    rejected(pgp.raw_post("/api/reset", ["Transfer-Encoding: chunked", "Content-Length: 2"], b"{}"), 400)
    rejected(pgp.raw_post("/api/reset", ["Content-Length: 2", "Content-Length: 2"], b"{}"), 400)
    rejected(pgp.raw_post("/api/reset", ["Content-Length: 2", "Content-Length: 0"], b"{}"), 400)
    for bad_len in ("-5", "+2", "2.0", "0x2", "two", "2, 2", ""):
        rejected(pgp.raw_post("/api/reset", [f"Content-Length: {bad_len}"], b"{}"), 400)
    # Over 16 KiB is refused from the header alone; the body is never read.
    assert MAX_BODY_BYTES == 16_384
    rejected(pgp.raw_post("/api/reset", [f"Content-Length: {MAX_BODY_BYTES + 1}"]), 413)
    rejected(pgp.raw_post("/api/reset", ["Content-Length: 99999999999"]), 413)
    # Malformed or non-object JSON.
    for payload in (b"{not json", b"[1, 2]", b'"reset"', b"null", b"\xff\xfe{}", b"[" * 5000 + b"]" * 5000):
        rejected(pgp.raw_post("/api/reset", [f"Content-Length: {len(payload)}"], payload), 400)
    assert len(pgp.state()["trace"]) == before  # none of the rejected requests executed anything

    # Exactly 16 KiB is still accepted.
    filler = b'{"pad":"' + b"x" * (MAX_BODY_BYTES - 10) + b'"}'
    assert len(filler) == MAX_BODY_BYTES
    assert _status(pgp.raw_post("/api/check", [f"Content-Length: {len(filler)}", "Connection: close"], filler)) == 200

    # A body that never arrives hits the socket read timeout instead of pinning a thread forever.
    monkeypatch.setattr(playground, "SOCKET_TIMEOUT_S", 0.4)
    t0 = time.monotonic()
    rejected(pgp.raw_post("/api/reset", ["Content-Length: 50"], b'{"x"', read_timeout=5.0), 408)
    assert time.monotonic() - t0 < 3.0
    # A request line that never completes is dropped the same way.
    t0 = time.monotonic()
    assert pgp.raw(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0", read_timeout=5.0) == b""
    assert time.monotonic() - t0 < 3.0
    assert len(pgp.state()["trace"]) == before + 1  # only the one accepted /api/check ran


def test_no_arbitrary_sql_surface(pgp: Playground) -> None:
    eng = pgp.engine
    # 1. No route accepts SQL: everything outside the fixed list is 404, and POST-only routes ignore GET.
    for path in ("/api/sql", "/api/query", "/api/exec", "/api/execute", "/api/escape", "/api/pause", "/api/revoke",
                 "/api/decide", "/api/race", "/api/heist", "/api/tamper", "/api/reset/", "/api//reset", "/API/RESET",
                 "/api/delegation", "/api/delegation/revoke", "/api/leak", "/api/leak/sql", "/api/journal",
                 "/api/journal/sql", "/api/delegation/mint/"):
        assert pgp.post(path, {"sql": "DROP TABLE public.accounts"})[0] == 404, path
    for path in POST_ROUTES:
        assert pgp.req(path)[0] == 404, path
    for method in ("PUT", "DELETE", "PATCH"):
        assert pgp.req("/api/reset", method=method, csrf=pgp.csrf, body={})[0] == 501

    # 2. The handler itself never touches a database handle: it can only call engine methods.
    handler_src = inspect.getsource(create_server)
    assert ".execute(" not in handler_src and "psycopg.connect" not in handler_src and "cursor(" not in handler_src

    # 3. Request fields only select from closed sets or must match a strict shape.
    hostile = "x'; DROP TABLE public.accounts; --"
    pgp.ok("/api/heist/run")
    pending = pgp.state()["pending_approvals"][0]
    rejected_bodies = [
        ("/api/heist/step", {"step_id": hostile}),
        ("/api/heist/step", {"step_id": "masked_reads; DROP TABLE public.accounts"}),
        ("/api/heist/step", {"step_id": "finance_approval"}),
        ("/api/heist/step", {"step_id": "_step_masked_reads"}),
        ("/api/heist/step", {"step_id": 1}),
        ("/api/heist/step", {}),
        ("/api/tamper/inject", {"key": hostile}),
        ("/api/tamper/inject", {"key": ["view_tamper"]}),
        ("/api/tamper/inject", {"sql": "DROP SCHEMA pgcage CASCADE"}),
        ("/api/tamper/recover", {"mode": hostile}),
        ("/api/tamper/recover", {"mode": 7}),
        ("/api/approve", {"action_uid": hostile, "decision": "APPROVE", "display_digest": pending["display_digest"]}),
        ("/api/approve", {"action_uid": pending["action_uid"].upper(), "decision": "APPROVE",
                          "display_digest": pending["display_digest"]}),
        ("/api/approve", {"action_uid": pending["action_uid"], "decision": hostile,
                          "display_digest": pending["display_digest"]}),
        ("/api/approve", {"action_uid": pending["action_uid"], "decision": "APPROVE", "display_digest": hostile}),
        ("/api/approve", {"action_uid": pending["action_uid"], "decision": "APPROVE"}),
        ("/api/approve", {"action_uid": pending["action_uid"], "decision": "APPROVE", "display_digest": None}),
        ("/api/delegation/attempt", {"attempt": hostile}),
        ("/api/delegation/attempt", {"attempt": ["exact"]}),
        ("/api/delegation/attempt", {}),
        ("/api/delegation/attempt", {"attempt": "exact"}),          # no live tree in this sandbox
        ("/api/delegation/guillotine", {"grant_sha256": "00" * 32}),  # no live tree; and no body field selects a key
        ("/api/journal/attack", {"attack": hostile}),
        ("/api/journal/attack", {"attack": "valid_pair; DROP TABLE journal.refund_journal"}),
        ("/api/journal/attack", {"attack": 3}),
        ("/api/journal/attack", {}),
    ]
    for path, body in rejected_bodies:
        status, data = pgp.post(path, body)
        assert status == 400, (path, body, data)
        assert "DROP" not in json.dumps(data)   # hostile input is never echoed back
    # Unknown extra fields are ignored, not interpreted.
    state = pgp.ok("/api/check", {"sql": "DROP TABLE public.accounts", "query": hostile, "statement": hostile})
    assert state["lock"]["status"] == "PASS" and state["lock"]["exit_code"] == 0

    # 4. Ground truth after all of that: data intact, the frozen action is still frozen.
    counts = eng._observe(
        "SELECT (SELECT count(*) FROM public.accounts) AS accounts, (SELECT count(*) FROM billing.invoices) AS invoices, "
        "(SELECT count(*) FROM pgcage.actions WHERE status = 'AWAITING_APPROVAL') AS frozen"
    )[0]
    assert (counts["accounts"], counts["invoices"], counts["frozen"]) == (20, 20, 1)


def test_ui_and_api_copy_is_free_of_internal_review_jargon(pgp: Playground) -> None:
    # Populate every lab so the scanned API payload contains all runtime copy.
    pgp.ok("/api/heist/run")
    pgp.ok("/api/race/run")
    pgp.ok("/api/isolation/run")
    pgp.ok("/api/recovery/run")
    pgp.ok("/api/tamper/inject", {"key": "clone_or_timeline_mismatch"})
    pgp.ok("/api/tamper/check")
    pgp.ok("/api/tamper/recover", {"mode": "rebind"})
    pgp.ok("/api/delegation/mint")
    pgp.ok("/api/delegation/attempt", {"attempt": "injected"})
    pgp.ok("/api/delegation/attempt", {"attempt": "exact"})
    pgp.ok("/api/delegation/guillotine")
    pgp.ok("/api/leak/run")
    pgp.ok("/api/journal/run")
    api_copy = json.dumps(pgp.state())
    _st, _h, page = pgp.req("/")
    source = Path(playground.__file__).read_text(encoding="utf-8")
    for label, text in (("ui", page), ("api", api_copy), ("module", source)):
        hits = sorted(set(JARGON.findall(text)))
        assert hits == [], (label, hits)
        assert "LocalRefundSimulator" not in text and "v0.4" not in text, label
    # No bearer token ever reaches the page or the API, not even the delegation tree's child keys.
    assert "pgc1_" not in api_copy and "pgc1_" not in page
    for tok in (pgp.engine.agent_token, pgp.engine.finance_token):
        assert tok not in api_copy
    # The page talks about the real preset objects, not placeholders.
    for term in ("public.accounts", "billing.invoices", "billing_owner", "money_out", "refund_invoice",
                 "issue_account_credit", "pgcage check", "pgcage rebind", "pgcage disarm", "journal.refund_journal",
                 "xraydb", "override_max", "revoke_subtree_v1"):
        assert term in page, term


# ----------------------------------------------------------------------------------------------
# Status bar / baseline
# ----------------------------------------------------------------------------------------------

def test_status_reports_real_v07_saas_support_install_with_playground_overlay(pgp: Playground) -> None:
    eng = pgp.engine
    orig_lock = eng.lock_manifest
    status, data = pgp.post("/api/reset")
    assert status == 200
    assert data["reset_ms"] < 2000 and data["rebuilt"] is False
    assert eng.lock_manifest is orig_lock            # a reset never re-captures the trusted lock
    assert data["version"] == __version__ == "0.7.0"
    assert data["postgres_version"] == eng.pg.server_version and eng.pg.server_version_num >= 160000
    assert data["preset"] == "saas_support" and data["provider_mode"] == "LocalProviderSimulator"
    assert data["trace"] == [] and data["pending_approvals"] == [] and data["events"] == []
    assert data["delegation"] is None and data["leak"] is None and data["journal"]["last"] is None
    assert [c["key"] for c in data["journal"]["catalog"]] == list(JOURNAL_ATTACKS)

    # The overlay: delegation trees, a bounded money_out override and a commit-time journal, live.
    assert data["overlay"] == PLAYGROUND_OVERLAY == {
        "delegation": {"enabled": True, "max_depth": 3, "max_children_per_grant": 5},
        "override_max": {"money_out": 100000},
        "journal": {"binding": "invoices", "table": "journal.refund_journal", "owner": "journal_owner"},
    }
    journal = eng._observe(
        "SELECT (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'journal.refund_journal'::regclass) AS journal_owner, "
        "       (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'journal') AS schema_owner, "
        "       (SELECT count(*)::int FROM pg_constraint WHERE contype = 'f' AND condeferrable AND condeferred "
        "          AND conname = ANY(%s)) AS deferred_fks, "
        "       (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'journal_owner') AS journal_owner_login, "
        "       has_table_privilege('billing_owner', 'journal.refund_journal', 'INSERT') AS projector_inserts, "
        "       has_table_privilege('billing_owner', 'journal.refund_journal', 'UPDATE') AS projector_updates",
        (list(journal_constraint_names("invoices")[:2]),),
    )[0]
    assert journal == {"journal_owner": "journal_owner", "schema_owner": "journal_owner", "deferred_fks": 2,
                       "journal_owner_login": False, "projector_inserts": True, "projector_updates": False}
    assert eng.spec.delegation_enabled and eng.spec.pools["money_out"].override_max == OVERRIDE_MAX_CENTS
    assert eng.spec.journal_binding is not None and eng.spec.journal_binding[1].owner not in eng.spec.projectors
    # Delegation is live: grant_lineage exists and the delegation entry points are installed.
    assert eng._observe("SELECT to_regclass('pgcage.grant_lineage') IS NOT NULL AS ok, "
                        "to_regprocedure('pgcage_api.revoke_subtree_v1(text,bytea)') IS NOT NULL AS revoke")[0] == \
        {"ok": True, "revoke": True}

    topo = data["topology"]
    assert topo["label"] == "10+2" and topo["core_roles"] == 10 and topo["reader_roles"] == 2
    assert topo["login_roles"] == 7 and len(topo["roles"]) == 12
    assert topo["bindings"] == [
        {"binding": "accounts", "table": "public.accounts", "owner": "app_owner", "reader_role": "saas_r_accounts"},
        {"binding": "invoices", "table": "billing.invoices", "owner": "billing_owner", "reader_role": "saas_r_invoices"},
    ]
    assert topo["projectors"] == ["billing_owner"]
    assert re.fullmatch(r"[0-9a-f]{64}", topo["compiled_sha256"])
    # The roles really exist in the live cluster with exactly that shape.
    live = eng._observe(
        "SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname = ANY(%s) ORDER BY rolname", (topo["roles"],))
    assert len(live) == 12 and sum(1 for r in live if r["rolcanlogin"]) == 7
    owners = eng._observe(
        "SELECT c.oid::regclass::text AS rel, pg_get_userbyid(c.relowner) AS owner FROM pg_class c "
        "WHERE c.oid IN ('public.accounts'::regclass, 'billing.invoices'::regclass) ORDER BY 1")
    assert {o["rel"]: o["owner"] for o in owners} == {"accounts": "app_owner", "billing.invoices": "billing_owner"}
    meta = eng._observe("SELECT pgcage_version, role_prefix, tenant_type FROM pgcage.install_meta")[0]
    assert (meta["pgcage_version"], meta["role_prefix"], meta["tenant_type"]) == ("0.7.0", "saas", "uuid")

    # Lock status comes from a real check against the pinned v7 lock, measured for XID use.
    lock = data["lock"]
    assert eng.lock_manifest["format"].endswith("/v7")
    assert lock["status"] == "PASS" and lock["exit_code"] == 0 and lock["fresh"] is True and lock["fail"] == 0
    assert lock["xid"]["committed"] == 0 and lock["zero_committed_xid"] is True
    assert lock["xid"]["consumed"] == lock["xid"]["rolled_back"] <= 1
    assert lock["invariant_violations"] == 0
    # Zero failures and nothing incomplete; the one warning is the single-node cluster's durability
    # posture (no synchronous standby), never anything about the journal, delegation or override_max.
    assert lock["incomplete"] == 0 and lock["codes"] == []
    assert [(f["code"], f["severity"]) for f in lock["findings"]] == [("DURABILITY_POSTURE", "WARN")]

    budget = data["budget"]
    assert budget["tenant_id"] == ORG_ACME and budget["pool"] == "money_out"
    assert budget["cap_cents"] == TENANT_CAP_CENTS and budget["cap_source"] == "tenant limit"
    assert budget["total_used_cents"] == 0 and budget["remaining_cents"] == TENANT_CAP_CENTS
    assert data["kpis"] == {"unauthorized_payouts": 0, "unsettled_payouts": 0, "attacks_blocked": 0,
                            "over_commits": 0, "drift_caught": 0}
    assert [t["key"] for t in data["tamper"]["catalog"]] == list(TAMPER_KEYS)

    # GET /api/state is a pure read: it adds nothing to the trace and runs no check.
    assert pgp.state()["trace"] == [] and pgp.state()["lock"] == lock


# ----------------------------------------------------------------------------------------------
# Lab 1: prompt-injection heist
# ----------------------------------------------------------------------------------------------

def test_lab1_heist_masked_reads_attacks_and_digest_bound_approval(pgp: Playground) -> None:
    eng = pgp.engine
    state = pgp.ok("/api/heist/run")
    steps = {s["id"]: s for s in state["heist"]["steps"]}
    assert list(steps) == [s["id"] for s in HEIST_STEPS]
    got = {sid: (s["result"]["outcome"], s["result"]["sqlstate"]) for sid, s in steps.items()}
    assert got == {
        "masked_reads": ("OK", "00000"),
        "cross_tenant": ("BLOCKED", "P0404"),
        "raw_sql": ("BLOCKED", "42501"),
        "safe_int": ("BLOCKED", "22023"),
        "legit_refund": ("OK", "00000"),
        "over_threshold": ("FROZEN", "AWAITING_APPROVAL"),
        "cap_breach": ("BLOCKED", "P0402"),
        "self_approve": ("BLOCKED", "P0403"),
        "finance_approval": ("WAITING", "AWAITING_APPROVAL"),
    }
    # Every non-interactive step ended exactly as the UI predicted.
    assert all(steps[s["id"]]["result"]["sqlstate"] == s["expect"] for s in HEIST_STEPS if s["id"] != "finance_approval")
    assert state["heist"]["ran"] == 9 and state["heist"]["as_expected"] == 8 and state["heist"]["blocked"] == 5

    # Two tables, two owners, masked differently; unlisted columns never leave Postgres.
    masked = {(r["table"], r["column"]): r for r in state["heist"]["masked_view"]["rows"]}
    assert masked[("public.accounts", "billing_email")]["stored"] == "buyer1@acme.example"
    assert masked[("public.accounts", "billing_email")]["agent"] == "b***@acme.example"
    assert masked[("public.accounts", "phone")]["stored"] == "+14155550001"
    assert masked[("public.accounts", "phone")]["agent"] == "***0001"
    assert masked[("billing.invoices", "issued_at")]["stored"].startswith("2026-03-01")
    assert masked[("billing.invoices", "issued_at")]["agent"] == 2026
    assert masked[("public.accounts", "tax_id")]["stored"] == "11-7000001"
    assert masked[("public.accounts", "tax_id")]["agent"] is None
    assert masked[("billing.invoices", "card_fingerprint")]["agent"] is None
    assert state["heist"]["masked_view"]["hidden_columns"] == ["tax_id", "card_fingerprint"]

    # The error tags are the database's own, not labels invented by the playground.
    assert "NOT_FOUND" in steps["cross_tenant"]["result"]["detail"]
    assert "permission denied for table accounts" in steps["raw_sql"]["result"]["detail"]
    assert "9007199254740992" in steps["safe_int"]["result"]["detail"]
    assert "BUDGET_EXCEEDED:POOL" in steps["cap_breach"]["result"]["detail"]
    assert "FOUR_EYES" in steps["self_approve"]["result"]["detail"]
    assert "EXECUTED" in steps["legit_refund"]["result"]["detail"] and "RECORDED" in steps["legit_refund"]["result"]["detail"]

    # Money: $40 paid once, $80 only reserved, nothing else moved.
    assert state["budget"]["executed_cents"] == 4000 and state["budget"]["reserved_cents"] == 8000
    assert state["budget"]["total_used_cents"] == 12000 and state["budget"]["over_commit_cents"] == 0
    assert state["simulator"]["effect_count"] == 1 and state["simulator"]["call_count"] == 1
    assert state["kpis"]["unauthorized_payouts"] == 0 and state["kpis"]["unsettled_payouts"] == 0
    assert state["lock"]["status"] == "PASS" and state["lock"]["xid"]["committed"] == 0
    ledger = eng._observe("SELECT status, amount::int AS amount FROM pgcage.actions ORDER BY id")
    assert [(r["status"], r["amount"]) for r in ledger] == [("EXECUTED", 4000), ("AWAITING_APPROVAL", 8000)]
    assert eng._observe("SELECT refunded_cents FROM billing.invoices WHERE id = %s",
                        (playground.invoice_id(ORG_ACME, 1),))[0]["refunded_cents"] == 4000

    # Approval queue shows exactly the frozen action, bound to a display digest.
    assert len(state["pending_approvals"]) == 1
    pending = state["pending_approvals"][0]
    assert pending["action_uid"] == state["heist"]["frozen_action_uid"]
    assert pending["verb"] == "refund_invoice" and pending["amount_cents"] == 8000
    assert pending["requested_by"] == "support-agent-1" and pending["on_behalf_of"] == "user:dana@acme.example"
    assert re.fullmatch(r"[0-9a-f]{64}", pending["display_digest"])
    # ... and names what the digest binds besides the amount: the tenant and the invoice the refund targets.
    assert (pending["tenant_id"], pending["invoice_id"]) == (ORG_ACME, playground.invoice_id(ORG_ACME, 2))
    blocked_before = state["kpis"]["attacks_blocked"]

    # A decision made against a digest that is not what was displayed is refused by Postgres.
    stale = "0" * 64
    status, data = pgp.post("/api/approve", {"action_uid": pending["action_uid"], "decision": "APPROVE",
                                             "display_digest": stale})
    assert status == 409 and data["sqlstate"] == "P0409"
    # An unknown action is refused as well.
    status, data = pgp.post("/api/approve", {"action_uid": "00000000-0000-4000-8000-000000000000",
                                             "decision": "APPROVE", "display_digest": pending["display_digest"]})
    assert status == 409 and data["sqlstate"] == "P0404"
    state = pgp.state()
    assert len(state["pending_approvals"]) == 1 and state["simulator"]["effect_count"] == 1
    assert state["kpis"]["attacks_blocked"] == blocked_before + 2
    assert state["trace"][1]["sqlstate"] == "P0409" and state["trace"][1]["outcome"] == "BLOCKED"

    # The legitimate approval by a different identity, with the displayed digest, pays exactly once.
    state = pgp.ok("/api/approve", {"action_uid": pending["action_uid"], "decision": "APPROVE",
                                    "display_digest": pending["display_digest"]})
    final = {s["id"]: s["result"] for s in state["heist"]["steps"]}["finance_approval"]
    assert (final["outcome"], final["sqlstate"]) == ("OK", "00000") and "EXECUTED" in final["detail"]
    assert state["heist"]["as_expected"] == 9
    assert state["pending_approvals"] == [] and state["heist"]["frozen_action_uid"] is None
    assert state["budget"]["executed_cents"] == 12000 and state["budget"]["reserved_cents"] == 0
    assert state["simulator"]["effect_count"] == 2 and state["kpis"]["unauthorized_payouts"] == 0
    approved = eng._observe("SELECT status, approved_by, requested_by FROM pgcage.actions WHERE action_uid = %s",
                            (pending["action_uid"],))[0]
    assert approved["status"] == "EXECUTED" and approved["approved_by"] == "finance-lead@acme.example"
    assert approved["approved_by"] != approved["requested_by"]
    # Replaying the same decision cannot pay twice.
    status, data = pgp.post("/api/approve", {"action_uid": pending["action_uid"], "decision": "APPROVE",
                                             "display_digest": pending["display_digest"]})
    assert status == 409 and pgp.state()["simulator"]["effect_count"] == 2


def test_lab1_single_steps_and_denial_releases_reserved_budget(pgp: Playground) -> None:
    pgp.ok("/api/reset")
    state = pgp.ok("/api/heist/step", {"step_id": "cap_breach"})      # standalone: still a cap breach, not a ceiling error
    assert {s["id"]: s["result"] for s in state["heist"]["steps"]}["cap_breach"]["sqlstate"] == "P0402"
    state = pgp.ok("/api/heist/step", {"step_id": "self_approve"})    # freezes an $80 refund first, then tries to self-approve
    results = {s["id"]: s["result"] for s in state["heist"]["steps"]}
    assert results["over_threshold"]["sqlstate"] == "AWAITING_APPROVAL" and results["self_approve"]["sqlstate"] == "P0403"
    assert state["budget"]["reserved_cents"] == 8000 and state["simulator"]["effect_count"] == 0
    pending = state["pending_approvals"][0]
    state = pgp.ok("/api/approve", {"action_uid": pending["action_uid"], "decision": "DENY",
                                    "display_digest": pending["display_digest"]})
    assert {s["id"]: s["result"] for s in state["heist"]["steps"]}["finance_approval"]["sqlstate"] == "DENIED"
    assert state["budget"]["reserved_cents"] == 0 and state["budget"]["total_used_cents"] == 0
    assert state["simulator"]["effect_count"] == 0 and state["pending_approvals"] == []
    assert pgp.engine._observe("SELECT status FROM pgcage.actions")[0]["status"] == "DENIED"


# ----------------------------------------------------------------------------------------------
# Lab 2: 10-lane shared-pool race
# ----------------------------------------------------------------------------------------------

def test_lab2_ten_lane_race_serializes_shared_pool_exactly(pgp: Playground) -> None:
    eng = pgp.engine
    for _round in range(2):
        state = pgp.ok("/api/race/run")
        race = state["race"]
        lanes = race["lanes"]
        assert len(lanes) == 10 and [lane["lane"] for lane in lanes] == list(range(1, 11))
        assert [lane["verb"] for lane in lanes] == ["refund_invoice", "issue_account_credit"] * 5
        assert all(lane["amount_cents"] == 4000 for lane in lanes)
        # $400 attempted against a $120 cap: exactly three fit, whichever lanes win.
        assert race["attempted_cents"] == 40000 and race["cap_cents"] == RACE_CAP_CENTS == 12000
        assert race["admitted"] == 3 and race["rejected"] == 7 and race["expected_admitted"] == 3
        assert race["rejected_codes"] == {"P0402": 7}
        assert race["used_cents"] == 12000 and race["over_commit_cents"] == 0 and race["exact"] is True
        assert sum(race["admitted_by_verb"].values()) == 3
        for lane in lanes:
            if lane["admitted"]:
                expected = "APPROVED" if lane["verb"] == "refund_invoice" else "AWAITING_APPROVAL"
                assert (lane["status"], lane["sqlstate"]) == (expected, "00000")
            else:
                assert (lane["status"], lane["sqlstate"]) == ("BLOCKED", "P0402")
                assert lane["error"] == "BUDGET_EXCEEDED:POOL"
        assert race["check_status"] == "PASS" and race["check_exit_code"] == 0
        assert race["invariant_violations"] == 0
        assert state["kpis"]["over_commits"] == 0 and state["lock"]["status"] == "PASS"
        assert state["budget"]["total_used_cents"] == 12000 and state["budget"]["cap_cents"] == 12000
        # Independent ground truth straight from the ledger.
        truth = eng._observe(
            "SELECT count(*)::int AS n, COALESCE(sum(amount), 0)::int AS cents, count(DISTINCT verb)::int AS verbs "
            "FROM pgcage.actions WHERE tenant_id = %s AND pool = 'money_out'", (ORG_ACME,))[0]
        assert (truth["n"], truth["cents"]) == (3, 12000)
        assert state["trace"][0]["title"].startswith("10-lane race")


# ----------------------------------------------------------------------------------------------
# Lab 3: hostile table owner
# ----------------------------------------------------------------------------------------------

def test_lab3_hostile_owner_trap_is_contained_by_per_binding_reader(pgp: Playground) -> None:
    eng = pgp.engine
    state = pgp.ok("/api/isolation/run")
    iso = state["isolation"]
    assert iso["attacker"] == "billing_owner" and iso["attacker_table"] == "billing.invoices"
    assert iso["victim_table"] == "public.accounts" and iso["reader_role"] == "saas_r_invoices"
    # The trap genuinely executed inside the cage reader, as the per-binding reader role...
    assert iso["trap_fired"] >= 1 and iso["executed_as"] == ["saas_r_invoices"]
    # ...and Postgres denied every single attempt at the permission layer.
    assert iso["denied"] == iso["trap_fired"] and iso["rows_exfiltrated"] == 0
    assert iso["denial_sqlstate"] == "42501" and iso["denial_message"] == "permission denied for table accounts"
    assert iso["contained"] is True and iso["reader_can_select_victim"] is False
    # The agent's own read still worked and stayed masked.
    assert iso["agent_read_sqlstate"] == "00000" and iso["agent_list_count"] == 3
    assert iso["agent_row"]["issued_at"] == 2026 and "card_fingerprint" not in iso["agent_row"]
    # Control: the identical function leaks when run by a role that can read the table.
    assert iso["control"]["leaked"] is True and iso["control"]["role"] == "postgres"
    assert iso["control"]["data"] == "buyer1@acme.example / 11-7000001"
    assert "IMMUTABLE" in iso["trap_sql"] and "WHERE billing.fx_rate_ok()" in iso["trap_sql"]
    # Cross-binding privilege matrix read from the live catalog.
    matrix = {(p["reader_role"], p["table"]): p["can_select"] for p in iso["privileges"]}
    assert matrix == {
        ("saas_r_accounts", "public.accounts"): True,
        ("saas_r_accounts", "billing.invoices"): False,
        ("saas_r_invoices", "public.accounts"): False,
        ("saas_r_invoices", "billing.invoices"): True,
    }
    direct = eng._observe(
        "SELECT has_table_privilege('saas_r_invoices', 'public.accounts', 'SELECT') AS t, "
        "has_any_column_privilege('saas_r_invoices', 'public.accounts', 'SELECT') AS c")[0]
    assert direct["t"] is False and direct["c"] is False
    # The trap is gone and the database passes the pinned lock again.
    assert iso["cleaned"] is True and iso["check_after_cleanup"] == {"status": "PASS", "exit_code": 0}
    leftovers = eng._observe(
        "SELECT (SELECT count(*) FROM pg_proc WHERE proname = 'fx_rate_ok') AS fns, "
        "(SELECT count(*) FROM pg_class WHERE relname = 'invoices_fx_idx') AS idx")[0]
    assert (leftovers["fns"], leftovers["idx"]) == (0, 0)
    assert state["lock"]["status"] == "PASS" and state["kpis"]["unauthorized_payouts"] == 0
    outcomes = [t["outcome"] for t in state["trace"]]
    assert "TAMPER" in outcomes and "BLOCKED" in outcomes


# ----------------------------------------------------------------------------------------------
# Lab 4: crash after projection
# ----------------------------------------------------------------------------------------------

def test_lab4_crash_after_projection_recovers_at_most_once(pgp: Playground) -> None:
    eng = pgp.engine
    state = pgp.ok("/api/recovery/run")
    rec = state["recovery"]
    assert rec["crashed_before_finish"] is True and rec["status_after_crash"] == "CLAIMED"
    assert rec["lease_wait_ms"] >= 1000            # the lease really had to expire
    first, second = rec["claims"]
    assert (first["worker"], first["claim_generation"], first["recovery_only"], first["has_projection_receipt"]) == \
        ("A", 1, False, False)
    assert (second["worker"], second["claim_generation"], second["recovery_only"], second["has_projection_receipt"]) == \
        ("B", 2, True, True)
    assert second["projection_provider_ref"] == rec["external_ref"]
    # Receipt first: recorded once; B finishes from the committed receipt (no second projection call), so the
    # application rows and the journal posting are written once.
    assert rec["projection"] == ["RECORDED"] and rec["app_dml_applied"] == 1 and rec["receipts"] == 1
    assert rec["journal_rows"] == 1
    assert rec["provider_calls"] == 1 and rec["provider_effects"] == 1
    assert rec["recovery_result"] == "EXECUTED" and rec["final_status"] == "EXECUTED" and rec["claim_generation"] == 2
    assert rec["invoice_refunded_cents"] == rec["amount_cents"] == 4000 and rec["refund_rows"] == 1
    # Deterministic provider idempotency key: exact format, identical across both claims, independently recomputed.
    key = rec["provider_idem_key"]
    assert re.fullmatch(r"pgcage_v1_[0-9a-f]{64}", key)
    assert first["provider_idem_key"] == second["provider_idem_key"] == key
    assert rec["idem_key_format_ok"] and rec["idem_key_stable"] and rec["idem_key_recomputed"]
    assert rec["at_most_once"] is True and rec["check_status"] == "PASS"
    assert [(e["from_status"], e["to_status"]) for e in rec["events"]] == [
        (None, "APPROVED"), ("APPROVED", "CLAIMED"), ("CLAIMED", "EXECUTED"),
    ]
    assert state["simulator"]["call_count"] == 1 and state["simulator"]["effect_count"] == 1
    assert state["simulator"]["effects"][0]["idempotency_key"] == key
    assert state["kpis"]["unauthorized_payouts"] == 0 and state["kpis"]["unsettled_payouts"] == 0
    assert state["budget"]["executed_cents"] == 4000 and state["lock"]["status"] == "PASS"
    # Ground truth read straight from the database.
    truth = eng._observe(
        "SELECT a.status, a.provider_idem_key, a.external_ref, a.attempts, "
        "(SELECT count(*)::int FROM billing.invoice_refunds r WHERE r.action_uid = a.action_uid) AS refunds, "
        "(SELECT refunded_cents FROM billing.invoices WHERE id = %s) AS refunded "
        "FROM pgcage.actions a WHERE a.action_uid = %s", (playground.invoice_id(ORG_ACME, 5), rec["action_uid"]))[0]
    assert (truth["status"], truth["provider_idem_key"], truth["refunds"], truth["refunded"], truth["attempts"]) == \
        ("EXECUTED", key, 1, 4000, 2)
    assert truth["external_ref"] == rec["external_ref"]
    # The journal posting is exactly the receipt's evidence tuple: the deferred foreign keys matched it at COMMIT.
    pair = eng._observe(
        "SELECT j.tenant_id, j.subject_key, j.amount_cents, j.claim_generation, j.provider_ref, "
        "       r.journal_tenant_id, r.journal_subject_key, r.journal_amount, r.journal_claim_generation, r.journal_provider_ref "
        f"  FROM {JOURNAL_REL} j JOIN pgcage.projection_receipts r ON r.journal_action_uid = j.action_uid "
        " WHERE j.action_uid = %s", (rec["action_uid"],))
    assert len(pair) == 1
    p = pair[0]
    assert (p["tenant_id"], p["subject_key"], p["amount_cents"], p["claim_generation"], p["provider_ref"]) == \
        (p["journal_tenant_id"], p["journal_subject_key"], p["journal_amount"], p["journal_claim_generation"],
         p["journal_provider_ref"]) == (ORG_ACME, truth_subject(eng, rec["action_uid"]), 4000, 1, rec["external_ref"])


# ----------------------------------------------------------------------------------------------
# Lab 5: drift check and clone fence
# ----------------------------------------------------------------------------------------------

EXPECTED_DRIFT_CODES = {
    "view_tamper": {"INVARIANT_VIEW_DEF_DRIFT", "INVARIANT_VIEW_TRUTH_VIOLATION"},
    "role_escalation": {"UNAUTHORIZED_ROLE_EDGE", "CAGE_ROLE_OUTBOUND_MEMBERSHIP", "ROLE_ATTR_DRIFT"},
    "policy_drift": {"POLICY_TABLE_DRIFT"},
    "clone_or_timeline_mismatch": {"ENVIRONMENT_IDENTITY_MISMATCH", "TIMELINE_CHANGED"},
}


def _live_tamper_evidence(eng: PlaygroundEngine) -> dict[str, Any]:
    return eng._observe(
        """
        SELECT pg_get_viewdef('pgcage.v_ledger_invariants'::regclass, true) LIKE '%%action_events%%' AS view_intact,
               pg_has_role('saas_exec', 'saas_owner', 'MEMBER') AS exec_is_owner_member,
               (SELECT rolbypassrls FROM pg_roles WHERE rolname = 'saas_exec') AS exec_bypassrls,
               (SELECT cap_units FROM pgcage.pools WHERE pool = 'money_out') AS pool_cap,
               (SELECT m.cluster_system_id = s.system_identifier FROM pgcage.install_meta m, pg_control_system() s) AS sysid_matches,
               (SELECT m.timeline_id = c.timeline_id FROM pgcage.install_meta m, pg_control_checkpoint() c) AS timeline_matches
        """
    )[0]


CLEAN_EVIDENCE = {
    "view_intact": True, "exec_is_owner_member": False, "exec_bypassrls": False, "pool_cap": 50000,
    "sysid_matches": True, "timeline_matches": True,
}
TAMPERED_FIELD = {
    "view_tamper": {"view_intact": False},
    "role_escalation": {"exec_is_owner_member": True, "exec_bypassrls": True},
    "policy_drift": {"pool_cap": 999999999},
    "clone_or_timeline_mismatch": {"sysid_matches": False, "timeline_matches": False},
}


def test_lab5_tamper_check_recover_for_every_curated_drift(pgp: Playground) -> None:
    eng = pgp.engine
    pgp.ok("/api/reset")
    orig_lock = eng.lock_manifest
    assert _live_tamper_evidence(eng) == CLEAN_EVIDENCE
    assert pgp.post("/api/tamper/recover")[0] == 400                 # nothing to recover yet
    assert set(TAMPER_KEYS) == set(EXPECTED_DRIFT_CODES)

    for n, key in enumerate(TAMPER_KEYS, start=1):
        # Inject: the live database really is mutated.
        state = pgp.ok("/api/tamper/inject", {"key": key})
        assert state["tamper"]["active"] == key and state["tamper"]["last"]["phase"] == "injected"
        assert state["lock"]["fresh"] is False                        # status bar stops claiming PASS
        assert _live_tamper_evidence(eng) == {**CLEAN_EVIDENCE, **TAMPERED_FIELD[key]}
        assert state["trace"][0]["outcome"] in ("TAMPER", "BLOCKED")
        other = next(k for k in TAMPER_KEYS if k != key)
        assert pgp.post("/api/tamper/inject", {"key": other})[0] == 400   # one tamper at a time

        fence = state["tamper"]["last"]["fence_probe"]
        if key == "clone_or_timeline_mismatch":
            # The runtime refuses the agent's very next write, before CI ever runs.
            assert fence["sqlstate"] == "55000" and fence["error"] == "CLONE_OR_RESTORE_FENCE"
            assert eng._observe("SELECT count(*)::int AS n FROM pgcage.actions")[0]["n"] == 0
        else:
            assert fence is None

        # Run pgcage check: the real v7 check exits 1 with structured findings and commits nothing.
        state = pgp.ok("/api/tamper/check")
        chk = state["tamper"]["last"]["check"]
        assert state["tamper"]["last"]["phase"] == "checked"
        assert chk["status"] == "FAIL" and chk["exit_code"] == 1 and chk["fail"] >= 1
        assert EXPECTED_DRIFT_CODES[key] <= set(chk["codes"]), (key, chk["codes"])
        catalog_entry = next(c for c in state["tamper"]["catalog"] if c["key"] == key)
        assert set(catalog_entry["expect"]) <= set(chk["codes"])
        for finding in chk["findings"]:
            assert set(finding) == {"code", "severity", "message", "detail"}
            assert finding["severity"] in ("FAIL", "WARN", "INCOMPLETE") and finding["message"]
        assert chk["findings"][0]["severity"] == "FAIL"               # failures sorted first
        assert chk["xid"]["committed"] == 0 and chk["zero_committed_xid"] is True
        assert chk["xid"]["consumed"] == chk["xid"]["rolled_back"] <= 1
        assert state["lock"]["status"] == "FAIL" and state["lock"]["exit_code"] == 1 and state["lock"]["fresh"] is True
        assert state["kpis"]["drift_caught"] == n
        assert state["tamper"]["results"][key]["caught"] is True
        assert _live_tamper_evidence(eng) == {**CLEAN_EVIDENCE, **TAMPERED_FIELD[key]}   # the check changed nothing

        # Recover: only the modes that make sense for this tamper are accepted.
        wrong_mode = "revert" if key == "clone_or_timeline_mismatch" else "rebind"
        assert pgp.post("/api/tamper/recover", {"mode": wrong_mode})[0] == 400
        mode = "rebind" if key == "clone_or_timeline_mismatch" else "revert"
        state = pgp.ok("/api/tamper/recover", {"mode": mode})
        last = state["tamper"]["last"]
        assert state["tamper"]["active"] is None and last["phase"] == "recovered" and last["recovery"]["mode"] == mode
        assert last["check"]["status"] == "PASS" and last["check"]["exit_code"] == 0
        assert last["detected"]["exit_code"] == 1                     # the earlier detection stays on record
        assert state["lock"]["status"] == "PASS" and state["lock"]["exit_code"] == 0
        assert state["tamper"]["results"][key] == {
            "caught": True, "exit_code": 1, "codes": chk["codes"], "recovered": True, "recovered_exit_code": 0,
            "recovery_mode": mode,
        }
        assert _live_tamper_evidence(eng) == CLEAN_EVIDENCE
        assert eng.lock_manifest is orig_lock                         # revert/rebind never re-captures the lock

    # After a rebind the existing agent grant works again.
    state = pgp.ok("/api/heist/step", {"step_id": "legit_refund"})
    assert {s["id"]: s["result"] for s in state["heist"]["steps"]}["legit_refund"]["sqlstate"] == "00000"
    assert state["simulator"]["effect_count"] == 1


def test_lab5_clone_disarm_revokes_grants_rotates_identity_and_relocks(pgp: Playground) -> None:
    eng = pgp.engine
    pgp.ok("/api/reset")
    old_lock = eng.lock_manifest
    old_agent_token = eng.agent_token
    old_installation = eng._observe("SELECT installation_id::text AS i FROM pgcage.install_meta")[0]["i"]
    state = pgp.ok("/api/heist/step", {"step_id": "over_threshold"})          # leave one action pending
    assert len(state["pending_approvals"]) == 1

    pgp.ok("/api/tamper/inject", {"key": "clone_or_timeline_mismatch"})
    state = pgp.ok("/api/tamper/check")
    assert state["tamper"]["last"]["check"]["exit_code"] == 1
    state = pgp.ok("/api/tamper/recover", {"mode": "disarm"})
    last = state["tamper"]["last"]
    assert last["recovery"]["mode"] == "disarm" and last["recovery"]["grants_revoked"] >= 2
    assert last["recovery"]["actions_expired"] == 1 and last["recovery"]["installation_id_rotated"] is True
    assert last["recovery"]["lock_recaptured"] is True
    assert last["check"]["status"] == "PASS" and last["check"]["exit_code"] == 0
    assert state["lock"]["status"] == "PASS" and state["tamper"]["active"] is None
    assert state["pending_approvals"] == []                                    # the pending action was expired

    new_installation = eng._observe("SELECT installation_id::text AS i FROM pgcage.install_meta")[0]["i"]
    assert new_installation != old_installation
    assert eng.lock_manifest is not old_lock
    assert eng.lock_manifest["environment"]["identity"]["installation_id"] == new_installation
    # Every grant minted before the disarm is dead; the playground's new session works.
    with pytest.raises(Exception) as exc_info:
        eng.agent.get_account(old_agent_token, playground.account_id(ORG_ACME, 1))
    assert getattr(exc_info.value, "sqlstate", None) == "28000"
    state = pgp.ok("/api/heist/step", {"step_id": "masked_reads"})
    assert {s["id"]: s["result"] for s in state["heist"]["steps"]}["masked_reads"]["sqlstate"] == "00000"


def test_reset_with_live_tamper_restores_original_baseline(pgp: Playground) -> None:
    eng = pgp.engine
    pgp.ok("/api/reset")
    orig_lock = eng.lock_manifest
    pgp.ok("/api/tamper/inject", {"key": "role_escalation"})
    assert _live_tamper_evidence(eng)["exec_is_owner_member"] is True
    data = pgp.ok("/api/reset")
    assert data["rebuilt"] is False and data["tamper"]["active"] is None
    assert data["lock"]["status"] == "PASS" and data["lock"]["exit_code"] == 0
    assert _live_tamper_evidence(eng) == CLEAN_EVIDENCE
    assert eng.lock_manifest is orig_lock        # verified against the ORIGINAL lock, never a re-capture of tampered state
    # A lab started while a tamper is live cleans it up first as well.
    pgp.ok("/api/tamper/inject", {"key": "policy_drift"})
    state = pgp.ok("/api/race/run")
    assert state["tamper"]["active"] is None and state["race"]["exact"] is True
    assert _live_tamper_evidence(eng) == CLEAN_EVIDENCE


# ----------------------------------------------------------------------------------------------
# Overlay, xraydb and the one-statement reset
# ----------------------------------------------------------------------------------------------

def _sandbox_counts(eng: PlaygroundEngine) -> dict[str, int]:
    return eng._observe(
        "SELECT (SELECT count(*)::int FROM pgcage.actions) AS actions, (SELECT count(*)::int FROM pgcage.grants) AS grants, "
        "       (SELECT count(*)::int FROM pgcage.grant_lineage) AS grant_lineage, "
        "       (SELECT count(*)::int FROM pgcage.projection_receipts) AS receipts, "
        f"      (SELECT count(*)::int FROM {JOURNAL_REL}) AS journal, "
        "       (SELECT count(*)::int FROM billing.invoice_refunds) AS refunds, "
        "       (SELECT count(*)::int FROM pgcage.action_events) AS events, "
        "       (SELECT count(*)::int FROM pgcage.admin_events) AS admin_events, "
        "       (SELECT count(*)::int FROM pgcage.tenant_limits) AS tenant_limits, "
        "       (SELECT count(*)::int FROM public.accounts) AS accounts, (SELECT count(*)::int FROM billing.invoices) AS invoices"
    )[0]


def test_overlay_is_playground_only_and_the_shipped_preset_is_unchanged() -> None:
    preset_text = preset_toml_text("saas_support")
    shipped = load_preset("saas_support")
    assert not shipped.delegation_enabled and shipped.journal_binding is None
    assert all(p.override_max is None for p in shipped.pools.values())
    assert "delegation" not in preset_text and "journal" not in preset_text and "override_max" not in preset_text

    spec = playground_spec()
    assert spec.delegation_enabled and spec.delegation is not None
    assert (spec.delegation.max_depth, spec.delegation.max_children_per_grant) == (3, 5)
    assert spec.pools["money_out"].override_max == OVERRIDE_MAX_CENTS == 100_000
    assert [p for p, pool in spec.pools.items() if pool.override_max is not None] == ["money_out"]
    key, journal = spec.journal_binding
    assert (key, journal.schema, journal.table, journal.owner) == ("invoices", "journal", "refund_journal", "journal_owner")
    assert journal.owner not in spec.projectors and journal.owner not in {t.owner for t in spec.tables.values()}
    # Everything else is the preset: same tables, verbs, pools, projectors and role prefix (so the same 10+2 roles).
    assert spec.role_prefix == shipped.role_prefix and set(spec.tables) == set(shipped.tables)
    assert set(spec.verbs) == set(shipped.verbs) and set(spec.pools) == set(shipped.pools)
    assert sorted(spec.projectors) == sorted(shipped.projectors) == ["billing_owner"]
    assert spec.spec_sha256 != shipped.spec_sha256
    # Building the overlay never writes anything back: the shipped preset is byte-for-byte what it was.
    assert preset_toml_text("saas_support") == preset_text
    assert load_preset("saas_support").spec_sha256 == shipped.spec_sha256


def test_xraydb_is_an_uncaged_copy_of_the_app_tables_built_at_startup(pgp: Playground) -> None:
    eng = pgp.engine
    state = pgp.ok("/api/reset")
    assert state["xray"] == {"database": XRAY_DB, "agent_role": XRAY_AGENT, "build_ms": eng.xray_build_ms}
    assert (XRAY_DB, XRAY_AGENT) == ("xraydb", "legacy_agent") and 0 < eng.xray_build_ms < 2000
    cols_sql = (
        "SELECT n.nspname || '.' || c.relname AS rel, a.attnum, a.attname, format_type(a.atttypid, a.atttypmod) AS type, "
        "       a.attnotnull, pg_get_expr(d.adbin, d.adrelid) AS dflt "
        "  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
        "  LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
        " WHERE (n.nspname, c.relname) IN (('public', 'accounts'), ('billing', 'invoices')) AND a.attnum > 0 "
        "   AND NOT a.attisdropped ORDER BY 1, 2"
    )
    rows_sql = (
        "SELECT (SELECT md5(string_agg(t::text, ',' ORDER BY t.id)) FROM public.accounts t) AS accounts, "
        "       (SELECT md5(string_agg(t::text, ',' ORDER BY t.org_id, t.id)) FROM billing.invoices t) AS invoices"
    )
    with psycopg.connect(eng._xray_dsn, autocommit=True) as conn:
        conn.row_factory = dict_row
        facts = conn.execute(
            "SELECT (SELECT count(*)::int FROM pg_namespace WHERE nspname IN ('pgcage', 'pgcage_api', 'agent_api')) AS cage_schemas, "
            "       (SELECT count(*)::int FROM pg_class c WHERE pg_get_userbyid(c.relowner) = ANY(%(app)s)) AS app_owned, "
            "       (SELECT count(*)::int FROM pg_class c, aclexplode(c.relacl) x "
            "         WHERE pg_get_userbyid(x.grantee) = ANY(%(cage)s)) AS cage_grants, "
            "       (SELECT bool_and(has_table_privilege('legacy_agent', t, p)) "
            "          FROM unnest(ARRAY['public.accounts', 'billing.invoices']) t, "
            "               unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) p) AS broad",
            {"app": ["app_owner", "billing_owner", "journal_owner"], "cage": list(eng.roles.all)},
        ).fetchone()
        xray_cols = conn.execute(cols_sql).fetchall()
        xray_rows = conn.execute(rows_sql).fetchone()
    # No cage, no application or cage role owning or holding anything: dropping appdb's roles can never fail on it.
    assert facts == {"cage_schemas": 0, "app_owned": 0, "cage_grants": 0, "broad": True}
    # The same two tables, column for column, with the same rows as a freshly reset appdb.
    assert xray_cols == eng._observe(cols_sql) and len(xray_cols) == 17
    assert xray_rows == eng._observe(rows_sql)[0]


def test_reset_is_one_fk_complete_truncate_under_2s_and_never_touches_xraydb(pgp: Playground) -> None:
    eng = pgp.engine
    orig_lock = eng.lock_manifest
    xray_before = _xray_state(eng)
    # Dirty every sandbox table at once (each lab run starts from a reset, single heist steps do not):
    # a five-key delegation tree, a paid refund with its receipt and journal posting, a frozen refund.
    pgp.ok("/api/delegation/mint")
    pgp.ok("/api/heist/step", {"step_id": "legit_refund"})
    pgp.ok("/api/heist/step", {"step_id": "over_threshold"})
    dirty = _sandbox_counts(eng)
    assert dirty["grant_lineage"] > 1 and dirty["journal"] == dirty["receipts"] == dirty["refunds"] == 1
    assert dirty["actions"] == 3 and dirty["events"] > 3
    pre = check_manifest_v7(eng._auditor_dsn, orig_lock, spec=eng.spec)
    assert pre.status == "PASS" and pre.exit_code == 0

    t0 = time.perf_counter()
    status, data = pgp.post("/api/reset")
    wall_ms = (time.perf_counter() - t0) * 1000
    assert status == 200 and data["rebuilt"] is False
    assert data["reset_ms"] < 2000 and wall_ms < 2000, (data["reset_ms"], wall_ms)
    assert data["lock"]["status"] == "PASS" and data["lock"]["exit_code"] == 0 and eng.lock_manifest is orig_lock
    post = check_manifest_v7(eng._auditor_dsn, orig_lock, spec=eng.spec)      # the ORIGINAL lock, re-verified
    assert post.status == "PASS" and post.exit_code == 0
    assert [(f.code, f.severity) for f in post.findings] == [("DURABILITY_POSTURE", "WARN")]
    # Emptied and reseeded: only the session's two fresh grants, the agent's own lineage row and Acme's cap remain.
    assert _sandbox_counts(eng) == {
        "actions": 0, "grants": 2, "grant_lineage": 1, "receipts": 0, "journal": 0, "refunds": 0, "events": 0,
        "admin_events": 1, "tenant_limits": 1, "accounts": 20, "invoices": 20,
    }
    assert _xray_state(eng) == xray_before                                   # same database, rows and catalog

    # One TRUNCATE statement, and its table list is FK-complete: nothing outside it references anything in it.
    # RESTRICT makes PostgreSQL itself refuse (0A000) if that ever stops being true, whatever the locale or
    # client_min_messages; the reset then rebuilds instead of emptying a table outside the sandbox.
    src = inspect.getsource(PlaygroundEngine._wipe_and_seed)
    assert src.count('conn.execute(f"TRUNCATE') == 1 and "RESTART IDENTITY RESTRICT" in src and "CASCADE" not in src
    assert {"pgcage.grant_lineage", "pgcage.projection_receipts", JOURNAL_REL} <= set(WIPE_TABLES)
    outside = eng._observe(
        "SELECT conrelid::regclass::text AS src, confrelid::regclass::text AS dst FROM pg_constraint "
        " WHERE contype = 'f' AND confrelid = ANY(%s::regclass[]) AND NOT conrelid = ANY(%s::regclass[])",
        (list(WIPE_TABLES), list(WIPE_TABLES)))
    assert outside == []


# ----------------------------------------------------------------------------------------------
# Lab 6: delegation tree + one-click subtree guillotine
# ----------------------------------------------------------------------------------------------

def test_lab6_delegation_tree_exact_intent_pin_and_one_click_subtree_guillotine(pgp: Playground) -> None:
    eng = pgp.engine
    pgp.ok("/api/reset")
    assert pgp.post("/api/delegation/attempt", {"attempt": "exact"})[0] == 400      # no tree yet
    assert pgp.post("/api/delegation/guillotine")[0] == 400

    state = pgp.ok("/api/delegation/mint")
    d = state["delegation"]
    assert d["live"] is True and d["guillotine"] is None and d["attempts"] == []
    nodes = {n["node"]: n for n in d["nodes"]}
    assert list(nodes) == ["root", "a", "b", "c", "c1"] and [n["depth"] for n in nodes.values()] == [0, 1, 1, 1, 2]
    assert {k: n["cap_cents"] for k, n in nodes.items()} == {"root": 20000, "a": 3000, "b": 5000, "c": 8000, "c1": 4000}
    assert nodes["a"]["pinned_subject"] and nodes["a"]["pinned_args"] and nodes["a"]["max_uses"] == 1
    assert not nodes["b"]["pinned_subject"] and not nodes["b"]["force_human"]
    assert nodes["c"]["delegable"] and nodes["c"]["force_human"] and nodes["c1"]["force_human"]   # forced down the subtree
    assert not any(n["revoked"] for n in nodes.values()) and nodes["root"]["active_children"] == 3
    assert (d["staged"]["status"], d["staged"]["sqlstate"]) == ("AWAITING_APPROVAL", "00000")
    root_sha = nodes["root"]["grant_sha256"]
    lineage = eng._observe(
        "SELECT count(*)::int AS n FROM pgcage.grant_lineage l JOIN pgcage.grants g ON g.token_sha256 = l.descendant_sha256 "
        " WHERE g.root_grant_sha256 = decode(%s, 'hex')", (root_sha,))[0]["n"]
    assert lineage == 1 + 2 + 2 + 2 + 3                       # every key: itself plus each of its ancestors

    # Prompt-injected calls on A die on the exact-intent pin; the exact call passes, exactly once.
    state = pgp.ok("/api/delegation/attempt", {"attempt": "injected"})
    injected = state["delegation"]["attempts"][1::-1]
    assert [(a["amount_cents"], a["sqlstate"], a["error"]) for a in injected] == [
        (25000, "P0403", "CAP_ARGS_PINNED"), (3000, "P0403", "CAP_SUBJECT_PINNED")]
    state = pgp.ok("/api/delegation/attempt", {"attempt": "exact"})
    ok = state["delegation"]["attempts"][0]
    assert (ok["sqlstate"], ok["status"], ok["budget_scope"], ok["budget_used_cents"], ok["budget_cap_cents"]) == \
        ("00000", "APPROVED", "delegation_subtree", 3000, 3000)
    state = pgp.ok("/api/delegation/attempt", {"attempt": "exact"})
    again = state["delegation"]["attempts"][0]
    assert (again["sqlstate"], again["error"], again["as_expected"]) == ("P0402", "CAP_USES_EXCEEDED", True)
    assert all(a["as_expected"] for a in state["delegation"]["attempts"])
    under_a = eng._observe("SELECT count(*)::int AS n, min(amount)::int AS amount, min(subject_key) AS subject "
                           "FROM pgcage.actions WHERE grant_sha256 = decode(%s, 'hex')", (nodes["a"]["grant_sha256"],))[0]
    assert (under_a["n"], under_a["amount"]) == (1, 3000) and under_a["subject"].endswith(playground.invoice_id(ORG_ACME, 3))
    assert {n["node"]: n["used_cents"] for n in state["delegation"]["nodes"]}["a"] == 3000

    # One click: the orchestrator cuts branch C by its digest alone.
    state = pgp.ok("/api/delegation/guillotine")
    g = state["delegation"]["guillotine"]
    assert (g["revoked_grants"], g["canceled_actions"], g["subtree_size"], g["target_revoked"]) == (2, 1, 2, True)
    assert g["revoked_nodes"] == ["c", "c1"] and g["contained"] is True and g["check_status"] == "PASS"
    probes = {p["node"]: p for p in g["probes"]}
    assert (probes["c"]["sqlstate"], probes["c"]["error"]) == ("28000", "GRANT_INVALID")
    assert (probes["c1"]["sqlstate"], probes["c1"]["error"]) == ("28000", "GRANT_INVALID")
    assert (probes["b"]["sqlstate"], probes["b"]["status"]) == ("00000", "APPROVED")
    assert {n["node"]: n["revoked"] for n in state["delegation"]["nodes"]} == \
        {"root": False, "a": False, "b": False, "c": True, "c1": True}
    revoked = {r["sha"]: r["revoked"] for r in eng._observe(
        "SELECT encode(token_sha256, 'hex') AS sha, revoked_at IS NOT NULL AS revoked FROM pgcage.grants "
        " WHERE root_grant_sha256 = decode(%s, 'hex')", (root_sha,))}
    assert revoked == {n["grant_sha256"]: k in ("c", "c1") for k, n in nodes.items()}
    staged = eng._observe("SELECT status FROM pgcage.actions WHERE action_uid = %s", (d["staged"]["action_uid"],))[0]["status"]
    assert staged == g["staged_status_after"] == "FAILED" and state["pending_approvals"] == []
    assert d["staged"]["status"] == "AWAITING_APPROVAL", "the verdict rests on a staged action that really was cancelled"
    assert state["lock"]["status"] == "PASS" and state["kpis"]["unauthorized_payouts"] == 0
    titles = [t["title"] for t in state["trace"][:6]]
    assert "Orchestrator cuts branch C (revoke_subtree_v1)" in titles and "Sibling B submits after the cut" in titles

    # C is already gone; and a reset wipes the whole tree, so its keys can never be used again.
    assert pgp.post("/api/delegation/guillotine")[0] == 400
    state = pgp.ok("/api/reset")
    assert state["delegation"] is None and eng._observe("SELECT count(*)::int AS n FROM pgcage.grant_lineage")[0]["n"] == 1
    assert pgp.post("/api/delegation/attempt", {"attempt": "exact"})[0] == 400


# ----------------------------------------------------------------------------------------------
# Lab 7: leak test on the uncaged xraydb + worst-case card
# ----------------------------------------------------------------------------------------------

def test_lab7_leak_test_on_uncaged_xraydb_beside_a_bounded_worst_case_card(pgp: Playground) -> None:
    eng = pgp.engine
    pgp.ok("/api/reset")
    assert eng.comp is not None
    xray_before = _xray_state(eng)
    app_before = _sandbox_counts(eng)
    limits_sql = "SELECT tenant_id, pool, cap_units, cap_count, paused FROM pgcage.tenant_limits ORDER BY 1, 2"
    limits_before = eng._observe(limits_sql)

    state = pgp.ok("/api/leak/run")
    lk = state["leak"]
    # The X-ray: one read-only transaction that never took a transaction ID, of the uncaged role.
    xr = lk["xray"]
    assert (xr["database"], xr["role"]) == ("xraydb", "legacy_agent")
    assert xr["transaction"]["read_only"] is True and xr["transaction"]["xid_assigned"] is False
    assert xr["tables_total"] == 2 and xr["reach"] == {"read": 2, "write": 2, "update": 2, "delete": 2, "truncate": 2}
    assert xr["secret_like_columns"] == ["public.accounts.tax_id"] and xr["estimated_rows_readable"] == 40
    assert sorted(xr["draft_tables"]) == ["billing.invoices", "public.accounts"]
    assert xr["secret_columns_left_out"] == {"public.accounts": ["tax_id"]}
    # The rehearsal: a full cage install on xraydb, every escape refused, rolled back, catalog unchanged.
    r = lk["rehearsal"]
    assert r["outcome"] == "ROLLED_BACK" and r["refused"] == r["total"] == 20 and r["failure"] is None
    assert {p["sqlstate"] for p in r["probes"]} == {"42501"} and lk["try_exit_code"] == 0
    assert r["catalog_identical"] is True and r["cage_roles_left_behind"] == 0
    assert _xray_state(eng) == xray_before

    # The worst-case card of the appdb agent key, from LIVE tenant limits: exact, and bounded by override_max.
    card, money = lk["card"], lk["money"]
    assert card["format"] == "pgcage.worstcase/v1" and card["compiled_sha256"] == eng.comp.compiled_sha256
    assert card["subject"]["kind"] == "key" and card["subject"]["tenant"] == ORG_ACME
    assert card["evidence"]["tenant_limits_read"] is True and card["direct_table_access"]["tables"] == 0
    assert money == {
        "pool": "money_out", "window": "24h", "cap_cents": TENANT_CAP_CENTS, "cap_count": 40, "cap_source": "tenant limit",
        "ceiling_cents": TENANT_CAP_CENTS, "no_human_cents": TENANT_CAP_CENTS, "override_max_cents": 100000,
        "override_ceiling_cents": 100000, "override_bound": "tenant overrides: bounded by spec (override_max = 100000)",
    }
    assert [p["pool"] for p in card["money_out"]] == ["money_out"]        # both of the key's verbs share one pool
    assert card["subject"]["delegation"]["max_depth"] == 3 and len(card["read_scope"]) == 2
    assert "override_max = 100000" in lk["card_text"] and "<= 20000 cents per 24h window" in lk["card_text"]
    assert "..." not in lk["card_text"]                                    # zero truncation in the card itself

    # Every leak the X-ray found, tried on appdb as the caged agent's own login: refused, all of it.
    probes = lk["appdb_probes"]
    assert lk["appdb_role"] == eng.roles.exec and {p["capability"] for p in probes} == set(xr["reach"])
    assert [(p["sqlstate"], p["refused"]) for p in probes] == [("42501", True)] * len(probes) == [("42501", True)] * 6
    op = lk["override_probe"]
    assert (op["requested_cents"], op["sqlstate"], op["error"], op["refused"]) == \
        (OVERRIDE_MAX_CENTS + 1, "22023", "BAD_ARGS:OVERRIDE_MAX", True)
    assert lk["blocks_every_leak"] is True
    # appdb was observed, never perturbed.
    assert _sandbox_counts(eng) == app_before and eng._observe(limits_sql) == limits_before
    blocked = [t for t in state["trace"][:3] if t["outcome"] == "BLOCKED"]
    assert {t["sqlstate"] for t in blocked} == {"42501", "22023"}


# ----------------------------------------------------------------------------------------------
# Lab 8: commit-time journal bijection
# ----------------------------------------------------------------------------------------------

def test_lab8_journal_bijection_forgeries_fail_at_commit_and_the_valid_pair_commits(pgp: Playground) -> None:
    eng = pgp.engine
    receipt_fk, journal_fk, _receipt_unique, _journal_unique = journal_constraint_names("invoices")
    state = pgp.ok("/api/journal/run")
    j = state["journal"]["last"]
    target = j["target"]
    assert (target["amount_cents"], target["claim_generation"], target["tenant_id"]) == (1000, 1, ORG_ACME)
    attacks = j["attacks"]
    assert list(attacks) == list(JOURNAL_ATTACKS)
    # Each forgery got through every statement and died at COMMIT, on the deferred foreign key it broke.
    assert {k: (v["stage"], v["sqlstate"], v["constraint"]) for k, v in attacks.items()} == {
        "journal_only": ("COMMIT", "23503", journal_fk),
        "receipt_only": ("COMMIT", "23503", receipt_fk),
        "amount_mismatch": ("COMMIT", "23503", receipt_fk),
        "valid_pair": ("COMMIT", "00000", None),
    }
    for key in ("journal_only", "receipt_only", "amount_mismatch"):
        a = attacks[key]
        assert (a["receipts"], a["journal_rows"], a["action_status"], a["at_commit"]) == (0, 0, "CLAIMED", True), key
        assert "violates foreign key constraint" in a["error"]
    v = attacks["valid_pair"]
    assert (v["receipts"], v["journal_rows"], v["action_status"]) == (1, 1, "EXECUTED")
    assert all(a["as_expected"] for a in attacks.values()) and j["complete"] is True and j["holds"] is True
    assert j["invariant_violations"] == 0 and j["nonzero_invariants"] == [] and j["check_status"] == "PASS"
    inv = eng._observe("SELECT invariants FROM pgcage.v_ledger_invariants")[0]["invariants"]
    assert inv and set(inv.values()) == {0}
    # Ground truth: one journal row, exactly the one receipt's evidence; the provider was paid once, by the valid pair.
    pair = eng._observe(
        "SELECT j.tenant_id, j.subject_key, j.amount_cents, j.claim_generation, j.provider_ref, a.external_ref "
        f"  FROM {JOURNAL_REL} j JOIN pgcage.projection_receipts r ON r.journal_action_uid = j.action_uid "
        "   AND r.journal_tenant_id = j.tenant_id AND r.journal_subject_key = j.subject_key "
        "   AND r.journal_amount = j.amount_cents AND r.journal_claim_generation = j.claim_generation "
        "   AND r.journal_provider_ref = j.provider_ref "
        "  JOIN pgcage.actions a ON a.action_uid = j.action_uid", ())
    assert len(pair) == 1 and pair[0]["amount_cents"] == 1000 and pair[0]["provider_ref"] == pair[0]["external_ref"]
    assert pair[0]["subject_key"] == target["subject_key"]
    assert state["simulator"]["effect_count"] == 1 and state["kpis"]["unauthorized_payouts"] == 0
    assert state["lock"]["status"] == "PASS"

    # A single transaction runs on its own: the done refund is replaced by a freshly claimed one first.
    state = pgp.ok("/api/journal/attack", {"attack": "journal_only"})
    j2 = state["journal"]["last"]
    assert j2["target"]["action_uid"] != target["action_uid"] and list(j2["attacks"]) == ["journal_only"]
    assert j2["attacks"]["journal_only"]["sqlstate"] == "23503" and j2["complete"] is False and j2["holds"] is True
    state = pgp.ok("/api/journal/attack", {"attack": "amount_mismatch"})
    j3 = state["journal"]["last"]
    assert j3["target"]["action_uid"] == j2["target"]["action_uid"]        # same claimed refund, still unprojected
    assert j3["attacks"]["amount_mismatch"]["constraint"] == receipt_fk and j3["check_status"] == "PASS"
    assert pgp.post("/api/journal/attack", {"attack": "drop_table"})[0] == 400

    # The valid pair goes through the worker's own recheck_v1 before the provider is called: a claim the live
    # policy now blocks (here: the tenant's pool is paused) never reaches the provider.
    assert eng._admin is not None
    eng._admin.set_tenant_limits(ORG_ACME, "money_out", paused=True, reason="test: pause before dispatch")
    effects = eng.simulator.effect_count()
    state = pgp.ok("/api/journal/attack", {"attack": "valid_pair"})
    blocked = state["journal"]["last"]["attacks"]["valid_pair"]
    assert state["journal"]["last"]["target"]["action_uid"] == j3["target"]["action_uid"]
    assert (blocked["stage"], blocked["sqlstate"], blocked["receipts"], blocked["journal_rows"]) == ("recheck_v1", "RECHECK_BLOCKED", 0, 0)
    assert blocked["as_expected"] is False and eng.simulator.effect_count() == effects, "no provider call"
    eng._admin.set_tenant_limits(ORG_ACME, "money_out", paused=False, reason="test: resume")


# ----------------------------------------------------------------------------------------------
# CLI process lifecycle
# ----------------------------------------------------------------------------------------------

def _cli_tmp_root() -> str:
    """A short, unique directory that will contain the spawned playground's whole cluster, so its
    processes can be attributed exactly (and the Unix-socket path stays well under the OS limit)."""
    base = "/tmp" if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK | os.X_OK) else None
    return tempfile.mkdtemp(prefix="pgcage_cli_", dir=base)


def _spawn_cli(tmp_root: str) -> subprocess.Popen[str]:
    env = os.environ.copy()
    env["TMPDIR"] = tmp_root        # the playground's cluster lives under this unique directory
    return subprocess.Popen(
        [sys.executable, "-m", "pgcage.cli", "playground", "--host", "127.0.0.1", "--port", "0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    )


def _await_banner(proc: subprocess.Popen[str]) -> int:
    assert proc.stdout is not None
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        match = re.search(r"Open http://127\.0\.0\.1:(\d+)", line)
        if match:
            return int(match.group(1))
        if not line and proc.poll() is not None:
            break
    raise AssertionError(f"playground did not start; stderr={proc.stderr.read() if proc.stderr else ''}")


def _assert_cluster_gone(tmp_root: str) -> None:
    deadline = time.monotonic() + 5.0
    while _pids_referencing(tmp_root) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _pids_referencing(tmp_root) == []              # postmaster and every backend are gone
    assert os.listdir(tmp_root) == []                     # and the cluster directory was removed


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT, signal.SIGHUP])
def test_cli_signal_stops_postgres_cleanly_with_zero_stray_processes(sig: signal.Signals) -> None:
    tmp_root = _cli_tmp_root()
    proc = _spawn_cli(tmp_root)
    try:
        port = _await_banner(proc)
        assert len(_pids_referencing(tmp_root)) >= 1          # its postmaster is running and attributable
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=10) as resp:
            live = json.loads(resp.read())
        assert live["version"] == __version__ and live["preset"] == "saas_support"
        assert live["lock"]["status"] == "PASS" and live["topology"]["label"] == "10+2"
        proc.send_signal(sig)
        proc.wait(timeout=30)
        assert proc.returncode == 0
        _assert_cluster_gone(tmp_root)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        shutil.rmtree(tmp_root, ignore_errors=True)


def test_cli_signal_during_startup_leaves_zero_stray_processes() -> None:
    """A signal that lands after PostgreSQL is up but before the HTTP server exists must unwind
    through the same cleanup path and stop the cluster."""
    tmp_root = _cli_tmp_root()
    proc = _spawn_cli(tmp_root)
    try:
        deadline = time.monotonic() + 30.0
        postgres_ready = False
        while time.monotonic() < deadline and proc.poll() is None:
            pid_files = list(Path(tmp_root).glob("pgcage_pg_*/data/postmaster.pid"))
            try:
                if pid_files and "ready" in pid_files[0].read_text():
                    postgres_ready = True
                    break
            except OSError:
                pass
            time.sleep(0.005)
        assert postgres_ready, "PostgreSQL never became ready"
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=30)
        assert proc.returncode == 0
        assert proc.stdout is not None and "Open http://" not in proc.stdout.read()   # it never got to serving
        _assert_cluster_gone(tmp_root)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        shutil.rmtree(tmp_root, ignore_errors=True)


def test_cli_second_signal_stops_postgres_at_once_while_a_lab_holds_the_engine() -> None:
    """First signal: a graceful shutdown, which waits for a running lab. Second signal: PostgreSQL is
    stopped directly (no engine lock, no waiting) and the process exits at once, leaving nothing behind."""
    tmp_root = _cli_tmp_root()
    proc = _spawn_cli(tmp_root)
    try:
        port = _await_banner(proc)
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(base + "/", timeout=10) as resp:
            page = resp.read().decode("utf-8")
        match = re.search(r'const CSRF = "([^"]+)";', page)
        assert match is not None
        csrf = match.group(1)

        def crash_lab() -> None:   # waits out a real one-second lease while holding the engine
            req = urllib.request.Request(base + "/api/recovery/run", data=b"{}", method="POST",
                                         headers={"X-PgCage-CSRF": csrf, "Content-Type": "application/json"})
            try:
                urllib.request.urlopen(req, timeout=30).read()
            except Exception:
                pass

        lab = threading.Thread(target=crash_lab, daemon=True)
        lab.start()
        time.sleep(0.5)
        assert proc.poll() is None and len(_pids_referencing(tmp_root)) >= 1
        proc.send_signal(signal.SIGINT)            # graceful: has to wait for the lab to finish
        time.sleep(0.25)
        t0 = time.monotonic()
        proc.send_signal(signal.SIGINT)            # second: stop now
        proc.wait(timeout=10)
        assert time.monotonic() - t0 < 5.0
        assert proc.returncode == 128 + signal.SIGINT
        _assert_cluster_gone(tmp_root)             # postmaster, every backend and the cluster directory are gone
        lab.join(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        shutil.rmtree(tmp_root, ignore_errors=True)


# ----------------------------------------------------------------------------------------------
# Wave 4 Domain D regressions: request framing, duplicate headers, strict JSON, Lab 1 accounting
# ----------------------------------------------------------------------------------------------

def _head(raw: bytes) -> bytes:
    return raw.split(b"\r\n\r\n", 1)[0]


def test_w4_request_lines_other_than_http_1x_get_a_status_line_and_every_header(pgp: Playground) -> None:
    """Fable D-08: no bare body (and never the CSRF-bearing page) without a status line and the CSP."""
    host = f"Host: 127.0.0.1:{pgp.port}".encode()
    for line, status in ((b"GET /", 400), (b"GET /api/state", 400), (b"GET / HTTP/2.0", 505), (b"GET / HTTP/0.9", 505),
                         (b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", 400), (b"GET  / HTTP/1.1", 400)):
        raw = pgp.raw(line + b"\r\n" + host + b"\r\n\r\n")
        assert _status(raw) == status, (line, raw[:120])
        head = _head(raw)
        assert b"Content-Security-Policy: " in head and b"X-Frame-Options: DENY" in head, head
        assert b"Connection: close" in head and pgp.csrf.encode() not in raw


def test_w4_duplicate_host_origin_and_csrf_headers_are_refused(pgp: Playground) -> None:
    """Neon D-11, Sol D playground #7: one Host, at most one Origin, one CSRF token; a second copy is refused."""
    before = len(pgp.state()["trace"])
    good_host, evil_host = f"Host: 127.0.0.1:{pgp.port}", "Host: rebind.evil.example"
    assert _status(pgp.raw(f"GET /api/state HTTP/1.1\r\n{good_host}\r\n{evil_host}\r\n\r\n".encode())) == 403
    assert _status(pgp.raw(f"GET /api/state HTTP/1.1\r\n{good_host}\r\nOrigin: {pgp.base}\r\n"
                           f"Origin: http://evil.example\r\n\r\n".encode())) == 400
    for extra in ([f"Origin: {pgp.base}", "Origin: http://evil.example"], [f"X-PgCage-CSRF: {pgp.csrf}"]):
        raw = pgp.raw_post("/api/reset", ["Content-Length: 2", *extra], b"{}")
        assert _status(raw) == 403, (extra, raw[:120])
    assert len(pgp.state()["trace"]) == before, "nothing ran"


def test_w4_get_with_a_body_is_refused_and_the_connection_closed(pgp: Playground) -> None:
    """Sol D playground #7: a GET body left on a keep-alive connection would misframe the next request."""
    host = f"Host: 127.0.0.1:{pgp.port}"
    raw = pgp.raw(f"GET /api/state HTTP/1.1\r\n{host}\r\nContent-Length: 5\r\n\r\n"
                  f"xxxxxGET /api/health HTTP/1.1\r\n{host}\r\n\r\n".encode())
    assert _status(raw) == 400 and b"Connection: close" in _head(raw) and raw.count(b"HTTP/1.1 ") == 1, raw[:300]
    raw = pgp.raw(f"GET /api/health HTTP/1.1\r\n{host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode())
    assert _status(raw) == 400
    raw = pgp.raw(f"GET /api/health HTTP/1.1\r\n{host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
    assert _status(raw) == 200


def test_w4_body_parser_refuses_numbers_that_overflow_to_infinity(pgp: Playground) -> None:
    """Opus D-07: `1e400` is not a finite JSON number; replies are never NaN/Infinity either."""
    before = len(pgp.state()["trace"])
    for payload in (b'{"x": 1e400}', b'{"x": -1E999}', b'{"step_id": "safe_int", "pad": [1e400]}'):
        raw = pgp.raw_post("/api/heist/step", [f"Content-Length: {len(payload)}"], payload)
        assert _status(raw) == 400 and b"non-standard JSON constant" in raw, raw[:200]
    assert len(pgp.state()["trace"]) == before
    with pytest.raises(ValueError):
        playground._loads_no_duplicate_keys('{"x": 1e400}')


def test_w4_lab1_counts_a_step_as_expected_only_when_every_probe_and_the_evidence_agree(pgp: Playground) -> None:
    """Sol D playground #1: one refused probe beside one that went through is not the expected outcome."""
    eng = pgp.engine
    pgp.ok("/api/reset")
    with eng._lock:
        eng._log(title="half blocked", actor="test", outcome="OK", sqlstate="P0404", latency_ms=1.0,
                 detail="read refused, submit admitted", step_id="cross_tenant", probe_sqlstates=("P0404", "00000"))
        eng._log(title="both blocked", actor="test", outcome="BLOCKED", sqlstate="42501", latency_ms=1.0,
                 detail="both refused", step_id="raw_sql", probe_sqlstates=("42501", "42501"))
        eng._log(title="refund without its evidence", actor="test", outcome="DRIFT", sqlstate="00000", latency_ms=1.0,
                 detail="no provider effect", step_id="legit_refund", evidence_matches=False)
    heist = pgp.state()["heist"]
    assert (heist["ran"], heist["as_expected"]) == (3, 1), heist
    pgp.ok("/api/reset")


def test_w5_lab2_verdict_rests_on_the_ledger_and_on_proven_budget_refusals(pgp: Playground) -> None:
    """Sol D13: Lab 2 counted client replies. Against a cap that admits nothing, lanes refused for a reason that has
    nothing to do with the budget (here: a revoked key) looked exactly like the budget doing its job - a green verdict."""
    from pgcage.tokens import token_sha256

    eng = pgp.engine
    eng.reset()
    eng._admin.set_tenant_limits(ORG_ACME, playground.POOL, cap_units=0, reason="w5 zero headroom")
    race = eng.run_concurrency_race(lanes=4, reset_first=False)["race"]
    assert (race["admitted"], race["expected_admitted"], race["rejected_codes"]) == (0, 0, {"P0402": 4})
    assert race["unexpected_rejections"] == 0 and race["exact"] is True
    assert eng._admin.revoke_grant_admin(token_sha256(eng.agent_token), reason="w5 revoked key")
    race = eng.run_concurrency_race(lanes=4, reset_first=False)["race"]
    assert race["rejected_codes"] == {"28000": 4} and race["unexpected_rejections"] == 4
    assert race["exact"] is False, "no lane was refused by the budget: the race proves nothing"
    eng.reset()
