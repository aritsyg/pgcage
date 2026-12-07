"""OIDC / JWT Ephemeral Grant Broker for pgcage (Stage 4 Control Plane).

Eliminates static 7-login `.env` sprawl by verifying short-lived signed OIDC/JWT identity
tokens (HS256 symmetric keys and RS256 / JWKS asymmetric keys using zero third-party crypto
dependencies) and exchanging verified IdP claims (`sub`, `groups`, `tenant`) via declarative
role bindings into short-lived, revocable `pgc1_` grants minted through the split issuer
planes (`mint_agent_grant_v1` / `mint_approver_grant_v1`).

Security invariants:
- **Zero plaintext tokens in Postgres or logs:** 256-bit `pgc1_` tokens are generated locally
  and only `sha256(token)` crosses the wire to Postgres; audit events record only `grant_sha256`
  and `grant_id`.
- **Algorithm pinning & no confusion:** refuses `alg=none`, rejects mismatched key types
  (an RSA JWK can never verify an HS256 token), and verifies RS256 with exact RFC 8017
  EMSA-PKCS1-v1_5 DER DigestInfo comparison (immune to Bleichenbacher `e=3` padding forgery).
- **Strict temporal & replay checks:** validates `iss`, `aud`, `exp`, `nbf`, `sub`, and
  single-use `jti` replay protection via a thread-safe TTL cache (or custom `ReplayStore`).
- **Split issuer custody preserved:** `OidcGrantBroker` holds separate `agent_issuer` and
  `approver_issuer` clients; a single-lane deployment only supplies the issuer it owns.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Protocol, Sequence

from pgcage.control_plane.audit_sink import AuditSink
from pgcage.tokens import (
    MAX_AGENT_TTL_S,
    MAX_APPROVER_TTL_S,
    new_token,
    token_sha256,
)
from pgcage.v5_runtime import PgCageV1Client, grant_id_of

# RFC 8017 §9.2 ASN.1 DER DigestInfo prefix for SHA-256
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_MIN_RSA_MODULUS_BITS = 2048
_SAFE_IDENTITY_RE = re.compile(r"^[!-~]{1,128}$")
_SUPPORTED_ALGS = frozenset({"HS256", "RS256"})
_MAX_JWT_BYTES = 16384


class JwtVerificationError(ValueError):
    """Base error raised when an OIDC/JWT token fails verification."""


class JwtExpiredError(JwtVerificationError):
    """JWT `exp` is in the past (beyond allowed clock skew)."""


class JwtNotYetValidError(JwtVerificationError):
    """JWT `nbf` is in the future (beyond allowed clock skew)."""


class JwtReplayError(JwtVerificationError):
    """JWT `jti` has already been consumed within its validity window."""


class GrantBindingError(PermissionError):
    """Verified JWT claims did not match any authorized role binding or requested widened scopes."""


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise JwtVerificationError("empty base64url segment")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        raise JwtVerificationError("invalid base64url characters")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(segment + pad)
    except Exception as exc:
        raise JwtVerificationError(f"malformed base64url encoding: {exc}") from None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _strict_json_loads(raw: bytes, label: str) -> dict[str, Any]:
    def _no_const(_c: str) -> Any:
        raise ValueError("non-JSON constant")

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key {k!r}")
            out[k] = v
        return out

    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_no_const)
    except Exception as exc:
        raise JwtVerificationError(f"invalid JWT {label} JSON: {exc}") from None
    if not isinstance(obj, dict):
        raise JwtVerificationError(f"JWT {label} must be a JSON object")
    return obj


def _verify_rs256_jwk(jwk: Mapping[str, Any], signing_input: bytes, signature: bytes) -> bool:
    """Verify RSASSA-PKCS1-v1_5 SHA-256 signature against an RSA JWK using pure stdlib."""
    if jwk.get("kty") != "RSA":
        return False
    alg = jwk.get("alg")
    if alg is not None and alg != "RS256":
        return False
    use = jwk.get("use")
    if use is not None and use != "sig":
        return False
    n_b64 = jwk.get("n")
    e_b64 = jwk.get("e")
    if not isinstance(n_b64, str) or not isinstance(e_b64, str):
        return False
    try:
        n_bytes = _b64url_decode(n_b64)
        e_bytes = _b64url_decode(e_b64)
    except JwtVerificationError:
        return False
    n = int.from_bytes(n_bytes, "big")
    e = int.from_bytes(e_bytes, "big")
    if n.bit_length() < _MIN_RSA_MODULUS_BITS:
        raise JwtVerificationError(f"RSA JWK modulus too small ({n.bit_length()} < {_MIN_RSA_MODULUS_BITS} bits)")
    if e < 3 or (e % 2) == 0 or e >= n:
        raise JwtVerificationError("invalid RSA public exponent")
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
    ps_len = k - len(digest_info) - 3
    if ps_len < 8:
        return False
    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    return hmac.compare_digest(em, expected_em)


def encode_hs256_jwt(
    claims: Mapping[str, Any],
    secret: str | bytes,
    *,
    kid: str | None = None,
    extra_headers: Mapping[str, Any] | None = None,
) -> str:
    """Helper to sign an HS256 JWT (useful for internal service issuers and tests)."""
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not key:
        raise ValueError("HS256 secret must not be empty")
    header: dict[str, Any] = {"alg": "HS256", "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    if extra_headers:
        header.update(extra_headers)
    h_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(dict(claims), sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def encode_rs256_jwt(
    claims: Mapping[str, Any],
    *,
    n: int,
    d: int,
    kid: str | None = None,
    extra_headers: Mapping[str, Any] | None = None,
) -> str:
    """Pure-stdlib RS256 JWT signer given RSA modulus `n` and private exponent `d`."""
    if n.bit_length() < _MIN_RSA_MODULUS_BITS:
        raise ValueError(f"RSA modulus must be at least {_MIN_RSA_MODULUS_BITS} bits")
    header: dict[str, Any] = {"alg": "RS256", "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    if extra_headers:
        header.update(extra_headers)
    h_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(dict(claims), sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    k = (n.bit_length() + 7) // 8
    digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
    ps_len = k - len(digest_info) - 3
    if ps_len < 8:
        raise ValueError("RSA key too small for PKCS#1 v1.5 SHA-256")
    em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    sig_int = pow(int.from_bytes(em, "big"), d, n)
    sig_bytes = sig_int.to_bytes(k, "big")
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig_bytes)}"


# ---------------------------------------------------------------------------
# JTI Replay Cache
# ---------------------------------------------------------------------------

class ReplayStore(Protocol):
    """Replay protection store for JWT `jti` identifiers."""

    def consume(self, replay_key: str, expires_at: float, now: float) -> bool:
        """Atomically record `replay_key` until `expires_at`. Returns True if fresh, False on replay."""
        ...


class JtiReplayCache:
    """Thread-safe in-memory TTL cache preventing JWT `jti` replay."""

    def __init__(self, *, max_entries: int = 100_000) -> None:
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}

    def consume(self, replay_key: str, expires_at: float, now: float) -> bool:
        with self._lock:
            # Prune expired entries opportunistically.
            expired = [k for k, exp in self._seen.items() if exp <= now]
            for k in expired:
                del self._seen[k]
            existing = self._seen.get(replay_key)
            if existing is not None and existing > now:
                return False
            if len(self._seen) >= self._max_entries:
                # Evict the soonest-expiring entry if full.
                oldest_key = min(self._seen, key=self._seen.__getitem__)
                del self._seen[oldest_key]
            self._seen[replay_key] = expires_at
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)


# ---------------------------------------------------------------------------
# JWKS / Key Resolver
# ---------------------------------------------------------------------------

class JwksKeyStore:
    """Static or HTTPS-fetched JWKS store with TTL caching and refresh-on-miss."""

    def __init__(
        self,
        *,
        keys: Sequence[Mapping[str, Any]] | None = None,
        jwks_uri: str | None = None,
        cache_ttl_seconds: int = 300,
        min_refresh_interval_seconds: int = 10,
        fetcher: Callable[[str], dict[str, Any]] | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        if keys is None and jwks_uri is None:
            raise ValueError("JwksKeyStore requires either static `keys` or `jwks_uri`")
        if jwks_uri is not None:
            parsed = urllib.parse.urlparse(jwks_uri)
            if parsed.scheme != "https" or not parsed.netloc:
                raise ValueError("jwks_uri must be a valid https:// URL")
            if parsed.username or parsed.password:
                raise ValueError("jwks_uri must not contain embedded credentials")
        self._static_keys: list[dict[str, Any]] = [dict(k) for k in (keys or ())]
        self._jwks_uri = jwks_uri
        self._cache_ttl = max(1, int(cache_ttl_seconds))
        self._min_refresh_interval = max(0, int(min_refresh_interval_seconds))
        self._fetcher = fetcher or self._default_fetch
        self._timeout = float(timeout_seconds)
        self._lock = threading.Lock()
        self._cached_keys: list[dict[str, Any]] = []
        self._fetched_at: float = 0.0

    def _default_fetch(self, uri: str) -> dict[str, Any]:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any) -> Any:
                raise JwtVerificationError(f"HTTP redirects are disabled for JWKS fetch (status {code})")

        req = urllib.request.Request(uri, headers={"Accept": "application/json"}, method="GET")
        ctx = ssl.create_default_context()
        opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=self._timeout) as resp:  # noqa: S310 - scheme validated https, redirects disabled
            body = resp.read(262_145)
        if len(body) > 262_144:
            raise JwtVerificationError("JWKS response exceeded maximum size (256 KiB)")
        parsed = _strict_json_loads(body, "JWKS")
        return parsed

    def _refresh_locked(self, now: float, *, force: bool = False) -> None:
        if self._jwks_uri is None:
            return
        if not force and self._cached_keys and (now - self._fetched_at) < self._cache_ttl:
            return
        if force and self._fetched_at > 0 and (now - self._fetched_at) < self._min_refresh_interval:
            return
        doc = self._fetcher(self._jwks_uri)
        raw_keys = doc.get("keys")
        if not isinstance(raw_keys, list):
            raise JwtVerificationError("JWKS document missing 'keys' array")
        self._cached_keys = [dict(k) for k in raw_keys if isinstance(k, Mapping)]
        self._fetched_at = now

    def candidates(self, kid: str | None, *, now: float | None = None) -> list[dict[str, Any]]:
        ts = time.time() if now is None else now
        with self._lock:
            self._refresh_locked(ts, force=False)
            pool = [*self._static_keys, *self._cached_keys]
            if kid is not None:
                matched = [k for k in pool if k.get("kid") == kid]
                if not matched and self._jwks_uri is not None:
                    self._refresh_locked(ts, force=True)
                    pool = [*self._static_keys, *self._cached_keys]
                    matched = [k for k in pool if k.get("kid") == kid]
                return matched
            return pool


# ---------------------------------------------------------------------------
# JWT Verifier
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VerifiedJwt:
    header: dict[str, Any]
    claims: dict[str, Any]
    subject: str
    issuer: str
    jti: str | None
    expires_at: float


class JwtVerifier:
    """Strict OIDC/JWT verifier supporting HS256 and RS256/JWKS with `jti` replay protection."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        allowed_algorithms: Sequence[str] = ("RS256", "HS256"),
        hs256_secrets: Mapping[str, str | bytes] | str | bytes | None = None,
        jwks: JwksKeyStore | None = None,
        clock_skew_seconds: int = 30,
        require_jti: bool = True,
        replay_store: ReplayStore | None = None,
        max_token_lifetime_seconds: int | None = None,
    ) -> None:
        if not issuer or not audience:
            raise ValueError("issuer and audience are required")
        algs = frozenset(allowed_algorithms)
        if not algs or not (algs <= _SUPPORTED_ALGS):
            raise ValueError(f"allowed_algorithms must be a non-empty subset of {sorted(_SUPPORTED_ALGS)}")
        self.issuer = issuer
        self.audience = audience
        self.allowed_algorithms = algs
        self.clock_skew_seconds = max(0, int(clock_skew_seconds))
        self.require_jti = bool(require_jti)
        self.replay_store: ReplayStore = replay_store if replay_store is not None else JtiReplayCache()
        self.max_token_lifetime_seconds = max_token_lifetime_seconds
        self.jwks = jwks

        self._hs_default: bytes | None = None
        self._hs_by_kid: dict[str, bytes] = {}
        if isinstance(hs256_secrets, (str, bytes)):
            raw = hs256_secrets.encode("utf-8") if isinstance(hs256_secrets, str) else bytes(hs256_secrets)
            if not raw:
                raise ValueError("HS256 secret must not be empty")
            self._hs_default = raw
        elif isinstance(hs256_secrets, Mapping):
            for k, v in hs256_secrets.items():
                raw = v.encode("utf-8") if isinstance(v, str) else bytes(v)
                if not raw:
                    raise ValueError(f"HS256 secret for kid={k!r} must not be empty")
                self._hs_by_kid[str(k)] = raw

        if "HS256" in algs and self._hs_default is None and not self._hs_by_kid and "RS256" not in algs:
            raise ValueError("HS256 enabled without any hs256_secrets configured")
        if "RS256" in algs and self.jwks is None and "HS256" not in algs:
            raise ValueError("RS256 enabled without a JwksKeyStore configured")

    def verify(self, token: str, *, now: float | None = None) -> VerifiedJwt:
        if not isinstance(token, str) or not token or len(token) > _MAX_JWT_BYTES:
            raise JwtVerificationError("JWT must be a non-empty bounded string")
        parts = token.split(".")
        if len(parts) != 3:
            raise JwtVerificationError("JWT must have exactly 3 dot-separated segments")
        h_b64, p_b64, s_b64 = parts
        header = _strict_json_loads(_b64url_decode(h_b64), "header")
        claims = _strict_json_loads(_b64url_decode(p_b64), "payload")
        signature = _b64url_decode(s_b64)

        alg = header.get("alg")
        if not isinstance(alg, str) or alg == "none" or alg not in self.allowed_algorithms:
            raise JwtVerificationError(f"disallowed or unsupported JWT alg: {alg!r}")
        if header.get("crit") is not None:
            raise JwtVerificationError("unsupported critical JWT header extensions")

        kid = header.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise JwtVerificationError("JWT kid must be a string")

        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        ts = time.time() if now is None else float(now)

        if alg == "HS256":
            self._verify_hs256(kid, signing_input, signature)
        elif alg == "RS256":
            self._verify_rs256(kid, signing_input, signature, now=ts)
        else:  # pragma: no cover
            raise JwtVerificationError(f"unsupported alg: {alg!r}")

        # Validate standard claims after cryptographic verification
        iss = claims.get("iss")
        if not isinstance(iss, str) or not hmac.compare_digest(iss, self.issuer):
            raise JwtVerificationError("JWT issuer mismatch")

        aud = claims.get("aud")
        if isinstance(aud, str):
            aud_ok = hmac.compare_digest(aud, self.audience)
        elif isinstance(aud, list) and all(isinstance(x, str) for x in aud):
            aud_ok = any(hmac.compare_digest(x, self.audience) for x in aud)
        else:
            aud_ok = False
        if not aud_ok:
            raise JwtVerificationError("JWT audience mismatch")

        exp = claims.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            raise JwtVerificationError("JWT missing numeric exp claim")
        exp_f = float(exp)
        if ts >= exp_f + self.clock_skew_seconds:
            raise JwtExpiredError("JWT has expired")

        if "nbf" in claims:
            nbf = claims["nbf"]
            if isinstance(nbf, bool) or not isinstance(nbf, (int, float)):
                raise JwtVerificationError("JWT nbf claim must be numeric")
            if ts + self.clock_skew_seconds < float(nbf):
                raise JwtNotYetValidError("JWT is not yet valid (nbf)")

        if "iat" in claims:
            iat = claims["iat"]
            if isinstance(iat, bool) or not isinstance(iat, (int, float)):
                raise JwtVerificationError("JWT iat claim must be numeric")
            if float(iat) > ts + self.clock_skew_seconds:
                raise JwtVerificationError("JWT iat is in the future")
            if self.max_token_lifetime_seconds is not None and (exp_f - float(iat)) > self.max_token_lifetime_seconds:
                raise JwtVerificationError("JWT lifetime exceeds max_token_lifetime_seconds")

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise JwtVerificationError("JWT missing non-empty sub claim")

        jti = claims.get("jti")
        if self.require_jti:
            if not isinstance(jti, str) or not jti.strip():
                raise JwtVerificationError("JWT missing required jti claim for replay protection")
        elif jti is not None and (not isinstance(jti, str) or not jti.strip()):
            raise JwtVerificationError("JWT jti must be a non-empty string when present")

        if jti is not None:
            replay_key = f"{iss}\x1f{jti}"
            if not self.replay_store.consume(replay_key, exp_f + self.clock_skew_seconds, ts):
                raise JwtReplayError(f"JWT jti replay detected: {jti!r}")

        return VerifiedJwt(
            header=header,
            claims=claims,
            subject=sub,
            issuer=iss,
            jti=jti,
            expires_at=exp_f,
        )

    def _verify_hs256(self, kid: str | None, signing_input: bytes, signature: bytes) -> None:
        secret: bytes | None
        if kid is not None:
            secret = self._hs_by_kid.get(kid)
            if secret is None and not self._hs_by_kid:
                secret = self._hs_default
        else:
            secret = self._hs_default
            if secret is None and len(self._hs_by_kid) == 1:
                secret = next(iter(self._hs_by_kid.values()))
        if secret is None:
            raise JwtVerificationError("no matching HS256 secret found")
        expected = hmac.new(secret, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise JwtVerificationError("HS256 signature verification failed")

    def _verify_rs256(self, kid: str | None, signing_input: bytes, signature: bytes, *, now: float) -> None:
        if self.jwks is None:
            raise JwtVerificationError("RS256 token rejected: no JWKS configured")
        candidates = self.jwks.candidates(kid, now=now)
        if not candidates:
            raise JwtVerificationError("no matching RSA JWK found")
        for jwk in candidates:
            if _verify_rs256_jwk(jwk, signing_input, signature):
                return
        raise JwtVerificationError("RS256 signature verification failed")


# ---------------------------------------------------------------------------
# Declarative Role Bindings & Ephemeral Grant Broker
# ---------------------------------------------------------------------------

def _extract_claim(claims: Mapping[str, Any], path: str) -> Any:
    cur: Any = claims
    for part in path.split("."):
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _extract_groups(claims: Mapping[str, Any], groups_claim: str) -> set[str]:
    raw = _extract_claim(claims, groups_claim)
    if isinstance(raw, str):
        return {raw}
    if isinstance(raw, (list, tuple, set)):
        return {str(g) for g in raw if isinstance(g, str)}
    return set()


@dataclass(frozen=True)
class RoleBinding:
    """Declarative mapping from verified IdP claims to an ephemeral pgcage grant."""

    name: str
    lane: str  # "agent" or "approver"
    scopes: tuple[str, ...]
    max_ttl_seconds: int = 300
    match_groups: tuple[str, ...] = ()
    require_all_groups: bool = False
    match_subjects: tuple[str, ...] = ()
    match_tenants: tuple[str, ...] = ()
    match_claims: Mapping[str, Any] = field(default_factory=dict)
    groups_claim: str = "groups"
    tenant_claim: str | None = "tenant"
    static_tenant: str | None = None
    actor_claim: str = "sub"
    actor_prefix: str = ""
    on_behalf_of_claim: str | None = None
    pool_caps: Mapping[str, int] | None = None
    delegable: bool = False
    max_depth: int = 0
    label_prefix: str = "oidc"

    def __post_init__(self) -> None:
        if self.lane not in ("agent", "approver"):
            raise ValueError(f"binding {self.name!r}: lane must be 'agent' or 'approver'")
        if not self.scopes:
            raise ValueError(f"binding {self.name!r}: scopes must be non-empty")
        hard_max = MAX_AGENT_TTL_S if self.lane == "agent" else MAX_APPROVER_TTL_S
        if self.max_ttl_seconds < 1 or self.max_ttl_seconds > hard_max:
            raise ValueError(f"binding {self.name!r}: max_ttl_seconds must be within 1..{hard_max}")
        if self.lane == "approver" and (self.pool_caps is not None or self.delegable or self.max_depth):
            raise ValueError(f"binding {self.name!r}: pool_caps/delegable/max_depth apply to agent bindings only")
        if self.delegable and self.max_depth < 1:
            raise ValueError(f"binding {self.name!r}: delegable binding requires max_depth >= 1")
        if not self.delegable and self.max_depth != 0:
            raise ValueError(f"binding {self.name!r}: max_depth requires delegable=True")

    def matches(self, claims: Mapping[str, Any]) -> bool:
        if self.match_subjects:
            sub = claims.get("sub")
            if sub not in self.match_subjects:
                return False
        if self.match_groups:
            groups = _extract_groups(claims, self.groups_claim)
            if self.require_all_groups:
                if not set(self.match_groups).issubset(groups):
                    return False
            elif not (groups & set(self.match_groups)):
                return False
        if self.match_tenants:
            tenant = self.resolve_tenant(claims)
            if tenant not in self.match_tenants:
                return False
        for claim_path, expected in self.match_claims.items():
            if _extract_claim(claims, claim_path) != expected:
                return False
        return True

    def resolve_tenant(self, claims: Mapping[str, Any]) -> str | None:
        if self.static_tenant is not None:
            return self.static_tenant
        if self.tenant_claim is None:
            return None
        val = _extract_claim(claims, self.tenant_claim)
        if val is None:
            return None
        if not isinstance(val, str) or not val.strip():
            raise GrantBindingError(f"binding {self.name!r}: tenant claim {self.tenant_claim!r} must be a non-empty string")
        return val.strip()

    def resolve_actor(self, claims: Mapping[str, Any]) -> str:
        raw = _extract_claim(claims, self.actor_claim)
        if not isinstance(raw, str) or not raw.strip():
            raise GrantBindingError(f"binding {self.name!r}: actor claim {self.actor_claim!r} missing")
        actor = f"{self.actor_prefix}{raw.strip()}"
        if not _SAFE_IDENTITY_RE.fullmatch(actor):
            raise GrantBindingError(f"binding {self.name!r}: derived actor fails printable-ASCII identity rules")
        return actor

    def resolve_on_behalf_of(self, claims: Mapping[str, Any]) -> str | None:
        if self.on_behalf_of_claim is None:
            return None
        raw = _extract_claim(claims, self.on_behalf_of_claim)
        if raw is None:
            return None
        if not isinstance(raw, str) or not raw.strip():
            raise GrantBindingError(f"binding {self.name!r}: on_behalf_of claim must be a non-empty string")
        obo = raw.strip()
        if not _SAFE_IDENTITY_RE.fullmatch(obo):
            raise GrantBindingError(f"binding {self.name!r}: derived on_behalf_of fails identity rules")
        return obo


@dataclass(frozen=True)
class BrokeredGrant:
    """Result of exchanging a verified OIDC/JWT for a short-lived `pgc1_` grant."""

    token: str = field(repr=False)
    grant_sha256: str
    grant_id: str
    lane: str
    binding_name: str
    tenant_id: str | None
    actor: str
    on_behalf_of: str | None
    scopes: tuple[str, ...]
    ttl_seconds: int
    expires_at: str | None
    jti: str | None
    reply: dict[str, Any]


class OidcGrantBroker:
    """Exchanges verified OIDC JWTs into short-lived `pgcage` grants via split issuer planes."""

    def __init__(
        self,
        verifier: JwtVerifier,
        bindings: Sequence[RoleBinding],
        *,
        agent_issuer: PgCageV1Client | None = None,
        approver_issuer: PgCageV1Client | None = None,
        audit_sink: AuditSink | None = None,
        cluster_id: str | None = None,
        clamp_ttl_to_jwt_exp: bool = True,
    ) -> None:
        if not bindings:
            raise ValueError("OidcGrantBroker requires at least one RoleBinding")
        if agent_issuer is None and approver_issuer is None:
            raise ValueError("configure at least one of agent_issuer or approver_issuer")
        self.verifier = verifier
        self.bindings = tuple(bindings)
        self.agent_issuer = agent_issuer
        self.approver_issuer = approver_issuer
        self.audit_sink = audit_sink
        self.cluster_id = cluster_id
        self.clamp_ttl_to_jwt_exp = clamp_ttl_to_jwt_exp

    def _select_binding(
        self,
        claims: Mapping[str, Any],
        *,
        binding_name: str | None = None,
        lane: str | None = None,
    ) -> RoleBinding:
        for binding in self.bindings:
            if binding_name is not None and binding.name != binding_name:
                continue
            if lane is not None and binding.lane != lane:
                continue
            if binding.matches(claims):
                return binding
        raise GrantBindingError("JWT claims matched no authorized pgcage role binding")

    def exchange(
        self,
        jwt_token: str,
        *,
        binding_name: str | None = None,
        lane: str | None = None,
        requested_scopes: Sequence[str] | None = None,
        requested_ttl_seconds: int | None = None,
        requested_pool_caps: Mapping[str, int] | None = None,
        now: float | None = None,
    ) -> BrokeredGrant:
        """Verify `jwt_token`, map claims through role bindings, and mint a short-lived `pgc1_` grant."""
        ts = time.time() if now is None else float(now)
        verified = self.verifier.verify(jwt_token, now=ts)
        binding = self._select_binding(verified.claims, binding_name=binding_name, lane=lane)

        # Scope attenuation: requested scopes must be a non-empty subset of binding.scopes
        if requested_scopes is not None:
            req_set = tuple(dict.fromkeys(str(s) for s in requested_scopes))
            if not req_set or not set(req_set).issubset(set(binding.scopes)):
                raise GrantBindingError(
                    f"requested_scopes {list(req_set)!r} exceed binding {binding.name!r} scopes {list(binding.scopes)!r}"
                )
            effective_scopes = req_set
        else:
            effective_scopes = binding.scopes

        # TTL clamping
        hard_max = MAX_AGENT_TTL_S if binding.lane == "agent" else MAX_APPROVER_TTL_S
        ttl = binding.max_ttl_seconds
        if requested_ttl_seconds is not None:
            if isinstance(requested_ttl_seconds, bool) or not isinstance(requested_ttl_seconds, int) or requested_ttl_seconds < 1:
                raise ValueError("requested_ttl_seconds must be a positive integer")
            ttl = min(ttl, requested_ttl_seconds)
        if self.clamp_ttl_to_jwt_exp:
            remaining = int(verified.expires_at - ts)
            if remaining < 1:
                raise JwtExpiredError("JWT remaining lifetime is less than 1 second")
            ttl = min(ttl, remaining)
        ttl = min(ttl, hard_max)

        tenant_id = binding.resolve_tenant(verified.claims)
        actor = binding.resolve_actor(verified.claims)
        obo = binding.resolve_on_behalf_of(verified.claims) if binding.lane == "agent" else None

        # Effective pool_caps (agent lane only): requested caps can only NARROW binding caps.
        effective_pool_caps: dict[str, int] | None = None
        if binding.lane == "agent":
            if binding.pool_caps is not None:
                effective_pool_caps = {str(k): int(v) for k, v in binding.pool_caps.items()}
            if requested_pool_caps is not None:
                if effective_pool_caps is None:
                    effective_pool_caps = {str(k): int(v) for k, v in requested_pool_caps.items()}
                else:
                    for pool, cap in requested_pool_caps.items():
                        cap_i = int(cap)
                        if pool in effective_pool_caps and cap_i > effective_pool_caps[pool]:
                            raise GrantBindingError(
                                f"requested pool_cap {pool}={cap_i} exceeds binding cap {effective_pool_caps[pool]}"
                            )
                        effective_pool_caps[str(pool)] = cap_i
        elif requested_pool_caps is not None:
            raise GrantBindingError("pool_caps cannot be requested for approver grants")

        # Generate 256-bit bearer secret locally; Postgres receives ONLY sha256(token)
        token = new_token()
        digest_hex = token_sha256(token).hex()
        gid = grant_id_of(digest_hex)
        label = f"{binding.label_prefix}:{binding.name}"[:128]

        if binding.lane == "agent":
            if self.agent_issuer is None:
                raise GrantBindingError("broker has no agent_issuer configured for agent role binding")
            reply = self.agent_issuer.mint_agent_grant(
                token,
                tenant_id,
                actor,
                list(effective_scopes),
                ttl,
                pool_caps=effective_pool_caps,
                on_behalf_of=obo,
                minted_label=label,
                delegable=binding.delegable,
                max_depth=binding.max_depth if binding.delegable else None,
            )
        else:
            if self.approver_issuer is None:
                raise GrantBindingError("broker has no approver_issuer configured for approver role binding")
            reply = self.approver_issuer.mint_approver_grant(
                token,
                tenant_id,
                actor,
                list(effective_scopes),
                ttl,
                minted_label=label,
            )

        expires_at = reply.get("expires_at") if isinstance(reply, Mapping) else None
        if self.audit_sink is not None:
            self.audit_sink.emit(
                "grant.minted",
                {
                    "lane": binding.lane,
                    "binding": binding.name,
                    "grant_sha256": digest_hex,
                    "grant_id": gid,
                    "subject": verified.subject,
                    "issuer": verified.issuer,
                    "jti": verified.jti,
                    "actor": actor,
                    "on_behalf_of": obo,
                    "scopes": list(effective_scopes),
                    "ttl_seconds": ttl,
                    "delegable": binding.delegable,
                    "max_depth": binding.max_depth,
                    "expires_at": expires_at,
                },
                cluster_id=self.cluster_id,
                tenant_id=tenant_id,
                actor=actor,
                ts=datetime.fromtimestamp(ts, tz=timezone.utc),
            )

        return BrokeredGrant(
            token=token,
            grant_sha256=digest_hex,
            grant_id=gid,
            lane=binding.lane,
            binding_name=binding.name,
            tenant_id=tenant_id,
            actor=actor,
            on_behalf_of=obo,
            scopes=effective_scopes,
            ttl_seconds=ttl,
            expires_at=str(expires_at) if expires_at is not None else None,
            jti=verified.jti,
            reply=dict(reply) if isinstance(reply, Mapping) else {},
        )
