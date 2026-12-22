"""Per-line isolated loopback HTTP/1.1 proxy listener (Spec 01).

Each channel line binds its own ephemeral `127.0.0.1:0` socket with a dedicated
`LineTrustProfile` (`self` | `provider_edge` | `untrusted_relay`), preventing
single-line policy overflow (Pitfall B).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import posixpath
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from core.config_redact import ALL_SECRET_TOKEN_PREFIXES, redact_text_by_value
from core.decision_kernel import V5, is_trust_strictly_higher
from core.framing import (
    DEFAULT_MAX_BODY_BYTES,
    UPLOAD_MAX_BODY_BYTES,
    SseCounter,
    has_forbidden_query_token,
    read_bounded_body,
    send_bytes_framed,
    send_json_framed,
    stream_response_framed,
)
from handshake.bus import HandshakeBus

# Strict 原语 4: paths unconditionally hard-denied (403) on EVERY public ingress listener
PUBLIC_ADMIN_DENY_PREFIXES: tuple[str, ...] = (
    "/admin",
    "/internal",
    "/_handshake",
    "/_api",
    "/api/config",
    "/api/lines",
    "/api/ingress",
    "/api/overview",
    "/api/station",
    "/api/prompt",
    "/api/control",
    "/api/tuning",
    "/api/topology",
    "/api/agent-log",
    "/api/browser",
    "/api/panel",
    "/api/ui",
    "/status",
    "/ui/",
)

# Publicly readable discovery/OAuth/MCP route prefixes permitted when registered in P2
PUBLIC_UNAUTH_ALLOWED_PREFIXES: tuple[str, ...] = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
    "/oauth/",
)

# Single-source forbidden credential prefixes on untrusted_relay (everything except sshtok_)
_FORBIDDEN_RELAY_KEY_PREFIXES: tuple[str, ...] = tuple(
    f"{p}_" for p in ALL_SECRET_TOKEN_PREFIXES if p != "sshtok"
)

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


@dataclass(frozen=True)
class LineTrustProfile:
    line_name: str
    tls_tier: str  # "self" | "provider_edge" | "untrusted_relay"
    require_scoped_token: bool = False  # True mandatory on untrusted_relay!

    def __post_init__(self) -> None:
        if self.tls_tier not in ("self", "provider_edge", "untrusted_relay"):
            raise ValueError(f"invalid tls_tier: {self.tls_tier}")
        if self.tls_tier == "untrusted_relay" and not self.require_scoped_token:
            raise ValueError("untrusted_relay MUST set require_scoped_token=True")


def _path_matches_prefix(path: str, prefix: str) -> bool:
    p = (path or "/").split("?", 1)[0]
    if prefix.endswith("*"):
        return p.startswith(prefix[:-1])
    if prefix.endswith("/"):
        return p.startswith(prefix) or p == prefix[:-1]
    return p == prefix or p.startswith(prefix + "/")


def _has_path_traversal(clean_path: str) -> bool:
    """Detect dot-segment traversal, backslashes, NUL bytes, or encoded variants (up to 3x unquote)."""
    cur = clean_path or "/"
    for _ in range(3):
        if "\\" in cur or "\x00" in cur:
            return True
        segs = cur.split("/")
        if any(s in ("..", ".") for s in segs):
            return True
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return False


def _normalize_clean_path(clean_path: str) -> str:
    had_trailing = clean_path.endswith("/") and len(clean_path) > 1
    norm = posixpath.normpath(clean_path or "/")
    if not norm.startswith("/"):
        norm = "/" + norm
    if had_trailing and not norm.endswith("/"):
        norm += "/"
    return norm


def _route_allowed(path: str, registered_routes: tuple[str, ...]) -> bool:
    for r in registered_routes:
        if _path_matches_prefix(path, r):
            return True
    return False


class IsolatedProxyListener:
    """Dedicated 127.0.0.1:0 HTTP/1.1 listener owned by one ingress channel line."""

    def __init__(
        self,
        *,
        profile: LineTrustProfile,
        bus: HandshakeBus,
        station_id: str = "gemini-agent-pc",
        public_url_getter: Callable[[], str | None] | None = None,
        upstream_bearer_getter: Callable[[], str | None] | None = None,
        line_token_verifier: Callable[[str], bool] | None = None,
        edge_secret_verifier: Callable[[Any], tuple[bool, str, str | None]] | None = None,
        renew_payload_getter: Callable[[], dict[str, Any] | None] | None = None,
        renew_hmac_key_getter: Callable[[], str | None] | None = None,
        on_agent_activity: Callable[[dict[str, Any]], None] | None = None,
        client_sdk_getter: Callable[[], tuple[bytes, str]] | None = None,
        skill_doc_getter: Callable[[str], str] | None = None,
        allow_upstream_bootstrap_fallback_getter: Callable[[], bool] | None = None,
        bind_port: int = 0,
        strict_bind_port: bool = False,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        self.profile = profile
        self.bus = bus
        self.station_id = station_id
        self._public_url_getter = public_url_getter or (lambda: None)
        self._upstream_bearer_getter = upstream_bearer_getter or (lambda: None)
        self._line_token_verifier = line_token_verifier
        self._edge_secret_verifier = edge_secret_verifier
        self._renew_payload_getter = renew_payload_getter
        self._renew_hmac_key_getter = renew_hmac_key_getter
        self._on_agent_activity = on_agent_activity
        self._client_sdk_getter = client_sdk_getter
        self._skill_doc_getter = skill_doc_getter
        self._allow_upstream_bootstrap_fallback_getter = allow_upstream_bootstrap_fallback_getter
        self._preferred_bind_port = int(bind_port or 0)
        self.strict_bind_port = bool(strict_bind_port)
        self.max_body_bytes = max_body_bytes
        self.upload_max_body_bytes: int = UPLOAD_MAX_BODY_BYTES
        self.upstream_timeout_s: float = 90.0
        self._custom_max_body_init: bool = (max_body_bytes != DEFAULT_MAX_BODY_BYTES)
        self.sse_counter = SseCounter()
        self._delivery_lock = threading.Lock()
        self._delivered_line_epoch: int = 0
        self._delivered_target_line: str = ""
        self._inband_deliveries_count: int = 0
        self._last_inband_delivery_at: float = 0.0
        self._upstream_auth_lock = threading.Lock()
        self._upstream_auth_cache: dict[str, tuple[float, bool]] = {}
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def set_preferred_bind_port(self, port: int) -> None:
        self._preferred_bind_port = int(port or 0)

    def apply_tuning(self, values: dict[str, Any]) -> None:
        """Hot-apply bounded proxy timeout and body size limits without restarting the listener."""
        if "proxy.upstream_timeout_s" in values:
            self.upstream_timeout_s = max(5.0, min(600.0, float(values["proxy.upstream_timeout_s"])))
        if (not self._custom_max_body_init) and "proxy.mcp_max_body_mib" in values:
            self.max_body_bytes = max(1024 * 1024, int(float(values["proxy.mcp_max_body_mib"]) * 1024 * 1024))
        if "proxy.upload_max_body_mib" in values:
            self.upload_max_body_bytes = max(
                self.max_body_bytes,
                int(float(values["proxy.upload_max_body_mib"]) * 1024 * 1024),
            )

    def inband_delivery_stats(self) -> dict[str, Any]:
        """Return honest read-only stats of X-Core-Line-Renew headers actually sent on HTTP 200/206."""
        with self._delivery_lock:
            return {
                "delivered_line_epoch": self._delivered_line_epoch,
                "delivered_target_line": self._delivered_target_line,
                "deliveries_count": self._inband_deliveries_count,
                "last_delivered_at_epoch": self._last_inband_delivery_at,
            }

    def _reset_inband_delivery_stats(self) -> None:
        with self._delivery_lock:
            self._delivered_line_epoch = 0
            self._delivered_target_line = ""
            self._inband_deliveries_count = 0
            self._last_inband_delivery_at = 0.0

    def start(self) -> int:
        if self._httpd is not None:
            return self.port
        self._reset_inband_delivery_stats()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # silence noisy stderr
                return

            def do_GET(self) -> None:
                parent._handle(self, "GET")

            def do_POST(self) -> None:
                parent._handle(self, "POST")

            def do_PUT(self) -> None:
                parent._handle(self, "PUT")

            def do_PATCH(self) -> None:
                parent._handle(self, "PATCH")

            def do_DELETE(self) -> None:
                parent._handle(self, "DELETE")

            def do_OPTIONS(self) -> None:
                parent._handle(self, "OPTIONS")

        class _ReusableServer(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = (os.name != "nt")

            def server_bind(self) -> None:
                if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                super().server_bind()

        target_port = self._preferred_bind_port if 1024 <= self._preferred_bind_port <= 65535 else 0
        try:
            self._httpd = _ReusableServer(("127.0.0.1", target_port), Handler)
        except OSError as exc:
            if self.strict_bind_port and target_port > 0:
                raise RuntimeError(f"preferred_bind_port_in_use:{target_port}") from exc
            self._httpd = _ReusableServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"ingress-proxy-{self.profile.line_name}",
            daemon=True,
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._reset_inband_delivery_stats()
        with self._upstream_auth_lock:
            self._upstream_auth_cache.clear()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except OSError:
                pass
            self._httpd = None
            self.port = 0

    def _resolve_public_origin(self, handler: BaseHTTPRequestHandler) -> tuple[str, str]:
        pub = (self._public_url_getter() or "").strip().rstrip("/")
        if pub:
            parsed = urllib.parse.urlsplit(pub)
            if parsed.scheme in ("http", "https") and parsed.netloc:
                return parsed.scheme, parsed.netloc
        host = (handler.headers.get("Host") or f"127.0.0.1:{self.port}").strip()
        proto = (handler.headers.get("X-Forwarded-Proto") or "https").strip().lower()
        if proto not in ("http", "https"):
            proto = "https"
        return proto, host

    def _extract_bearer(self, handler: BaseHTTPRequestHandler) -> str:
        auth = (handler.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _upstream_enforces_auth(self, upstream_url: str) -> bool:
        """Fail-Closed check for external upstreams: return True ONLY if upstream rejects unauthenticated /mcp."""
        key = (upstream_url or "").strip().rstrip("/")
        if not key:
            return False
        now = time.monotonic()
        with self._upstream_auth_lock:
            cached = self._upstream_auth_cache.get(key)
            if cached is not None and (now - cached[0]) < 30.0:
                return cached[1]
        enforces = False
        try:
            p_up = urllib.parse.urlsplit(key)
            u_host = p_up.hostname or "127.0.0.1"
            u_port = p_up.port or (443 if p_up.scheme == "https" else 80)
            u_base = p_up.path.rstrip("/")
            c_cls = http.client.HTTPSConnection if p_up.scheme == "https" else http.client.HTTPConnection
            conn = c_cls(u_host, u_port, timeout=2.0)
            try:
                conn.request(
                    "POST",
                    f"{u_base}/mcp",
                    body=b'{"jsonrpc":"2.0","id":"auth_check","method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"gpc-auth-check","version":"1.0"}}}',
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "Host": f"{u_host}:{u_port}",
                    },
                )
                r = conn.getresponse()
                r.read()
                enforces = r.status in (401, 403)
            finally:
                conn.close()
        except Exception:
            enforces = False
        with self._upstream_auth_lock:
            if len(self._upstream_auth_cache) > 32:
                self._upstream_auth_cache.clear()
            self._upstream_auth_cache[key] = (now, enforces)
        return enforces

    def _build_inband_renew_headers_with_epoch(self) -> tuple[dict[str, str], int | None, bool]:
        """Build same-line or strict downward-standby in-band renewal headers (`F13`) with zero-leak guard.

        Strict trust lattice: `self(3) > provider_edge(2) > untrusted_relay(1)`.
        Higher-trust lines may carry downward standby renewals for `ssh_backup` (`untrusted_relay`),
        carrying ONLY short-lived `sshtok_*` tokens. `untrusted_relay` can NEVER renew any higher-trust line.
        """
        if self._renew_payload_getter is None:
            return {}, None, False
        try:
            payload = self._renew_payload_getter()
        except Exception:
            return {}, None, False
        if not isinstance(payload, dict):
            return {}, None, False
        p_line = str(payload.get("line") or "").strip()
        p_tier = str(payload.get("tls_tier") or "").strip()
        same_line = (p_line == self.profile.line_name and p_tier == self.profile.tls_tier)
        downward_standby = (
            p_line == "ssh_backup"
            and p_tier == "untrusted_relay"
            and is_trust_strictly_higher(self.profile.tls_tier, p_tier)
        )
        if not (same_line or downward_standby):
            return {}, None, False
        raw_eps = payload.get("endpoints")
        if not isinstance(raw_eps, list) or not raw_eps:
            return {}, None, False
        upstream_bearer = (self._upstream_bearer_getter() or "").strip()
        renew_hmac_key = (
            (self._renew_hmac_key_getter() or "").strip()
            if self._renew_hmac_key_getter is not None
            else upstream_bearer
        )
        clean_eps: list[dict[str, Any]] = []
        for ep in raw_eps:
            if not isinstance(ep, dict):
                return {}, None, False
            u = str(ep.get("url") or "").strip().rstrip("/")
            k = str(ep.get("key") or "").strip()
            if not u:
                return {}, None, False
            if p_tier == "untrusted_relay":
                if (
                    not k.startswith("sshtok_")
                    or (upstream_bearer and k == upstream_bearer)
                    or (renew_hmac_key and k == renew_hmac_key)
                    or k.startswith(_FORBIDDEN_RELAY_KEY_PREFIXES)
                ):
                    return {}, None, False
            item: dict[str, Any] = {"url": u, "key": k}
            if ep.get("slot_id"):
                item["slot_id"] = str(ep["slot_id"])
            clean_eps.append(item)
        if not clean_eps:
            return {}, None, False
        line_ep_int = int(payload.get("line_epoch", 0))
        clean_payload = {
            "v": int(payload.get("v", 1)),
            "line": p_line,
            "tls_tier": p_tier,
            "line_epoch": line_ep_int,
            "endpoints": clean_eps,
        }
        compact = json.dumps(clean_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        encoded = base64.urlsafe_b64encode(compact).decode("ascii").rstrip("=")
        epochs = self.bus.epochs.snapshot()
        hdrs: dict[str, str] = {
            "X-Core-Route-Epoch": str(int(epochs.get("e_route", 0))),
            "X-Core-Line-Renew": encoded,
        }
        if renew_hmac_key:
            sig = hmac.new(
                renew_hmac_key.encode("utf-8"),
                b"gpc-renew-v1:" + encoded.encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            hdrs["X-Core-Line-Renew-Sig"] = sig
        return (
            hdrs,
            line_ep_int,
            downward_standby,
        )

    def _build_inband_renew_headers(self) -> dict[str, str]:
        return self._build_inband_renew_headers_with_epoch()[0]

    def _handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        raw_path = handler.path or "/"
        raw_clean_path = raw_path.split("?", 1)[0]

        # 1. Strict 原语 4: forbid secrets in query string (case-insensitive)
        if has_forbidden_query_token(raw_path):
            send_json_framed(
                handler,
                400,
                {"ok": False, "error": "secret_in_query_forbidden"},
                drain_before_send=True,
            )
            return

        # 1b. Strict path traversal guard (blocks `..`, `%2e%2e`, `%252e%252e`, `\`, NUL before any prefix/size check!)
        if _has_path_traversal(raw_clean_path):
            send_json_framed(
                handler,
                400,
                {"ok": False, "error": "path_traversal_forbidden"},
                drain_before_send=True,
            )
            return
        clean_path = _normalize_clean_path(raw_clean_path)

        # 2. Strict 原语 4: public admin/internal path hard-deny (100% 403)
        for deny_prefix in PUBLIC_ADMIN_DENY_PREFIXES:
            if _path_matches_prefix(clean_path, deny_prefix):
                send_json_framed(
                    handler,
                    403,
                    {"ok": False, "error": "public_admin_forbidden", "plane": self.profile.line_name},
                    drain_before_send=True,
                )
                return

        # 3. Ingress-owned /health for active end-to-end readiness verification
        if method == "GET" and clean_path == "/health":
            ent = self.bus.get_ready_entity(self.station_id)
            epochs = self.bus.epochs.snapshot()
            send_json_framed(
                handler,
                200,
                {
                    "ok": True,
                    "plane": self.profile.line_name,
                    "tls_tier": self.profile.tls_tier,
                    "route_epoch": epochs["e_route"],
                    "handshake_epoch": epochs["e_hs"],
                    "station_ready": ent is not None,
                    "sse": self.sse_counter.snapshot(),
                },
                drain_before_send=True,
            )
            return

        # 4. Verify registered & READY station in P2 Handshake Bus
        ent = self.bus.get_ready_entity(self.station_id)
        if ent is None:
            send_json_framed(
                handler,
                503,
                {"ok": False, "error": "station_not_ready_or_suspended", "station": self.station_id},
                drain_before_send=True,
            )
            return

        # 5. Route allowlist check (only routes pinned in P2 manifest!)
        if not _route_allowed(clean_path, ent.routes):
            send_json_framed(
                handler,
                404,
                {"ok": False, "error": "route_not_registered", "path": clean_path},
                drain_before_send=True,
            )
            return

        # 6. Auth gate according to LineTrustProfile + optional edge gateway header gate
        is_unauth_discovery = any(_path_matches_prefix(clean_path, p) for p in PUBLIC_UNAUTH_ALLOWED_PREFIXES)
        strip_header_lower: str | None = None
        if not is_unauth_discovery and self._edge_secret_verifier is not None:
            e_ok, e_reason, e_header = self._edge_secret_verifier(handler.headers)
            if not e_ok:
                send_json_framed(
                    handler,
                    401,
                    {"ok": False, "error": "edge_gateway_token_rejected", "reason": e_reason},
                    drain_before_send=True,
                )
                return
            if e_header:
                strip_header_lower = e_header.lower()
        bearer = self._extract_bearer(handler)
        scheme, pub_host = self._resolve_public_origin(handler)
        public_origin = f"{scheme}://{pub_host}"
        forward_bearer: str | None = None

        if not is_unauth_discovery:
            if not bearer:
                send_json_framed(
                    handler,
                    401,
                    {"ok": False, "error": "missing_bearer_token"},
                    extra_headers={
                        "WWW-Authenticate": (
                            f'Bearer resource_metadata="{public_origin}/.well-known/oauth-protected-resource/mcp", '
                            'scope="mcp"'
                        )
                    },
                    drain_before_send=True,
                )
                return

            if self.profile.require_scoped_token:
                # untrusted_relay (e.g. SSH backup): MUST verify short-lived line token or P2 scoped token,
                # NEVER pass raw external bearer upstream!
                line_ok = bool(self._line_token_verifier and self._line_token_verifier(bearer))
                bus_verdict, bus_reason, _ = self.bus.verify_token(bearer, expected_aud=self.station_id)
                if not line_ok and bus_verdict is not V5.T:
                    send_json_framed(
                        handler,
                        401,
                        {"ok": False, "error": "scoped_token_rejected", "reason": bus_reason},
                        drain_before_send=True,
                    )
                    return
                forward_bearer = self._upstream_bearer_getter()
            else:
                # self / provider_edge: accept P2 gpc_* scoped token (swapping to upstream bearer if configured),
                # configured local upstream_bearer, OR delegated bearer ONLY when external upstream enforces auth.
                if bearer.startswith("gpc_"):
                    bus_verdict, bus_reason, _ = self.bus.verify_token(bearer, expected_aud=self.station_id)
                    if bus_verdict is not V5.T:
                        send_json_framed(
                            handler,
                            401,
                            {"ok": False, "error": "gateway_token_rejected", "reason": bus_reason},
                            drain_before_send=True,
                        )
                        return
                    forward_bearer = self._upstream_bearer_getter() or bearer
                else:
                    expected_ub = (self._upstream_bearer_getter() or "").strip()
                    allow_fallback = (
                        bool(self._allow_upstream_bootstrap_fallback_getter())
                        if self._allow_upstream_bootstrap_fallback_getter is not None
                        else False
                    )
                    if expected_ub and hmac.compare_digest(bearer, expected_ub):
                        forward_bearer = bearer
                    elif expected_ub and not allow_fallback:
                        send_json_framed(
                            handler,
                            401,
                            {"ok": False, "error": "invalid_bearer_token"},
                            drain_before_send=True,
                        )
                        return
                    else:
                        # External mode without matching local bearer: refuse to pass arbitrary Bearer to an open upstream!
                        if not self._upstream_enforces_auth(ent.upstream_url):
                            send_json_framed(
                                handler,
                                401,
                                {"ok": False, "error": "external_upstream_unauthenticated_requires_gateway_token"},
                                drain_before_send=True,
                            )
                            return
                        forward_bearer = bearer

        # 6b. Authenticated pure-header bootstrap fetch for standalone client SDK (`M23`) or skill doc (`v1.5.5`)
        boot_hdr = (handler.headers.get("X-Core-Bootstrap") or "").strip().lower()
        want_client_sdk = (boot_hdr == "client_sdk" and self._client_sdk_getter is not None)
        want_skill_doc = (boot_hdr == "skill_doc" and self._skill_doc_getter is not None)
        if (
            not is_unauth_discovery
            and method == "POST"
            and clean_path == "/mcp"
            and (want_client_sdk or want_skill_doc)
        ):
            if (not self.profile.require_scoped_token) and (not bearer.startswith("gpc_")):
                expected_ub = (self._upstream_bearer_getter() or "").strip()
                auth_ok = bool(expected_ub) and hmac.compare_digest(bearer, expected_ub)
                allow_fallback = (
                    bool(self._allow_upstream_bootstrap_fallback_getter())
                    if self._allow_upstream_bootstrap_fallback_getter is not None
                    else False
                )
                if (not auth_ok) and ((not expected_ub) or allow_fallback) and self._upstream_enforces_auth(ent.upstream_url):
                    # External upstream confirmed to enforce auth -> verify bearer via upstream initialize
                    try:
                        p_up = urllib.parse.urlsplit(ent.upstream_url)
                        u_host = p_up.hostname or "127.0.0.1"
                        u_port = p_up.port or (443 if p_up.scheme == "https" else 80)
                        u_base = p_up.path.rstrip("/")
                        c_cls = http.client.HTTPSConnection if p_up.scheme == "https" else http.client.HTTPConnection
                        c_auth = c_cls(u_host, u_port, timeout=3.0)
                        try:
                            c_auth.request(
                                "POST",
                                f"{u_base}/mcp",
                                body=b'{"jsonrpc":"2.0","id":"boot_auth","method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"gpc-bootstrap-auth","version":"1.0"}}}',
                                headers={
                                    "Authorization": f"Bearer {bearer}",
                                    "Content-Type": "application/json",
                                    "Accept": "application/json, text/event-stream",
                                    "Host": f"{u_host}:{u_port}",
                                },
                            )
                            r_auth = c_auth.getresponse()
                            r_auth.read()
                            auth_ok = 200 <= r_auth.status < 300
                        finally:
                            c_auth.close()
                    except Exception:
                        auth_ok = False
                if not auth_ok:
                    send_json_framed(
                        handler,
                        401,
                        {"ok": False, "error": "invalid_bootstrap_token"},
                        drain_before_send=True,
                    )
                    return
            _, b_err_code, b_err_reason, b_fc = read_bounded_body(handler, max_bytes=65536)
            if b_err_code is not None:
                send_json_framed(handler, b_err_code, {"ok": False, "error": b_err_reason}, force_close=b_fc)
                return
            if want_skill_doc:
                raw_lang = (
                    (handler.headers.get("X-Core-Lang") or "").strip().lower()
                    or (handler.headers.get("Accept-Language") or "").strip().lower()
                )
                doc_lang = "en" if raw_lang.startswith("en") else "zh"
                try:
                    doc_text = self._skill_doc_getter(doc_lang)  # type: ignore[misc]
                except Exception as exc:
                    send_json_framed(
                        handler,
                        503,
                        {"ok": False, "error": f"skill_doc_unavailable:{type(exc).__name__}"},
                    )
                    return
                hdrs_doc: dict[str, str] = {
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                }
                if self._client_sdk_getter is not None:
                    try:
                        _, sdk_sha_doc = self._client_sdk_getter()
                        if sdk_sha_doc:
                            hdrs_doc["X-Core-Client-SHA256"] = sdk_sha_doc
                    except Exception:
                        pass
                send_bytes_framed(
                    handler,
                    200,
                    "text/markdown; charset=utf-8",
                    str(doc_text or "").encode("utf-8"),
                    extra_headers=hdrs_doc,
                )
                return
            try:
                sdk_bytes, sdk_sha = self._client_sdk_getter()  # type: ignore[misc]
            except Exception as exc:
                send_json_framed(
                    handler,
                    503,
                    {"ok": False, "error": f"client_sdk_unavailable:{type(exc).__name__}"},
                )
                return
            send_bytes_framed(
                handler,
                200,
                "text/x-python; charset=utf-8",
                sdk_bytes,
                extra_headers={
                    "X-Core-Client-SHA256": sdk_sha,
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                },
            )
            return

        # 7. Read bounded request body (Primitive 3 partition: PUT /files/upload/* allows up to 10 MiB;
        #    /mcp & all other routes strictly enforce B-2 fail-closed 4 MiB boundary -> 413 + force_close)
        effective_max_body = (
            self.upload_max_body_bytes
            if (method == "PUT" and clean_path.startswith("/files/upload/") and not self._custom_max_body_init)
            else self.max_body_bytes
        )
        body, err_code, err_reason, force_close = read_bounded_body(handler, max_bytes=effective_max_body)
        if err_code is not None:
            send_json_framed(
                handler,
                err_code,
                {"ok": False, "error": err_reason},
                force_close=force_close,
            )
            return
        body = body or b""

        # Parse optional client-reported line & standby epochs for Primitive 7 change-triggered in-band renewal
        client_line_epoch: int | None = None
        raw_client_ep = (handler.headers.get("X-Core-Line-Epoch") or "").strip()
        if raw_client_ep:
            try:
                parsed_ep = int(raw_client_ep)
                if parsed_ep >= 0:
                    client_line_epoch = parsed_ep
            except ValueError:
                client_line_epoch = None

        client_standby_epoch: int | None = None
        raw_standby_ep = (handler.headers.get("X-Core-Standby-Epoch") or "").strip()
        if raw_standby_ep:
            try:
                parsed_sep = int(raw_standby_ep)
                if parsed_sep >= 0:
                    client_standby_epoch = parsed_sep
            except ValueError:
                client_standby_epoch = None

        # 8. Forward 100% transparently to registered upstream over local HTTP/1.1
        # (Gateway enforces transport/auth framing ONLY — never inspects or censors MCP tool semantics!)
        self._proxy_upstream(
            handler=handler,
            method=method,
            raw_path=raw_path,
            clean_path=clean_path,
            body=body,
            upstream_url=ent.upstream_url,
            scheme=scheme,
            pub_host=pub_host,
            forward_bearer=forward_bearer,
            strip_header_lower=strip_header_lower,
            allow_inband_renew=(
                not is_unauth_discovery
                and (
                    (method == "POST" and clean_path == "/mcp")
                    or (clean_path.startswith("/files/") and not clean_path.startswith("/files/shared/"))
                )
            ),
            is_unauth_discovery=is_unauth_discovery,
            client_line_epoch=client_line_epoch,
            client_standby_epoch=client_standby_epoch,
        )

    @staticmethod
    def _is_placeholder_identity(raw: str) -> bool:
        s = (raw or "").strip()
        if not s:
            return True
        if (s.startswith("<") and s.endswith(">")) or "<在此填入" in s or "<FILL_YOUR_" in s:
            return True
        return s.lower() == "gemini-agent-sandbox"

    @classmethod
    def _summarize_tool_call(cls, tool_name: str, args: dict[str, Any]) -> str:
        """Build a concise single-tool summary across all 15 built-in tools (including unpacked Batch steps)."""
        if tool_name == "Shell":
            mode = str(args.get("mode") or "sync").strip().lower()
            cmd = str(args.get("command") or args.get("cmd") or "").strip()
            return f"[async] {cmd}" if (mode == "async" and cmd) else cmd
        if tool_name in ("ShellTask", "ShellTaskKill"):
            op = str(args.get("op") or ("kill" if tool_name == "ShellTaskKill" else "poll")).strip()
            tid = str(args.get("task_id") or "").strip()
            return f"{op} {tid}".strip()
        if tool_name in ("FileRead", "FileWrite", "FileEdit"):
            return str(args.get("path") or "").strip()
        if tool_name == "Rollback":
            op = str(args.get("op") or "undo").strip()
            tid = str(args.get("tx_id") or "").strip()
            return f"{op} {tid}".strip()
        if tool_name == "FileSearch":
            mode = str(args.get("mode") or "files").strip()
            d = str(args.get("directory") or "").strip()
            q = str(args.get("query") or args.get("pattern") or "").strip()
            prefix = f"[{mode}] " if mode and mode != "files" else ""
            return f"{prefix}{d} ({q})" if (d and q) else f"{prefix}{d or q}"
        if tool_name == "FileTransfer":
            op = str(args.get("op") or "").strip()
            tgt = str(args.get("path") or args.get("upload_id") or "").strip()
            return f"{op} {tgt}".strip()
        if tool_name == "Act":
            act = str(args.get("action") or "").strip()
            tgt = str(
                args.get("target")
                or args.get("app")
                or args.get("url")
                or args.get("title_contains")
                or args.get("window_title")
                or args.get("hotkey")
                or args.get("keys")
                or args.get("op")
                or ""
            ).strip()
            return f"{act} {tgt}".strip()
        if tool_name == "Observe":
            parts: list[str] = []
            if args.get("include_screenshot"):
                parts.append("screenshot")
            if args.get("include_uia"):
                parts.append("uia")
            lim = args.get("limit")
            base = f"limit={lim}" if lim is not None else "windows"
            return f"{base}+{'+'.join(parts)}" if parts else base
        if tool_name == "Batch":
            steps = args.get("steps")
            if isinstance(steps, list) and steps:
                parts = []
                for st in steps[:6]:
                    if not isinstance(st, dict):
                        continue
                    sn = str(st.get("tool") or st.get("name") or "?").strip()
                    sa = st.get("arguments") if isinstance(st.get("arguments"), dict) else {}
                    inner = cls._summarize_tool_call(sn, sa) if sn != "Batch" else "nested"
                    parts.append(f"{sn}:{inner[:32]}" if inner else sn)
                extra = f"+{len(steps) - 6} more" if len(steps) > 6 else ""
                return f"steps={len(steps)} [{'; '.join(parts)}{('; ' + extra) if extra else ''}]"
            return "steps=0"
        if tool_name == "AgyDelegate":
            op = str(args.get("op") or "status").strip()
            detail = str(args.get("task_id") or args.get("prompt") or "").strip()
            return f"{op} {detail}".strip()
        if tool_name == "Browser":
            op = str(args.get("op") or "status").strip()
            route = str(args.get("route") or "auto").strip()
            detail = str(args.get("url") or args.get("action") or args.get("method") or args.get("mode") or "").strip()
            return f"{op}({route}) {detail}".strip()
        for k in ("path", "command", "action", "op", "url", "target", "prompt"):
            v = args.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        return ""

    @classmethod
    def _summarize_action(
        cls,
        *,
        method: str,
        raw_path: str,
        clean_path: str,
        rpc_method: str,
        tool_name: str,
        tool_args: dict[str, Any] | None,
        body: bytes,
        fallback_summary: str = "",
        status: int = 200,
    ) -> str:
        """Build a short, single-line, secret-redacted audit summary for tools/call, /files/*, and fallbacks."""
        summary = ""
        args = tool_args if isinstance(tool_args, dict) else {}
        if fallback_summary:
            summary = fallback_summary
        elif rpc_method == "tools/call" and tool_name:
            summary = cls._summarize_tool_call(tool_name, args)
        elif clean_path.startswith("/files/"):
            if clean_path == "/files/download":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(raw_path).query)
                p = (qs.get("path") or [""])[0].strip()
                summary = f"download {p}".strip()
            elif clean_path == "/files/upload/init" and body:
                try:
                    j = json.loads(body.decode("utf-8", "replace"))
                    if isinstance(j, dict) and j.get("path"):
                        summary = f"upload_init {str(j['path']).strip()}"
                    else:
                        summary = f"upload_init ({len(body)}B)"
                except Exception:
                    summary = f"upload_init ({len(body)}B)"
            else:
                summary = f"{method} {clean_path}"
        if not summary:
            if len(body) <= 16384 and status != 504:
                return ""
            summary = tool_name or rpc_method or clean_path or method
        clean = " ".join(summary.replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
        clean = "".join(ch for ch in clean if ord(ch) >= 32 and ord(ch) != 127)
        clean = redact_text_by_value(clean)
        suffix_tags: list[str] = []
        if len(body) > 16384 and f"{len(body)}B" not in clean:
            suffix_tags.append(f"{len(body)}B")
        if status == 504:
            suffix_tags.append("timeout:504")
        tag_str = (" [" + ", ".join(suffix_tags) + "]") if suffix_tags else ""
        max_main = max(32, 140 - len(tag_str))
        if len(clean) > max_main:
            clean = clean[: max_main - 3] + "..."
        return (clean + tag_str)[:140]

    def _emit_agent_activity(
        self,
        *,
        method: str,
        raw_path: str = "",
        clean_path: str,
        status: int,
        body: bytes,
        header_identity: str = "",
    ) -> None:
        cb = self._on_agent_activity
        if cb is None:
            return
        rpc_method = ""
        tool_name = ""
        tool_args: dict[str, Any] | None = None
        client_name = ""
        fallback_summary = ""
        body_len = len(body or b"")
        if method == "POST" and clean_path == "/mcp":
            # Always parse bounded /mcp bodies (already strictly framed <= max_body_bytes);
            # NEVER silently skip audit logging on >16 KiB payloads, JSON-RPC arrays, or parse errors!
            if not body:
                rpc_method = "(unparsed_mcp)"
                tool_name = "(unparsed)"
                fallback_summary = "empty_mcp_body (0B)"
            else:
                try:
                    obj = json.loads(body.decode("utf-8", "replace"))
                    if isinstance(obj, dict):
                        rpc_method = str(obj.get("method") or "").strip()[:64]
                        params = obj.get("params")
                        if isinstance(params, dict):
                            if rpc_method == "tools/call":
                                tool_name = str(params.get("name") or "").strip()[:64] or "(unnamed_tool)"
                                raw_args = params.get("arguments")
                                if isinstance(raw_args, dict):
                                    tool_args = raw_args
                            cinfo = params.get("clientInfo")
                            if isinstance(cinfo, dict):
                                cname = str(cinfo.get("name") or "").strip()
                                acct = str(cinfo.get("account") or cinfo.get("platform") or "").strip()
                                if cname and acct and acct.lower() not in cname.lower():
                                    client_name = f"{cname} ({acct})"[:120]
                                else:
                                    client_name = cname[:120]
                        if not rpc_method:
                            rpc_method = "(unknown_mcp)"
                            tool_name = "(unparsed)"
                            fallback_summary = f"missing_method ({body_len}B)"
                    elif isinstance(obj, list):
                        # JSON-RPC 2.0 batch array: unpack every inner tool/method so nothing hides in a batch!
                        inner_parts: list[str] = []
                        has_tool_call = False
                        for item in obj[:10]:
                            if not isinstance(item, dict):
                                inner_parts.append("non_dict")
                                continue
                            im = str(item.get("method") or "").strip()
                            ip = item.get("params") if isinstance(item.get("params"), dict) else {}
                            if im == "tools/call":
                                has_tool_call = True
                                itn = str(ip.get("name") or "?").strip()[:32]
                                ita = ip.get("arguments") if isinstance(ip.get("arguments"), dict) else {}
                                isum = self._summarize_tool_call(itn, ita)
                                inner_parts.append(f"{itn}:{isum[:28]}" if isum else itn)
                            else:
                                inner_parts.append(im or "unknown")
                        rpc_method = "tools/call" if has_tool_call else "jsonrpc_batch"
                        tool_name = f"BatchRPC({len(obj)})"
                        extra = f"+{len(obj) - 10} more" if len(obj) > 10 else ""
                        fallback_summary = (
                            f"batch[{'; '.join(inner_parts)}{('; ' + extra) if extra else ''}] ({body_len}B)"
                        )
                    else:
                        rpc_method = "(unparsed_mcp)"
                        tool_name = "(unparsed)"
                        fallback_summary = f"non_object_mcp ({body_len}B)"
                except Exception as exc:
                    rpc_method = "(unparsed_mcp)"
                    tool_name = "(unparsed)"
                    raw_snip = body[:96].decode("utf-8", "replace")
                    fallback_summary = f"unparsed_mcp ({body_len}B, {type(exc).__name__}): {raw_snip}"
        hdr_id = (header_identity or "").strip()
        if hdr_id and "%" in hdr_id:
            try:
                hdr_id = urllib.parse.unquote(hdr_id)
            except Exception:
                pass
        hdr_id = hdr_id.strip()[:120]
        if not self._is_placeholder_identity(hdr_id):
            chosen_identity = hdr_id
        elif not self._is_placeholder_identity(client_name):
            chosen_identity = client_name
        else:
            chosen_identity = hdr_id or client_name
        action_summary = self._summarize_action(
            method=method,
            raw_path=raw_path or clean_path,
            clean_path=clean_path,
            rpc_method=rpc_method,
            tool_name=tool_name,
            tool_args=tool_args,
            body=body,
            fallback_summary=fallback_summary,
            status=int(status),
        )
        try:
            cb(
                {
                    "plane": self.profile.line_name,
                    "tls_tier": self.profile.tls_tier,
                    "path": clean_path,
                    "method": method,
                    "status": int(status),
                    "body_bytes": body_len,
                    "rpc_method": rpc_method,
                    "tool_name": tool_name,
                    "action_summary": action_summary,
                    "client_name": client_name,
                    "agent_identity": chosen_identity,
                }
            )
        except Exception:
            pass

    def _proxy_upstream(
        self,
        *,
        handler: BaseHTTPRequestHandler,
        method: str,
        raw_path: str,
        clean_path: str = "/",
        body: bytes,
        upstream_url: str,
        scheme: str,
        pub_host: str,
        forward_bearer: str | None,
        strip_header_lower: str | None = None,
        allow_inband_renew: bool = False,
        is_unauth_discovery: bool = False,
        client_line_epoch: int | None = None,
        client_standby_epoch: int | None = None,
    ) -> None:
        parsed = urllib.parse.urlsplit(upstream_url)
        up_host = parsed.hostname or "127.0.0.1"
        up_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        base_path = parsed.path.rstrip("/")
        target_path = (base_path + raw_path) if base_path else raw_path

        header_agent_identity = (handler.headers.get("X-Core-Agent-Identity") or "").strip()
        fwd_headers: dict[str, str] = {}
        for k, v in handler.headers.items():
            kl = k.lower()
            if kl in HOP_BY_HOP_HEADERS or kl in (
                "host",
                "content-length",
                "authorization",
                "accept-encoding",
                "x-core-line-epoch",
                "x-core-standby-epoch",
                "x-core-agent-identity",
                "x-core-bootstrap",
            ):
                continue
            if strip_header_lower and kl == strip_header_lower:
                continue
            fwd_headers[k] = v

        # Bypass GZip for SSE / MCP streaming so chunks never buffer (priors/03 §3)
        fwd_headers["Accept-Encoding"] = "identity"
        fwd_headers["Host"] = f"{up_host}:{up_port}"
        fwd_headers["X-Forwarded-Proto"] = scheme
        fwd_headers["X-Forwarded-Host"] = pub_host
        fwd_headers["X-Core-Ingress-Plane"] = self.profile.line_name
        if forward_bearer:
            fwd_headers["Authorization"] = f"Bearer {forward_bearer}"

        conn: http.client.HTTPConnection | None = None
        sent_to_upstream = False
        response_started = False
        try:
            up_to = max(5.0, float(self.upstream_timeout_s))
            conn_to = min(10.0, up_to)
            if parsed.scheme == "https":
                conn = http.client.HTTPSConnection(up_host, up_port, timeout=conn_to)
            else:
                conn = http.client.HTTPConnection(up_host, up_port, timeout=conn_to)
            conn.connect()
            if conn.sock is not None:
                conn.sock.settimeout(up_to)
            sent_to_upstream = True
            conn.request(method, target_path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()

            if (not is_unauth_discovery) and resp.status < 400 and self._on_agent_activity is not None:
                self._emit_agent_activity(
                    method=method,
                    raw_path=raw_path,
                    clean_path=clean_path,
                    status=resp.status,
                    body=body,
                    header_identity=header_agent_identity,
                )

            ctype = resp.getheader("Content-Type", "application/octet-stream")
            pass_headers: dict[str, str] = {}
            for hk in (
                "WWW-Authenticate",
                "Location",
                "Mcp-Session-Id",
                "Content-Disposition",
                "X-Content-Type-Options",
                "Content-Security-Policy",
                "Cache-Control",
                "ETag",
                "Accept-Ranges",
                "Content-Range",
                "X-File-SHA256",
                "Content-Encoding",
                "X-Idempotency-Replayed",
            ):
                hv = resp.getheader(hk)
                if hv is not None:
                    pass_headers[hk] = hv

            delivered_epoch: int | None = None
            synced_without_body_epoch: int | None = None
            delivered_target_line: str = ""
            if allow_inband_renew and resp.status in (200, 206):
                try:
                    renew_hdrs, renew_epoch, is_downward_standby = self._build_inband_renew_headers_with_epoch()
                    if renew_hdrs:
                        delivered_target_line = "ssh_backup" if is_downward_standby else self.profile.line_name
                        compare_ep = client_standby_epoch if is_downward_standby else client_line_epoch
                        # Primitive 7 change-triggered renewal: only omit X-Core-Line-Renew when client reports exact
                        # authoritative renew_epoch (compare_ep > renew_epoch is a cross-wave/corrupt mismatch and MUST receive authoritative renew_hdrs!)
                        if (
                            compare_ep is not None
                            and renew_epoch is not None
                            and compare_ep == renew_epoch
                        ):
                            if "X-Core-Route-Epoch" in renew_hdrs:
                                pass_headers["X-Core-Route-Epoch"] = renew_hdrs["X-Core-Route-Epoch"]
                            synced_without_body_epoch = renew_epoch
                        else:
                            pass_headers.update(renew_hdrs)
                            delivered_epoch = renew_epoch
                except Exception:
                    delivered_epoch = None
                    synced_without_body_epoch = None

            def _record_delivery_stats() -> None:
                if delivered_epoch is not None:
                    with self._delivery_lock:
                        if delivered_epoch > self._delivered_line_epoch:
                            self._delivered_line_epoch = delivered_epoch
                        if delivered_target_line:
                            self._delivered_target_line = delivered_target_line
                        self._inband_deliveries_count += 1
                        self._last_inband_delivery_at = time.time()
                elif synced_without_body_epoch is not None:
                    with self._delivery_lock:
                        if synced_without_body_epoch > self._delivered_line_epoch:
                            self._delivered_line_epoch = synced_without_body_epoch
                        if delivered_target_line:
                            self._delivered_target_line = delivered_target_line

            if "text/event-stream" in ctype.lower():
                _record_delivery_stats()
                response_started = True
                self.sse_counter.stream(handler, resp, extra_headers=pass_headers)
            else:
                clean_req_path = raw_path.split("?", 1)[0]
                cl_raw = resp.getheader("Content-Length")
                resp_cl: int | None = None
                if cl_raw is not None:
                    try:
                        parsed_cl = int(str(cl_raw).strip())
                        if parsed_cl >= 0:
                            resp_cl = parsed_cl
                    except ValueError:
                        resp_cl = None
                should_stream = (
                    clean_req_path.startswith("/files/download")
                    or clean_req_path.startswith("/files/shared/")
                    or "application/octet-stream" in ctype.lower()
                    or resp_cl is None
                    or resp_cl > 2 * 1024 * 1024
                )
                if should_stream:
                    _record_delivery_stats()
                    response_started = True
                    stream_response_framed(
                        handler,
                        resp,
                        status=resp.status,
                        content_type=ctype,
                        extra_headers=pass_headers,
                        content_length=resp_cl,
                    )
                else:
                    resp_body = resp.read()
                    _record_delivery_stats()
                    response_started = True
                    send_bytes_framed(
                        handler,
                        resp.status,
                        ctype,
                        resp_body,
                        extra_headers=pass_headers,
                    )
        except (TimeoutError, socket.timeout) as exc:
            if sent_to_upstream and (not is_unauth_discovery) and self._on_agent_activity is not None:
                self._emit_agent_activity(
                    method=method,
                    raw_path=raw_path,
                    clean_path=clean_path,
                    status=504,
                    body=body,
                    header_identity=header_agent_identity,
                )
            if not response_started:
                if sent_to_upstream:
                    send_json_framed(
                        handler,
                        504,
                        {"ok": False, "error": "upstream_timeout", "detail": "TimeoutError"},
                    )
                else:
                    send_json_framed(
                        handler,
                        502,
                        {"ok": False, "error": "upstream_unreachable", "detail": type(exc).__name__},
                    )
        except Exception as exc:
            if not response_started:
                if sent_to_upstream:
                    send_json_framed(
                        handler,
                        502,
                        {"ok": False, "error": "upstream_post_send_error", "detail": type(exc).__name__},
                    )
                else:
                    send_json_framed(
                        handler,
                        502,
                        {"ok": False, "error": "upstream_unreachable", "detail": type(exc).__name__},
                    )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
