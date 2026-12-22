"""Single-owner HTTP/1.1 framing, Keep-Alive safety, SSE streaming, and
R_loopback 6-way anti-DNS-Rebinding guard (Spec 01 & Spec 02).

Enforces:
- Strict O(drain_or_close) on early rejections (400/401/403/404/413).
- Axiom B-2 Fail-Closed Boundary on body limit: length >= max_bytes -> 413 + force_close.
- Paired SSE counter via context-managed increment/decrement (O(pair_sse_counter)).
- R_loopback = tcp_127 ∧ host_allow ∧ origin_allow ∧ no_x_forwarded ∧ session_token ∧ no_query_token_ci.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler
from typing import Any

DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB; B-2: len >= 4 MiB -> 413
UPLOAD_MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB; Primitive 3 partition for PUT /files/upload/* chunks
STREAM_CHUNK_BYTES = 65536  # 64 KiB zero-memory-spike streaming chunk
MAX_DRAIN_BYTES = 64 * 1024

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})
SENSITIVE_QUERY_KEYS = frozenset({"token", "key", "auth", "auth_key", "api_key", "access_token", "secret", "password", "bearer"})


def is_loopback_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def extract_host_only(host_header: str) -> str:
    raw = (host_header or "").strip().lower()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        return raw[: end + 1] if end != -1 else raw
    if ":" in raw:
        return raw.rsplit(":", 1)[0]
    return raw


def has_forbidden_query_token(raw_path: str) -> bool:
    """Case-insensitive query parameter check forbidding secret transmission in URLs."""
    parsed = urllib.parse.urlsplit(raw_path or "")
    if not parsed.query:
        return False
    for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if k.strip().lower() in SENSITIVE_QUERY_KEYS:
            return True
    return False


def check_loopback_zero_trust(
    *,
    peer_ip: str,
    headers: Any,
    raw_path: str,
    expected_token: str | None = None,
    require_token: bool = True,
) -> tuple[bool, str]:
    """Evaluate R_loopback 6-way conjunction (anti-DNS-Rebinding + CSRF)."""
    if not is_loopback_ip(peer_ip):
        return False, "non_loopback_peer"

    host = extract_host_only(headers.get("Host") or "")
    if host not in ALLOWED_LOOPBACK_HOSTS:
        return False, "host_not_loopback_allowlisted"

    # Reject forwarding headers on control plane (prevents spoofed proxy bypass)
    for h in ("X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"):
        if headers.get(h):
            return False, f"forbidden_forwarding_header:{h}"

    # Strict Origin validation against DNS Rebinding / browser CSRF
    origin = (headers.get("Origin") or "").strip()
    if origin:
        parsed_o = urllib.parse.urlsplit(origin)
        o_host = (parsed_o.hostname or "").lower()
        if parsed_o.scheme not in ("http", "https") or o_host not in ("127.0.0.1", "localhost", "::1"):
            return False, "origin_not_loopback_allowlisted"

    if has_forbidden_query_token(raw_path):
        return False, "secret_in_query_forbidden"

    if require_token and expected_token is not None:
        got = (headers.get("X-Core-Token") or "").strip()
        if not got:
            auth = (headers.get("Authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                got = auth[7:].strip()
        if not got or not hmac.compare_digest(got, expected_token):
            return False, "missing_or_invalid_session_token"

    return True, "ok"


def _parse_content_length(headers: Any) -> tuple[int, bool]:
    raw = headers.get("Content-Length")
    if raw is None:
        return 0, True
    s = str(raw).strip()
    if not s:
        return 0, True
    try:
        length = int(s)
    except ValueError:
        return -1, False
    if length < 0:
        return -1, False
    return length, True


def _is_chunked(headers: Any) -> bool:
    return "chunked" in str(headers.get("Transfer-Encoding") or "").lower()


def drain_request_body(handler: BaseHTTPRequestHandler, *, max_drain_bytes: int = MAX_DRAIN_BYTES) -> bool:
    """Drain small pending body so HTTP/1.1 Keep-Alive stays aligned."""
    if _is_chunked(handler.headers):
        return False
    length, valid = _parse_content_length(handler.headers)
    if not valid or length > max_drain_bytes:
        return False
    if length == 0:
        return True
    try:
        rem = length
        while rem > 0:
            chunk = handler.rfile.read(min(8192, rem))
            if not chunk:
                return False
            rem -= len(chunk)
        return True
    except OSError:
        return False


def read_bounded_body(
    handler: BaseHTTPRequestHandler,
    *,
    max_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> tuple[bytes | None, int | None, str | None, bool]:
    """Read request body under B-2 fail-closed boundary (`length >= max_bytes` -> 413)."""
    if _is_chunked(handler.headers):
        return None, 400, "chunked_request_not_supported", True
    length, valid = _parse_content_length(handler.headers)
    if not valid:
        return None, 400, "invalid_content_length", True
    if length >= max_bytes:  # Axiom B-2: exact boundary belongs to deny zone!
        return None, 413, "payload_too_large", True
    if length == 0:
        return b"", None, None, False
    try:
        buf = bytearray()
        rem = length
        while rem > 0:
            chunk = handler.rfile.read(min(65536, rem))
            if not chunk:
                return None, 400, "incomplete_request_body", True
            buf.extend(chunk)
            rem -= len(chunk)
        return bytes(buf), None, None, False
    except OSError:
        return None, 400, "request_body_read_error", True


def send_bytes_framed(
    handler: BaseHTTPRequestHandler,
    code: int,
    content_type: str,
    body: bytes,
    *,
    extra_headers: dict[str, str] | None = None,
    drain_before_send: bool = False,
    force_close: bool = False,
) -> None:
    """Single-owner framed HTTP/1.1 response enforcing O(drain_or_close)."""
    should_close = bool(force_close)
    if drain_before_send and not should_close:
        if not drain_request_body(handler):
            should_close = True
    if should_close:
        handler.close_connection = True

    handler.send_response(code)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    if should_close:
        handler.send_header("Connection", "close")
    if extra_headers:
        for k, v in extra_headers.items():
            kl = k.lower()
            if kl in ("content-length", "content-type", "transfer-encoding"):
                continue
            if should_close and kl == "connection":
                continue
            handler.send_header(k, v)
    handler.end_headers()
    if body:
        handler.wfile.write(body)
        handler.wfile.flush()
    if should_close:
        # RFC 1122 / WinSock graceful half-close: send FIN before close() and briefly drain
        # unread bytes so Windows does not emit a TCP RST that discards a 413/400 response!
        try:
            sock = getattr(handler, "connection", None)
            if sock is not None:
                sock.shutdown(socket.SHUT_WR)
                sock.settimeout(0.05)
                drained = 0
                while drained < MAX_DRAIN_BYTES:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    drained += len(chunk)
        except OSError:
            pass


def send_json_framed(
    handler: BaseHTTPRequestHandler,
    code: int,
    obj: dict[str, Any],
    *,
    extra_headers: dict[str, str] | None = None,
    drain_before_send: bool = False,
    force_close: bool = False,
) -> None:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    send_bytes_framed(
        handler,
        code,
        "application/json; charset=utf-8",
        raw,
        extra_headers=extra_headers,
        drain_before_send=drain_before_send,
        force_close=force_close,
    )


def stream_response_framed(
    handler: BaseHTTPRequestHandler,
    upstream_resp: Any,
    *,
    status: int,
    content_type: str,
    extra_headers: dict[str, str] | None = None,
    content_length: int | None = None,
    chunk_size: int = STREAM_CHUNK_BYTES,
) -> None:
    """Single-owner 64 KiB streaming response forwarder (zero full-body memory spike)."""
    handler.close_connection = True
    handler.send_response(int(status))
    handler.send_header("Content-Type", content_type)
    if content_length is not None and int(content_length) >= 0:
        handler.send_header("Content-Length", str(int(content_length)))
    handler.send_header("Connection", "close")
    if extra_headers:
        for k, v in extra_headers.items():
            kl = k.lower()
            if kl in ("content-type", "content-length", "connection", "transfer-encoding"):
                continue
            handler.send_header(k, v)
    handler.end_headers()
    try:
        while True:
            chunk = upstream_resp.read(chunk_size)
            if not chunk:
                break
            handler.wfile.write(chunk)
        handler.wfile.flush()
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
        pass


class SseCounter:
    """Paired SSE stream counter enforcing O(pair_sse_counter) via try/finally."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = 0
        self._total = 0

    def active(self) -> int:
        with self._lock:
            return self._active

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {"active_sse": self._active, "total_sse": self._total}

    def stream(
        self,
        handler: BaseHTTPRequestHandler,
        upstream_resp: Any,
        *,
        extra_headers: dict[str, str] | None = None,
        chunk_size: int = 8192,
    ) -> None:
        ctype = upstream_resp.headers.get("Content-Type", "text/event-stream; charset=utf-8")
        handler.close_connection = True
        handler.send_response(upstream_resp.status)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Cache-Control", "no-cache, no-store")
        handler.send_header("X-Accel-Buffering", "no")
        handler.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                if k.lower() not in ("content-type", "content-length", "connection", "transfer-encoding", "cache-control"):
                    handler.send_header(k, v)
        handler.end_headers()

        counted = upstream_resp.status == 200 and "text/event-stream" in ctype.lower()
        if counted:
            with self._lock:
                self._active += 1
                self._total += 1
        try:
            while True:
                chunk = upstream_resp.read(chunk_size)
                if not chunk:
                    break
                handler.wfile.write(chunk)
                handler.wfile.flush()
        finally:
            if counted:
                with self._lock:
                    self._active = max(0, self._active - 1)
