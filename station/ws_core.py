"""Shared Pure-Stdlib RFC 6455 WebSocket Core — Client & Loopback Server (`M30`).

Orthogonal transport primitive shared by BOTH browser control routes (zero pip deps):
- Silver route (`M31` `station/browser_cdp.py`): `StdlibWsClient` connecting directly to
  local Chrome/Edge DevTools Protocol (`ws://127.0.0.1:<cdp_port>/devtools/...`).
- Gold route (`M32` `station/browser_ext_bridge.py`): `LoopbackWsServer` accepting
  authenticated connections strictly from local MV3 browser extensions (`chrome-extension://`,
  `edge-extension://`, `moz-extension://`) on `127.0.0.1:<ext_ws_port>`.

Security & protocol invariants:
- Full RFC 6455 framing: 7-bit / 16-bit / 64-bit payload lengths, mandatory client->server
  masking, unmasked server->client frames, fragmented message reassembly, automatic Ping->Pong,
  Close frame echo, and strict 16 MiB message ceiling.
- Loopback server enforces 127.0.0.1 peer + loopback Host + extension/empty Origin (blocks CSWSH).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import threading
import urllib.parse
from typing import Any, Callable

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEFAULT_MAX_WS_BYTES = 16 * 1024 * 1024  # 16 MiB ceiling for snapshots/screenshots

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BIN = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


class WebSocketError(RuntimeError):
    """Raised on RFC 6455 framing, handshake, or transport failure."""


def compute_accept_key(sec_websocket_key: str) -> str:
    raw = (sec_websocket_key.strip() + WS_GUID).encode("ascii")
    return base64.b64encode(hashlib.sha1(raw).digest()).decode("ascii")


def _xor_mask(data: bytes, mask_key: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray(data)
    m0, m1, m2, m3 = mask_key[0], mask_key[1], mask_key[2], mask_key[3]
    n = len(out)
    for i in range(0, n, 4):
        out[i] ^= m0
        if i + 1 < n:
            out[i + 1] ^= m1
        if i + 2 < n:
            out[i + 2] ^= m2
        if i + 3 < n:
            out[i + 3] ^= m3
    return bytes(out)


def encode_ws_frame(opcode: int, payload: bytes = b"", *, masked: bool = False, fin: bool = True) -> bytes:
    """Encode a single RFC 6455 frame."""
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    mask_bit = 0x80 if masked else 0x00
    header = bytearray([b0])
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if masked:
        mkey = os.urandom(4)
        header.extend(mkey)
        header.extend(_xor_mask(payload, mkey))
    else:
        header.extend(payload)
    return bytes(header)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    if n <= 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        piece = sock.recv(remaining)
        if not piece:
            raise WebSocketError("ws_eof")
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def _recv_http_headers(sock: socket.socket, *, max_bytes: int = 16384) -> tuple[bytes, bytes]:
    """Read HTTP/1.1 upgrade headers ending in CRLFCRLF, returning (header_bytes, leftover_bytes)."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise WebSocketError("ws_handshake_eof")
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise WebSocketError("ws_handshake_headers_too_large")
    sep = buf.index(b"\r\n\r\n")
    return bytes(buf[:sep]), bytes(buf[sep + 4 :])


class _BufferedSocketReader:
    """Wraps a socket with an optional leftover prefix from HTTP upgrade parsing."""

    def __init__(self, sock: socket.socket, initial: bytes = b"") -> None:
        self.sock = sock
        self._buf = bytearray(initial)

    def read_exact(self, n: int) -> bytes:
        if n <= 0:
            return b""
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise WebSocketError("ws_eof")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out


def recv_ws_message(
    reader: _BufferedSocketReader,
    sock: socket.socket,
    *,
    send_lock: threading.Lock,
    server_side: bool,
    max_bytes: int = DEFAULT_MAX_WS_BYTES,
) -> tuple[int, bytes]:
    """Read one complete RFC 6455 message (handling fragmentation and control frames).

    Returns `(OP_TEXT | OP_BIN | OP_CLOSE, payload)`.
    """
    frag_opcode: int | None = None
    frag_parts: list[bytes] = []
    frag_len = 0

    while True:
        hdr = reader.read_exact(2)
        b0, b1 = hdr[0], hdr[1]
        fin = bool(b0 & 0x80)
        rsv = b0 & 0x70
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        length = b1 & 0x7F

        if rsv != 0:
            raise WebSocketError(f"ws_reserved_bits:{rsv}")
        if (0x3 <= opcode <= 0x7) or (0xB <= opcode <= 0xF):
            raise WebSocketError(f"ws_reserved_opcode:0x{opcode:x}")
        if opcode >= 0x8 and not fin:
            raise WebSocketError("ws_fragmented_control_frame")
        if server_side and not masked:
            raise WebSocketError("ws_client_frame_unmasked")
        if (not server_side) and masked:
            raise WebSocketError("ws_server_frame_masked")

        if length == 126:
            length = struct.unpack("!H", reader.read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", reader.read_exact(8))[0]

        if opcode >= 0x8 and length > 125:
            raise WebSocketError("ws_control_payload_too_large")
        if length > max_bytes:
            raise WebSocketError(f"ws_message_too_large:{length}")

        mask_key = reader.read_exact(4) if masked else b""
        payload = reader.read_exact(length)
        if masked:
            payload = _xor_mask(payload, mask_key)

        if opcode == OP_PING:
            pong = encode_ws_frame(OP_PONG, payload, masked=not server_side)
            with send_lock:
                try:
                    sock.sendall(pong)
                except OSError:
                    pass
            continue

        if opcode == OP_PONG:
            continue

        if opcode == OP_CLOSE:
            if len(payload) == 1:
                raise WebSocketError("ws_invalid_close_payload")
            close_reply = encode_ws_frame(OP_CLOSE, payload[:2], masked=not server_side)
            with send_lock:
                try:
                    sock.sendall(close_reply)
                except OSError:
                    pass
            return OP_CLOSE, payload

        if opcode in (OP_TEXT, OP_BIN):
            if frag_opcode is not None:
                raise WebSocketError("ws_unexpected_data_frame_during_fragment")
            if fin:
                return opcode, payload
            frag_opcode = opcode
            frag_parts = [payload]
            frag_len = len(payload)
            continue

        if opcode == OP_CONT:
            if frag_opcode is None:
                raise WebSocketError("ws_unexpected_continuation")
            frag_len += len(payload)
            if frag_len > max_bytes:
                raise WebSocketError(f"ws_fragmented_message_too_large:{frag_len}")
            frag_parts.append(payload)
            if fin:
                return frag_opcode, b"".join(frag_parts)
            continue


class StdlibWsClient:
    """Pure-stdlib RFC 6455 WebSocket client (for local Chrome/Edge CDP)."""

    def __init__(self, ws_url: str, *, timeout_s: float = 10.0, max_bytes: int = DEFAULT_MAX_WS_BYTES) -> None:
        parsed = urllib.parse.urlsplit(ws_url)
        if parsed.scheme.lower() != "ws":
            raise WebSocketError(f"ws_client_only_supports_local_ws:{parsed.scheme}")
        host = parsed.hostname or ""
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise WebSocketError(f"ws_client_loopback_only:{host}")
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self.ws_url = ws_url
        self.max_bytes = max_bytes
        self._send_lock = threading.Lock()
        self._closed = False

        sock = socket.create_connection((host, port), timeout=timeout_s)
        sock.settimeout(timeout_s)
        self._sock = sock

        sec_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        expected_accept = compute_accept_key(sec_key)
        req_text = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {sec_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        )
        try:
            sock.sendall(req_text.encode("ascii"))
            hdr_bytes, leftover = _recv_http_headers(sock)
        except Exception as exc:
            self.close()
            raise WebSocketError(f"ws_handshake_failed:{exc}") from exc

        hdr_lines = hdr_bytes.decode("iso-8859-1", "replace").split("\r\n")
        status_line = hdr_lines[0] if hdr_lines else ""
        if " 101 " not in status_line:
            self.close()
            raise WebSocketError(f"ws_handshake_rejected:{status_line[:120]}")
        hdr_map: dict[str, str] = {}
        for ln in hdr_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdr_map[k.strip().lower()] = v.strip()
        got_accept = hdr_map.get("sec-websocket-accept", "")
        if not hmac.compare_digest(got_accept, expected_accept):
            self.close()
            raise WebSocketError("ws_handshake_accept_mismatch")
        self._reader = _BufferedSocketReader(sock, leftover)

    def send_text(self, text: str) -> None:
        if self._closed:
            raise WebSocketError("ws_closed")
        frame = encode_ws_frame(OP_TEXT, text.encode("utf-8"), masked=True)
        with self._send_lock:
            self._sock.sendall(frame)

    def send_json(self, obj: Any) -> None:
        self.send_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))

    def recv_text(self, *, timeout_s: float | None = None) -> str:
        if self._closed:
            raise WebSocketError("ws_closed")
        if timeout_s is not None:
            self._sock.settimeout(timeout_s)
        op, payload = recv_ws_message(
            self._reader,
            self._sock,
            send_lock=self._send_lock,
            server_side=False,
            max_bytes=self.max_bytes,
        )
        if op == OP_CLOSE:
            self.close()
            raise WebSocketError("ws_remote_closed")
        return payload.decode("utf-8", "replace")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            frame = encode_ws_frame(OP_CLOSE, struct.pack("!H", 1000), masked=True)
            with self._send_lock:
                self._sock.sendall(frame)
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass


class WsServerConnection:
    """One accepted loopback WebSocket connection inside `LoopbackWsServer`."""

    def __init__(
        self,
        *,
        conn_id: str,
        sock: socket.socket,
        origin: str,
        path: str,
    ) -> None:
        self.conn_id = conn_id
        self.sock = sock
        self.origin = origin
        self.path = path
        self._send_lock = threading.Lock()
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def send_text(self, text: str) -> None:
        if self._closed:
            raise WebSocketError("ws_closed")
        frame = encode_ws_frame(OP_TEXT, text.encode("utf-8"), masked=False)
        with self._send_lock:
            self.sock.sendall(frame)

    def send_json(self, obj: Any) -> None:
        self.send_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))

    def close(self, code: int = 1000, reason: str = "") -> None:
        if self._closed:
            return
        self._closed = True
        try:
            body = struct.pack("!H", int(code)) + reason.encode("utf-8")[:100]
            frame = encode_ws_frame(OP_CLOSE, body, masked=False)
            with self._send_lock:
                self.sock.sendall(frame)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def _is_allowed_extension_origin(origin: str) -> bool:
    """Allow only browser extension origins (or empty for local CLI tests); reject all web origins."""
    val = (origin or "").strip().lower()
    if not val:
        return True
    return val.startswith(("chrome-extension://", "edge-extension://", "extension://", "moz-extension://"))


def _is_loopback_host_header(host: str) -> bool:
    val = (host or "").strip().lower()
    if not val:
        return False
    h_only = val.split(":", 1)[0]
    return h_only in ("127.0.0.1", "localhost")


class LoopbackWsServer:
    """Pure-stdlib loopback-only RFC 6455 WebSocket server for the Gold MV3 extension bridge."""

    def __init__(
        self,
        *,
        port: int = 18098,
        on_connect: Callable[[WsServerConnection], None] | None = None,
        on_message: Callable[[WsServerConnection, str], None] | None = None,
        on_disconnect: Callable[[WsServerConnection, str], None] | None = None,
        max_bytes: int = DEFAULT_MAX_WS_BYTES,
    ) -> None:
        self._requested_port = int(port)
        self.port: int = 0
        self._on_connect = on_connect
        self._on_message = on_message
        self._on_disconnect = on_disconnect
        self._max_bytes = max_bytes
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._conns: dict[str, WsServerConnection] = {}

    def start(self) -> int:
        with self._lock:
            if self._sock is not None:
                return self.port
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                srv.bind(("127.0.0.1", self._requested_port))
                srv.listen(8)
            except OSError:
                try:
                    srv.close()
                except OSError:
                    pass
                raise
            srv.settimeout(0.2)
            self._sock = srv
            self.port = int(srv.getsockname()[1])
            self._stop.clear()
            self._thread = threading.Thread(target=self._accept_loop, name=f"ws-ext-{self.port}", daemon=True)
            self._thread.start()
            return self.port

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            srv = self._sock
            self._sock = None
            conns = list(self._conns.values())
            self._conns.clear()
            self.port = 0
        for c in conns:
            c.close(1001, "server_stopping")
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            srv = self._sock
            if srv is None:
                break
            try:
                cli, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not addr or addr[0] != "127.0.0.1":
                try:
                    cli.close()
                except OSError:
                    pass
                continue
            threading.Thread(target=self._handle_client, args=(cli,), daemon=True).start()

    def _handle_client(self, cli: socket.socket) -> None:
        conn: WsServerConnection | None = None
        reason = "closed"
        try:
            cli.settimeout(10.0)
            hdr_bytes, leftover = _recv_http_headers(cli)
            lines = hdr_bytes.decode("iso-8859-1", "replace").split("\r\n")
            req_line = lines[0] if lines else ""
            parts = req_line.split(" ")
            if len(parts) < 2 or parts[0].upper() != "GET":
                cli.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                return
            req_path = parts[1]
            hdrs: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()

            host_hdr = hdrs.get("host", "")
            origin_hdr = hdrs.get("origin", "")
            ws_key = hdrs.get("sec-websocket-key", "")
            upgrade_hdr = hdrs.get("upgrade", "").lower()

            if not _is_loopback_host_header(host_hdr) or not _is_allowed_extension_origin(origin_hdr):
                cli.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                return
            if upgrade_hdr != "websocket" or not ws_key:
                cli.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return

            accept_val = compute_accept_key(ws_key)
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_val}\r\n"
                "\r\n"
            )
            cli.sendall(resp.encode("ascii"))
            cli.settimeout(None)

            cid = "ws_" + secrets.token_hex(6)
            conn = WsServerConnection(conn_id=cid, sock=cli, origin=origin_hdr, path=req_path)
            with self._lock:
                self._conns[cid] = conn
            if self._on_connect is not None:
                self._on_connect(conn)

            reader = _BufferedSocketReader(cli, leftover)
            while not self._stop.is_set() and not conn.closed:
                op, payload = recv_ws_message(
                    reader,
                    cli,
                    send_lock=conn._send_lock,
                    server_side=True,
                    max_bytes=self._max_bytes,
                )
                if op == OP_CLOSE:
                    reason = "client_close"
                    break
                if op == OP_TEXT and self._on_message is not None:
                    self._on_message(conn, payload.decode("utf-8", "replace"))
        except Exception as exc:
            reason = f"{type(exc).__name__}:{exc}"
        finally:
            if conn is not None:
                with self._lock:
                    self._conns.pop(conn.conn_id, None)
                conn.close()
                if self._on_disconnect is not None:
                    try:
                        self._on_disconnect(conn, reason)
                    except Exception:
                        pass
            else:
                try:
                    cli.close()
                except OSError:
                    pass
