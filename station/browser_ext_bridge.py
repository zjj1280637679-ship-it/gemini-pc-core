"""Gold Browser Control: Dedicated MV3 Extension Loopback WebSocket Bridge (`M32`).

Design invariants:
- Reuses `station.ws_core.LoopbackWsServer` (`M30`) and `station.browser_cdp` (`M31`)
  3-layer SSRF guard (`validate_browser_url`) + `<untrusted_web_content>` envelope.
- Orthogonal local pairing token (`bext_*`) persisted in `state_dir/state/browser_ext_token.json`:
  * Completely decoupled from the cloud `/mcp` access key (`bpc_*`), so rotating `bpc_*`
    on Disconnect never kicks out the user's local Chrome/Edge extension, and `bext_*`
    can NEVER authenticate `/mcp`.
  * Enforces constant-time `hmac.compare_digest` auth within 5s of WebSocket connect;
    strict loopback + browser-extension Origin check inside `LoopbackWsServer`.
- Respects human sovereignty: if the user toggles Pause inside the extension popup,
  all remote commands are immediately rejected (`extension_paused_by_user`) until resumed.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from core.config_redact import atomic_write_text
from station.browser_cdp import validate_browser_url, wrap_untrusted_web_content
from station.ws_core import LoopbackWsServer, WsServerConnection

DEFAULT_EXT_WS_PORT = 18098
AUTH_TIMEOUT_S = 5.0
DEFAULT_CMD_TIMEOUT_S = 25.0


class ExtensionBrowserBridge:
    """Gold route: loopback RFC 6455 WebSocket bridge for the dedicated MV3 browser extension."""

    def __init__(
        self,
        *,
        state_dir: Path | str,
        ws_port: int = DEFAULT_EXT_WS_PORT,
        allow_private_urls: bool = False,
        extra_blocked_ports: tuple[int, ...] = (),
        dns_resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.token_file = self.state_dir / "state" / "browser_ext_token.json"
        self.ws_port = int(ws_port)
        self.allow_private_urls = bool(allow_private_urls)
        self._extra_blocked_ports = tuple(int(p) for p in extra_blocked_ports)
        self._dns_resolver = dns_resolver

        self._lock = threading.RLock()
        self._ext_token: str = self._load_or_create_token()
        self._ws_server: LoopbackWsServer | None = None
        self._active_conn: WsServerConnection | None = None
        self._unauth_conns: dict[str, threading.Timer] = {}
        self._connected_at: float = 0.0
        self._extension_id: str = ""
        self._extension_version: str = ""
        self._authorized_tabs: list[dict[str, Any]] = []
        self._unrestricted_mode: bool = False
        self._cdp_mode: bool = False
        self._paused: bool = False
        self._pending: dict[str, tuple[threading.Event, dict[str, Any]]] = {}

    def _load_or_create_token(self) -> str:
        try:
            if self.token_file.is_file():
                obj = json.loads(self.token_file.read_text(encoding="utf-8"))
                tok = str(obj.get("token") or "").strip()
                if tok.startswith("bext_") and len(tok) >= 24:
                    return tok
        except Exception:
            pass
        tok = "bext_" + secrets.token_urlsafe(24)
        self._persist_token(tok)
        return tok

    def _persist_token(self, tok: str) -> None:
        try:
            atomic_write_text(
                self.token_file,
                json.dumps({"token": tok, "updated_at_epoch": int(time.time())}, ensure_ascii=False, indent=2) + "\n",
            )
        except OSError:
            pass

    @property
    def pairing_token(self) -> str:
        with self._lock:
            return self._ext_token

    @property
    def bound_port(self) -> int:
        with self._lock:
            return self._ws_server.port if self._ws_server is not None else 0

    def rotate_token(self) -> str:
        new_tok = "bext_" + secrets.token_urlsafe(24)
        with self._lock:
            self._ext_token = new_tok
            old_conn = self._active_conn
            self._active_conn = None
        self._persist_token(new_tok)
        if old_conn is not None:
            old_conn.close(4002, "token_rotated")
        self._fail_all_pending("token_rotated")
        return new_tok

    def apply_tuning(self, values: dict[str, Any]) -> None:
        restart_port: int | None = None
        with self._lock:
            if "browser.allow_private_urls" in values:
                self.allow_private_urls = bool(values["browser.allow_private_urls"])
            if "browser.ext_ws_port" in values:
                new_port = max(1024, min(65000, int(values["browser.ext_ws_port"])))
                if new_port != self.ws_port:
                    self.ws_port = new_port
                    if self._ws_server is not None:
                        restart_port = new_port
        if restart_port is not None:
            self.stop()
            try:
                self.start()
            except OSError:
                pass

    def start(self) -> int:
        with self._lock:
            if self._ws_server is not None and self._ws_server.port > 0:
                return self._ws_server.port
            srv = LoopbackWsServer(
                port=self.ws_port,
                on_connect=self._on_connect,
                on_message=self._on_message,
                on_disconnect=self._on_disconnect,
            )
            port = srv.start()
            self._ws_server = srv
            return port

    def stop(self) -> None:
        with self._lock:
            srv = self._ws_server
            self._ws_server = None
            self._active_conn = None
            timers = list(self._unauth_conns.values())
            self._unauth_conns.clear()
        for t in timers:
            t.cancel()
        if srv is not None:
            srv.stop()
        self._fail_all_pending("bridge_stopped")

    def _fail_all_pending(self, reason: str) -> None:
        with self._lock:
            items = list(self._pending.values())
            self._pending.clear()
        for ev, box in items:
            box["result"] = {"ok": False, "error": reason}
            ev.set()

    def _on_connect(self, conn: WsServerConnection) -> None:
        def _expire() -> None:
            with self._lock:
                is_still_unauth = conn.conn_id in self._unauth_conns
                self._unauth_conns.pop(conn.conn_id, None)
            if is_still_unauth:
                conn.close(4001, "auth_timeout")

        timer = threading.Timer(AUTH_TIMEOUT_S, _expire)
        timer.daemon = True
        with self._lock:
            self._unauth_conns[conn.conn_id] = timer
        timer.start()

    def _on_disconnect(self, conn: WsServerConnection, _reason: str) -> None:
        was_active = False
        with self._lock:
            t = self._unauth_conns.pop(conn.conn_id, None)
            if t is not None:
                t.cancel()
            if self._active_conn is conn:
                self._active_conn = None
                self._authorized_tabs = []
                was_active = True
        if was_active:
            self._fail_all_pending("extension_disconnected")

    def _on_message(self, conn: WsServerConnection, raw_text: str) -> None:
        try:
            msg = json.loads(raw_text)
        except json.JSONDecodeError:
            return
        if not isinstance(msg, dict):
            return

        mtype = str(msg.get("type") or "").strip().lower()

        # Authentication handshake for newly connected extension
        if mtype == "auth":
            got_tok = str(msg.get("token") or "").strip()
            with self._lock:
                expected = self._ext_token
                ok_auth = bool(got_tok) and hmac.compare_digest(got_tok, expected)
                t = self._unauth_conns.pop(conn.conn_id, None)
            if t is not None:
                t.cancel()
            if not ok_auth:
                try:
                    conn.send_json({"type": "auth_error", "error": "invalid_pairing_token"})
                except Exception:
                    pass
                conn.close(4003, "invalid_pairing_token")
                return

            prev_conn: WsServerConnection | None = None
            with self._lock:
                if self._active_conn is not None and self._active_conn is not conn:
                    prev_conn = self._active_conn
                self._active_conn = conn
                self._connected_at = time.time()
                self._extension_id = str(msg.get("extension_id") or conn.origin or "")[:120]
                self._extension_version = str(msg.get("version") or "")[:32]
                self._unrestricted_mode = bool(msg.get("unrestricted_mode", False))
                self._cdp_mode = bool(msg.get("cdp_mode", False))
                self._paused = bool(msg.get("paused", False))
                raw_tabs = msg.get("authorized_tabs")
                if isinstance(raw_tabs, list):
                    self._authorized_tabs = [dict(x) for x in raw_tabs if isinstance(x, dict)][:100]
            if prev_conn is not None:
                prev_conn.close(1000, "replaced_by_newer_session")
            try:
                conn.send_json({"type": "auth_ok", "ws_port": self.bound_port})
            except Exception:
                pass
            return

        with self._lock:
            if self._active_conn is not conn:
                conn.close(4001, "unauthenticated")
                return

        if mtype == "ping":
            try:
                conn.send_json({"type": "pong", "ts": int(time.time())})
            except Exception:
                pass
            return

        if mtype == "state_sync":
            with self._lock:
                if "unrestricted_mode" in msg:
                    self._unrestricted_mode = bool(msg["unrestricted_mode"])
                if "cdp_mode" in msg:
                    self._cdp_mode = bool(msg["cdp_mode"])
                if "paused" in msg:
                    self._paused = bool(msg["paused"])
                raw_tabs = msg.get("authorized_tabs")
                if isinstance(raw_tabs, list):
                    self._authorized_tabs = [dict(x) for x in raw_tabs if isinstance(x, dict)][:100]
            return

        if mtype == "cmd_result":
            rid = str(msg.get("id") or "")
            with self._lock:
                pending = self._pending.pop(rid, None)
            if pending is not None:
                ev, box = pending
                box["result"] = msg.get("result") if isinstance(msg.get("result"), dict) else {"ok": False, "error": "invalid_ext_result"}
                ev.set()

    def is_connected(self) -> bool:
        with self._lock:
            return self._active_conn is not None and not self._active_conn.closed

    def status(self) -> dict[str, Any]:
        with self._lock:
            connected = self._active_conn is not None and not self._active_conn.closed
            return {
                "ok": True,
                "route": "extension",
                "connected": connected,
                "ws_port": self.bound_port or self.ws_port,
                "extension_id": self._extension_id if connected else "",
                "extension_version": self._extension_version if connected else "",
                "authorized_tabs_count": len(self._authorized_tabs) if connected else 0,
                "unrestricted_mode": self._unrestricted_mode if connected else False,
                "cdp_mode": self._cdp_mode if connected else False,
                "paused": self._paused if connected else False,
                "allow_private_urls": self.allow_private_urls,
            }

    def call_extension(self, op: str, params: dict[str, Any], *, timeout_s: float = DEFAULT_CMD_TIMEOUT_S) -> dict[str, Any]:
        with self._lock:
            conn = self._active_conn
            paused = self._paused
            allow_priv = self.allow_private_urls
            ext_port = self.bound_port or self.ws_port
        if conn is None or conn.closed:
            return {
                "ok": False,
                "route": "extension",
                "error": "extension_not_connected",
                "hint": "Load browser_extension/ in Chrome/Edge and enter the local pairing token, or use route='cdp' (Silver).",
            }
        if paused:
            return {
                "ok": False,
                "route": "extension",
                "error": "extension_paused_by_user",
                "hint": "The user paused browser control in the extension popup. Ask the user to resume.",
            }

        # Enforce identical 3-layer SSRF guard before forwarding navigation ops
        clean_params = dict(params or {})
        if op in ("goto", "open_tab") and clean_params.get("url"):
            try:
                clean_params["url"] = validate_browser_url(
                    str(clean_params["url"]),
                    allow_private_urls=allow_priv,
                    extra_blocked_ports=self._extra_blocked_ports + (ext_port,),
                    dns_resolver=self._dns_resolver,
                )
            except (PermissionError, ValueError) as exc:
                return {"ok": False, "route": "extension", "error": str(exc)}

        rid = "bcmd_" + uuid.uuid4().hex[:10]
        ev = threading.Event()
        box: dict[str, Any] = {}
        with self._lock:
            self._pending[rid] = (ev, box)
        try:
            conn.send_json({"type": "cmd", "id": rid, "op": op, "params": clean_params})
        except Exception as exc:
            with self._lock:
                self._pending.pop(rid, None)
            return {"ok": False, "route": "extension", "error": f"ext_send_failed:{exc}"}

        if not ev.wait(timeout=max(1.0, min(60.0, float(timeout_s)))):
            with self._lock:
                self._pending.pop(rid, None)
            return {"ok": False, "route": "extension", "error": f"ext_cmd_timeout:{op}"}

        res = box.get("result") or {"ok": False, "error": "empty_ext_result"}
        out = dict(res)
        out["route"] = "extension"
        if op in ("observe", "tabs", "eval_js", "cdp_raw"):
            out["untrusted_ui_content"] = True
        if op == "observe" and isinstance(out.get("content"), str) and not out["content"].startswith("<untrusted_web_content"):
            out["content"] = wrap_untrusted_web_content(out["content"])
        return out

    def dispatch(self, op: str, args: dict[str, Any]) -> dict[str, Any]:
        o = (op or "status").strip().lower()
        if o == "status":
            return self.status()
        if o in ("tabs", "open_tab", "close_tab", "activate_tab", "goto", "observe", "act", "eval_js", "cdp_raw", "detach_cdp"):
            return self.call_extension(o, args)
        return {"ok": False, "route": "extension", "error": f"unsupported_extension_op:{o}"}
