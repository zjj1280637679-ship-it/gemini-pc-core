"""Standalone Line-Bucketed Cloud Sandbox Client SDK for Gemini PC Core (Module M23).

Design invariants:
- Pure Python 3.10+ standard library ONLY (zero internal repo imports, zero pip deps).
- Zero side effects on import (safe to import across cloud sandbox Bash steps).
- Line-bucketed endpoint state (`self.lines`, `self.line_order`, `self.active_url`,
  `self.file_url`, `self.http_files_blocked_urls`, `self.line_epochs`, `self.session_id`)
  with URL-based snapshot traversal (zero index drift across mid-flight renewals).
- Cryptographically verified in-band renewal (`X-Core-Line-Renew-Sig` HMAC-SHA256)
  and monotonic trust-lattice enforcement (`ssh_backup` hard-locked to `untrusted_relay`).
- Strict binary error bucketing (honest pre-origin raising on last endpoint; never
  fabricates `ambiguous_side_effect_error` on pre-origin failures).
- Streaming line-by-line SSE parsing, transparent-proxy-resistant network pre-check,
  WAF-403 URL memory, adaptive MCP chunk halving with `received_bytes` fast-forward,
  and `0o600` cross-process state persistence.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from typing import Any
from urllib.parse import quote as _urlquote, urlsplit as _urlsplit

CLIENT_SDK_VERSION = "1.9.2"

_TIER_RANK: dict[str, int] = {
    "self": 3,
    "provider_edge": 2,
    "untrusted_relay": 1,
}

_PINGGY_SUFFIXES: tuple[str, ...] = (
    ".pinggy-free.link",
    ".free.pinggy.net",
    ".pinggy.link",
)

_NGROK_SUFFIXES: tuple[str, ...] = (
    ".ngrok-free.app",
    ".ngrok-free.dev",
    ".ngrok.app",
    ".ngrok.io",
)

_DEVTUNNEL_SUFFIXES: tuple[str, ...] = (
    ".devtunnels.ms",
)

_ZROK_SUFFIXES: tuple[str, ...] = (
    ".zrok.io",
)

_IDEMPOTENT_METHODS: frozenset[str] = frozenset(
    {
        "initialize",
        "notifications/initialized",
        "tools/list",
        "ping",
        "resources/list",
        "prompts/list",
    }
)

_IDEMPOTENT_TOOLS: frozenset[str] = frozenset(
    {
        "Info",
        "Observe",
        "FileRead",
        "FileSearch",
        "ShellTask",
    }
)

_DEAD_TUNNEL_502_SIGNATURES: tuple[str, ...] = (
    "no tunnel here",
    "tunnel not found",
    "tunnel is closed",
    "not connected",
    "no such tunnel",
    "err_ngrok_3200",
)

_REMOTE_EDGE_SERVER_HINTS: tuple[str, ...] = (
    "cloudflare",
    "pinggy",
    "ngrok",
    "zrok",
    "nginx",
    "caddy",
)

_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)


def _get_header(headers: Any, name: str) -> str:
    """Case-insensitive header lookup compatible with HTTPMessage and plain dicts."""
    if not headers:
        return ""
    val = headers.get(name)
    if val is not None:
        return str(val)
    low = name.lower()
    val = headers.get(low)
    if val is not None:
        return str(val)
    try:
        for k, v in headers.items():
            if str(k).lower() == low:
                return str(v)
    except Exception:
        pass
    return ""


def _read_http_error_body(he: urllib.error.HTTPError) -> str:
    try:
        raw = he.read()
        if isinstance(raw, bytes):
            return raw.decode("utf-8", "replace")
        return str(raw or "")
    except Exception:
        return ""


def _ep_tls_tier(ep: dict[str, Any] | None) -> str:
    ln = str((ep or {}).get("line") or (ep or {}).get("role") or "").strip()
    if ln == "ssh_backup":
        return "untrusted_relay"
    t = str((ep or {}).get("tls_tier") or "").strip()
    if t in _TIER_RANK:
        return t
    return "provider_edge"


def _sanitize_agent_identity(raw_id: Any) -> str:
    """Gently sanitize AGENT_IDENTITY (clear unedited placeholders without raising)."""
    clean = "".join(ch for ch in str(raw_id or "") if ord(ch) >= 32 and ord(ch) != 127).strip()[:120]
    if not clean:
        return ""
    low = clean.lower()
    if (clean.startswith("<") and clean.endswith(">")) or ("在此填入" in clean) or ("fill_your" in low):
        return ""
    return clean


def _safe_identity_header_value(raw_id: Any) -> str:
    clean = _sanitize_agent_identity(raw_id)
    if not clean:
        return ""
    try:
        clean.encode("ascii")
        return clean
    except UnicodeEncodeError:
        return _urlquote(clean, safe=" ()@._-:/+")


def _is_placeholder_key(key: str) -> bool:
    k = str(key or "").strip()
    return (not k) or ("<" in k) or (">" in k)


def _is_edge_waf_403_http(he: urllib.error.HTTPError) -> bool:
    ct = _get_header(getattr(he, "headers", None), "Content-Type").lower()
    is_local_json = "application/json" in ct
    is_edge_waf_403 = (he.code == 403 and not is_local_json)
    return is_edge_waf_403


def _is_tunnel_or_edge_http_error(he: urllib.error.HTTPError) -> bool:
    ct = _get_header(getattr(he, "headers", None), "Content-Type").lower()
    is_local_json = "application/json" in ct
    is_edge_waf_403 = (he.code == 403 and not is_local_json)
    return (
        (he.code >= 500)
        or (he.code == 429)
        or is_edge_waf_403
        or ((not is_local_json) and he.code in (404, 408, 413))
    )


def _is_endpoint_auth_error(he: urllib.error.HTTPError) -> bool:
    return he.code == 401


def _is_idempotent_mcp_call(method: str, params: Any) -> bool:
    if method in _IDEMPOTENT_METHODS:
        return True
    if method == "tools/call" and isinstance(params, dict):
        tname = str(params.get("name") or "")
        if tname in _IDEMPOTENT_TOOLS:
            return True
        if tname == "FileTransfer":
            op = str((params.get("arguments") or {}).get("op") or "").strip().lower()
            return op in ("download_chunk", "upload_chunk", "upload_abort")
        if tname == "Rollback":
            op = str((params.get("arguments") or {}).get("op") or "undo").strip().lower()
            return op == "list"
        if tname == "AgyDelegate":
            op = str((params.get("arguments") or {}).get("op") or "status").strip().lower()
            return op in ("status", "list", "poll")
        if tname == "Browser":
            op = str((params.get("arguments") or {}).get("op") or "status").strip().lower()
            return op in ("status", "tabs", "observe")
    return False


def _is_mcp_session_expired_error(he: urllib.error.HTTPError, body_text: str, method: str) -> bool:
    """Detect MCP session expiry even when client's local session_id is currently None."""
    if method in ("initialize", "notifications/initialized"):
        return False
    if he.code not in (400, 404):
        return False
    ct = _get_header(getattr(he, "headers", None), "Content-Type").lower()
    if "application/json" not in ct:
        return False
    low = (body_text or "").lower()
    return ("session" in low) and any(
        kw in low for kw in ("not found", "expired", "invalid", "unknown", "missing", "terminated", "required")
    )


def _is_safe_pre_origin_http_error(he: urllib.error.HTTPError, body_text: str = "") -> bool:
    """Strict pre-origin HTTP error classifier (only proven dead-tunnel 502s are pre-origin)."""
    ct = _get_header(getattr(he, "headers", None), "Content-Type").lower()
    is_local_json = "application/json" in ct
    is_edge_waf_403 = (he.code == 403 and not is_local_json)
    if he.code in (401, 429, 503, 521, 522, 523, 525, 526, 530):
        return True
    if is_edge_waf_403 or ((not is_local_json) and he.code in (404, 408, 413)):
        return True
    if he.code == 502 and not is_local_json:
        low_body = (body_text or "").lower()
        return any(sig in low_body for sig in _DEAD_TUNNEL_502_SIGNATURES)
    return False


def _is_safe_pre_origin_exc(exc: BaseException) -> bool:
    if isinstance(exc, RuntimeError) and "relay_interstitial_html" in str(exc):
        return True
    if isinstance(exc, (ConnectionRefusedError, socket.gaierror, ssl.SSLError)):
        return True
    if isinstance(exc, urllib.error.URLError):
        r = getattr(exc, "reason", None)
        return isinstance(r, (ConnectionRefusedError, socket.gaierror, ssl.SSLError))
    return False


def _is_timeout_exc(exc: BaseException) -> bool:
    if isinstance(exc, urllib.error.HTTPError) and exc.code in (408, 504, 524):
        return True
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    r = getattr(exc, "reason", None)
    if isinstance(r, (TimeoutError, socket.timeout)):
        return True
    s = str(exc).lower()
    return ("timed out" in s) or ("timeout" in s) or ("time-out" in s)


def _has_remote_edge_headers(headers: Any) -> bool:
    if not headers:
        return False
    if _get_header(headers, "cf-ray").strip():
        return True
    if _get_header(headers, "x-core-route-epoch").strip():
        return True
    if _get_header(headers, "x-core-ingress-plane").strip():
        return True
    srv = _get_header(headers, "server").strip().lower()
    if srv and any(hint in srv for hint in _REMOTE_EDGE_SERVER_HINTS):
        return True
    return False


def _local_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            b = fp.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _parse_sse_jsonrpc(raw: str, expected_id: Any = None) -> dict[str, Any]:
    blocks: list[str] = []
    cur_data: list[str] = []
    for line in raw.splitlines():
        if not line.strip():
            if cur_data:
                blocks.append("\n".join(cur_data))
                cur_data = []
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            cur_data.append(val)
    if cur_data:
        blocks.append("\n".join(cur_data))
    parsed: list[dict[str, Any]] = []
    for blk in blocks:
        if not blk.strip():
            continue
        try:
            obj = json.loads(blk)
            if isinstance(obj, dict):
                parsed.append(obj)
        except Exception:
            continue
    if expected_id is not None:
        for obj in parsed:
            if obj.get("id") == expected_id:
                return obj
    for obj in reversed(parsed):
        if "result" in obj or "error" in obj:
            return obj
    return parsed[-1] if parsed else {"raw": raw}


def _read_sse_stream_jsonrpc(resp: Any, expected_id: Any = None) -> dict[str, Any]:
    """Stream SSE response line-by-line and return immediately once matching JSON-RPC arrives."""
    parsed: list[dict[str, Any]] = []
    cur_data: list[str] = []
    raw_chunks: list[str] = []

    def _flush_block() -> dict[str, Any] | None:
        if not cur_data:
            return None
        blk = "\n".join(cur_data)
        cur_data.clear()
        if not blk.strip():
            return None
        try:
            obj = json.loads(blk)
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None
        parsed.append(obj)
        if expected_id is not None:
            if obj.get("id") == expected_id:
                return obj
        elif "result" in obj or "error" in obj:
            return obj
        return None

    for raw_line in resp:
        line = raw_line.decode("utf-8", "replace") if isinstance(raw_line, (bytes, bytearray)) else str(raw_line)
        raw_chunks.append(line)
        stripped = line.rstrip("\r\n")
        if not stripped.strip():
            hit = _flush_block()
            if hit is not None:
                return hit
            continue
        if stripped.startswith("data:"):
            val = stripped[5:]
            if val.startswith(" "):
                val = val[1:]
            cur_data.append(val)

    hit = _flush_block()
    if hit is not None:
        return hit
    if expected_id is not None:
        for obj in parsed:
            if obj.get("id") == expected_id:
                return obj
    for obj in reversed(parsed):
        if "result" in obj or "error" in obj:
            return obj
    return parsed[-1] if parsed else {"raw": "".join(raw_chunks)}


def _default_state_dir() -> str:
    if os.name != "nt" and os.path.isdir("/tmp"):
        return "/tmp"
    return tempfile.gettempdir()


class GpcClient:
    """Line-bucketed, HMAC-verified, multi-ingress failover client for Gemini PC Core."""

    def __init__(
        self,
        endpoints: list[dict[str, Any]],
        *,
        agent_identity: str = "",
        line_epochs: dict[str, int] | None = None,
        tuning: dict[str, Any] | None = None,
        renew_verify_key: str = "",
        state_path: str | os.PathLike[str] | None = None,
        persist_state: bool = True,
        lang: str = "zh",
    ) -> None:
        self.lang = str(lang or "zh").strip().lower()
        self.agent_identity = _sanitize_agent_identity(agent_identity)
        raw_rk = str(renew_verify_key or "").strip()
        self.renew_verify_key = "" if _is_placeholder_key(raw_rk) else raw_rk
        self._renew_key_fp = (
            hashlib.sha256(self.renew_verify_key.encode("utf-8")).hexdigest()[:16]
            if self.renew_verify_key
            else "none"
        )
        self.persist_state = bool(persist_state)

        t = tuning if isinstance(tuning, dict) else {}
        self.failback_interval_s = float(t.get("failback_interval_s", t.get("client.failback_interval_s", 60.0)))
        self.mcp_timeout_s = float(t.get("mcp_timeout_s", t.get("client.mcp_timeout_s", 30.0)))
        self.failback_probe_timeout_s = float(
            t.get("failback_probe_timeout_s", t.get("client.failback_probe_timeout_s", 8.0))
        )
        self.network_probe_timeout_s = float(
            t.get("network_probe_timeout_s", t.get("client.network_probe_timeout_s", 4.0))
        )
        self.upload_chunk_mb = float(t.get("upload_chunk_mb", t.get("client.upload_chunk_mb", 4.0)))
        self.download_timeout_s = float(t.get("download_timeout_s", t.get("client.download_timeout_s", 60.0)))
        self.user_agent = (
            os.environ.get("GPC_USER_AGENT")
            or str(t.get("user_agent", t.get("client.user_agent", _DEFAULT_USER_AGENT))).strip()
            or _DEFAULT_USER_AGENT
        )

        self.lines: dict[str, list[dict[str, Any]]] = {}
        self.line_order: list[str] = []
        self.line_epochs: dict[str, int] = {
            str(k): int(v) for k, v in (line_epochs or {}).items() if int(v) >= 0
        }
        self.active_url: str = ""
        self.file_url: str = ""
        self.http_files_blocked_urls: set[str] = set()
        self.session_id: str | None = None

        self._last_failback_try: float = 0.0
        self._last_renew_applied: bool = False
        self._last_renew_moved_active: bool = False

        seen_urls: set[str] = set()
        initial_urls: list[str] = []
        for raw_ep in endpoints or []:
            if not isinstance(raw_ep, dict):
                continue
            u = str(raw_ep.get("url") or raw_ep.get("public_url") or "").strip().rstrip("/")
            if not u or u in seen_urls:
                continue
            seen_urls.add(u)
            initial_urls.append(u)
            ln = str(raw_ep.get("line") or raw_ep.get("role") or "primary").strip() or "primary"
            tier = _ep_tls_tier({**raw_ep, "line": ln})
            entry: dict[str, Any] = {
                "url": u,
                "key": str(raw_ep.get("key") or raw_ep.get("scoped_key") or "").strip(),
                "role": str(raw_ep.get("role") or ln).strip() or ln,
                "line": ln,
                "tls_tier": tier,
            }
            if raw_ep.get("slot_id"):
                entry["slot_id"] = str(raw_ep["slot_id"])
            eh = str(raw_ep.get("edge_header") or raw_ep.get("edge_header_name") or "").strip()
            ek = str(raw_ep.get("edge_key") or raw_ep.get("gateway_token") or "").strip()
            if eh:
                entry["edge_header"] = eh
                if ek:
                    entry["edge_key"] = ek
            if ln not in self.lines:
                self.lines[ln] = []
                self.line_order.append(ln)
            self.lines[ln].append(entry)

        if initial_urls:
            self.active_url = initial_urls[0]
            self.file_url = initial_urls[0]

        if state_path is not None:
            self.state_path: str | None = os.fspath(state_path)
        elif self.persist_state:
            fp_raw = ("|".join(initial_urls) if initial_urls else "empty") + f"|rhk:{self._renew_key_fp}"
            fp12 = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()[:12]
            self.state_path = os.path.join(_default_state_dir(), f".gpc_state_{fp12}.json")
        else:
            self.state_path = None

        if self.persist_state and self.state_path:
            self._load_state()

    @property
    def endpoints(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for ln in self.line_order:
            for ep in self.lines.get(ln, ()):
                out.append(ep)
        return out

    def _find_endpoint_by_url(self, url: str) -> dict[str, Any] | None:
        norm = str(url or "").strip().rstrip("/")
        if not norm:
            return None
        for ep in self.endpoints:
            if ep["url"].rstrip("/") == norm:
                return ep
        return None

    def _load_state(self) -> None:
        if not self.state_path or not os.path.isfile(self.state_path):
            return
        try:
            with open(self.state_path, "r", encoding="utf-8") as fp:
                st = json.load(fp)
            if not isinstance(st, dict):
                return
            if st.get("renew_key_fp") != self._renew_key_fp:
                return
            cached_epochs = st.get("line_epochs") if isinstance(st.get("line_epochs"), dict) else {}
            cached_lines = st.get("lines") if isinstance(st.get("lines"), dict) else {}
            for ln, eps in cached_lines.items():
                if not isinstance(ln, str) or not isinstance(eps, list) or not eps:
                    continue
                c_ep_num = int(cached_epochs.get(ln, -1)) if ln in cached_epochs else -1
                cur_ep_num = int(self.line_epochs.get(ln, -1))
                if c_ep_num > cur_ep_num and c_ep_num >= 0:
                    valid_eps: list[dict[str, Any]] = []
                    for item in eps:
                        if not isinstance(item, dict):
                            continue
                        u = str(item.get("url") or "").strip().rstrip("/")
                        k = str(item.get("key") or "").strip()
                        if not u:
                            continue
                        tier = "untrusted_relay" if ln == "ssh_backup" else _ep_tls_tier({**item, "line": ln})
                        if tier == "untrusted_relay" and not k.startswith("sshtok_"):
                            continue
                        clean_item: dict[str, Any] = {
                            "url": u,
                            "key": k,
                            "role": str(item.get("role") or ln),
                            "line": ln,
                            "tls_tier": tier,
                        }
                        if item.get("slot_id"):
                            clean_item["slot_id"] = str(item["slot_id"])
                        if item.get("edge_header"):
                            clean_item["edge_header"] = str(item["edge_header"])
                            if item.get("edge_key"):
                                clean_item["edge_key"] = str(item["edge_key"])
                        valid_eps.append(clean_item)
                    if valid_eps:
                        self.lines[ln] = valid_eps
                        if ln not in self.line_order:
                            self.line_order.append(ln)
                        self.line_epochs[ln] = c_ep_num

            all_urls = {e["url"] for e in self.endpoints}
            act = str(st.get("active_url") or "").strip().rstrip("/")
            if act and act in all_urls:
                self.active_url = act
            elif self.active_url not in all_urls and self.endpoints:
                self.active_url = self.endpoints[0]["url"]

            furl = str(st.get("file_url") or "").strip().rstrip("/")
            if furl and furl in all_urls:
                self.file_url = furl
            elif self.file_url not in all_urls and self.endpoints:
                self.file_url = self.endpoints[0]["url"]

            blocked = st.get("http_files_blocked_urls")
            if isinstance(blocked, list):
                self.http_files_blocked_urls.update(
                    str(u).strip().rstrip("/") for u in blocked if str(u).strip().rstrip("/") in all_urls
                )

            sid = st.get("session_id")
            if isinstance(sid, str) and sid.strip():
                self.session_id = sid.strip()
        except Exception:
            pass

    def _save_state(self) -> None:
        if not self.persist_state or not self.state_path:
            return
        try:
            parent = os.path.dirname(os.path.abspath(self.state_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            payload = {
                "renew_key_fp": self._renew_key_fp,
                "lines": self.lines,
                "line_order": self.line_order,
                "active_url": self.active_url,
                "file_url": self.file_url,
                "http_files_blocked_urls": sorted(self.http_files_blocked_urls),
                "line_epochs": self.line_epochs,
                "session_id": self.session_id,
                "saved_at": time.time(),
            }
            raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            tmp_path = f"{self.state_path}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            fd = os.open(tmp_path, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as fp:
                    fp.write(raw)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                return
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, self.state_path)
            try:
                os.chmod(self.state_path, 0o600)
            except OSError:
                pass
        except Exception:
            pass

    def _endpoint_headers(
        self,
        ep: dict[str, Any],
        extra: dict[str, str] | None = None,
        *,
        include_epoch: bool = True,
    ) -> dict[str, str]:
        ep = self._find_endpoint_by_url(str(ep.get("url") or "")) or ep
        h: dict[str, str] = {
            "Authorization": f"Bearer {ep['key']}",
            "User-Agent": self.user_agent,
        }
        aid = _safe_identity_header_value(self.agent_identity)
        if aid:
            h["X-Core-Agent-Identity"] = aid
        edge_hdr = str(ep.get("edge_header") or "").strip()
        edge_key = str(ep.get("edge_key") or "").strip()
        if edge_hdr and edge_key:
            h[edge_hdr] = edge_key
        host = (_urlsplit(ep["url"]).hostname or "").lower()
        if host.endswith(_PINGGY_SUFFIXES):
            h["X-Pinggy-No-Screen"] = "true"
        if host.endswith(_NGROK_SUFFIXES):
            h["ngrok-skip-browser-warning"] = "1"
        if host.endswith(_DEVTUNNEL_SUFFIXES):
            h["X-Tunnel-Skip-AntiPhishing-Page"] = "true"
        if host.endswith(_ZROK_SUFFIXES):
            h["skip_zrok_interstitial"] = "1"
        if include_epoch:
            ep_line = str(ep.get("line") or ep.get("role") or "").strip()
            if ep_line and ep_line in self.line_epochs and int(self.line_epochs[ep_line]) >= 0:
                h["X-Core-Line-Epoch"] = str(int(self.line_epochs[ep_line]))
            if ep_line != "ssh_backup" and _TIER_RANK.get(_ep_tls_tier(ep), 0) > 1:
                if "ssh_backup" in self.line_epochs and int(self.line_epochs["ssh_backup"]) >= 0:
                    h["X-Core-Standby-Epoch"] = str(int(self.line_epochs["ssh_backup"]))
        if extra:
            h.update(extra)
        return h

    def _ordered_endpoints(
        self,
        *,
        prefer_url: str = "",
        exclude_urls: set[str] | None = None,
        failback_first: bool = False,
    ) -> list[dict[str, Any]]:
        snap = self.endpoints
        excl = {str(u).strip().rstrip("/") for u in (exclude_urls or set())}
        filtered = [ep for ep in snap if ep["url"].rstrip("/") not in excl]
        if not filtered:
            return []
        pref = str(prefer_url or "").strip().rstrip("/")
        order: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _add(ep: dict[str, Any] | None) -> None:
            if ep is None:
                return
            u = ep["url"].rstrip("/")
            if u not in seen:
                seen.add(u)
                order.append(ep)

        if failback_first:
            _add(filtered[0])
        if pref:
            _add(next((e for e in filtered if e["url"].rstrip("/") == pref), None))
        for e in filtered:
            _add(e)
        return order

    def check_sandbox_network(self, timeout_s: float | None = None) -> bool:
        """Proxy-aware HTTP probe resisting transparent-proxy false positives (407/synthetic 403/502)."""
        t_out = float(self.network_probe_timeout_s if timeout_s is None else timeout_s)

        for ep in self.endpoints:
            u = str(ep.get("url") or "").strip().rstrip("/")
            if not u or "<" in u:
                continue
            req = urllib.request.Request(
                f"{u}/health",
                headers=self._endpoint_headers(ep, include_epoch=False),
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=t_out) as resp:
                    resp.read(1)
                    return True
            except urllib.error.HTTPError as he:
                if he.code == 407:
                    continue
                if he.code in (403, 502):
                    if _has_remote_edge_headers(he.headers):
                        return True
                    continue
                if he.code in (401, 404, 405, 429):
                    return True
                if _has_remote_edge_headers(he.headers):
                    return True
                continue
            except (urllib.error.URLError, OSError, TimeoutError):
                continue

        for pub_url in ("https://one.one.one.one", "https://dns.google", "https://www.gstatic.com/generate_204"):
            req = urllib.request.Request(pub_url, headers={"User-Agent": self.user_agent}, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=t_out) as resp:
                    st = getattr(resp, "status", 200)
                    resp.read(1)
                    if 200 <= int(st) < 400:
                        return True
            except (urllib.error.HTTPError, urllib.error.URLError, OSError, TimeoutError):
                continue

        if self.lang == "en":
            print(
                "SANDBOX_NETWORK_OFFLINE: Cloud sandbox outbound network is disabled. "
                "Please open Gemini on the web in a desktop browser (NOT the mobile app), "
                "enable network access in web Task Settings, then retry."
            )
        else:
            print(
                "SANDBOX_NETWORK_OFFLINE：当前云端沙盒未开启联网权限。"
                "请使用电脑浏览器打开网页版 Gemini（不要在手机 App 内操作），"
                "在网页端的「任务设置」中开启沙盒联网权限后重试。"
            )
        raise RuntimeError("SANDBOX_NETWORK_OFFLINE")

    def apply_inband_renew(self, headers: Any, current_url: str, *, update_active: bool = True) -> bool:
        """Apply HMAC-verified, trust-lattice-checked in-band endpoint renewal to line buckets."""
        raw_hdr = _get_header(headers, "X-Core-Line-Renew").strip()
        if not raw_hdr:
            return False
        try:
            cur = str(current_url or "").strip().rstrip("/")
            src_ep = self._find_endpoint_by_url(cur)
            if src_ep is None:
                return False
            src_line = str(src_ep.get("line") or src_ep.get("role") or "").strip()
            src_tier = _ep_tls_tier(src_ep)
            src_rank = _TIER_RANK.get(src_tier, 0)

            if not self.renew_verify_key:
                return False
            actual_sig = _get_header(headers, "X-Core-Line-Renew-Sig").strip().lower()
            expected_sig = hmac.new(
                self.renew_verify_key.encode("utf-8"),
                b"gpc-renew-v1:" + raw_hdr.encode("ascii"),
                hashlib.sha256,
            ).hexdigest()
            if (not actual_sig) or (not hmac.compare_digest(actual_sig, expected_sig)):
                return False

            pad = "=" * (-len(raw_hdr) % 4)
            data = json.loads(base64.urlsafe_b64decode((raw_hdr + pad).encode("ascii")).decode("utf-8"))
            if not isinstance(data, dict):
                return False
            line = str(data.get("line") or "").strip()
            epoch = int(data.get("line_epoch", -1))
            new_eps = data.get("endpoints") or []
            if not line or not isinstance(new_eps, list) or not new_eps:
                return False
            if epoch <= self.line_epochs.get(line, -1):
                return False

            raw_target_tier = str(data.get("tls_tier") or "").strip()
            if line == "ssh_backup":
                if raw_target_tier and raw_target_tier != "untrusted_relay":
                    return False
                target_tier = "untrusted_relay"
            else:
                target_tier = raw_target_tier or src_tier

            target_rank = _TIER_RANK.get(target_tier, 0)
            if target_rank <= 0 or target_rank > src_rank:
                return False

            same_line = bool(src_line and line == src_line)
            downward_standby = bool(
                (not same_line) and line == "ssh_backup" and target_tier == "untrusted_relay" and src_rank > 1
            )
            if not (same_line or downward_standby):
                return False

            existing_same = list(self.lines.get(line, ()))
            existing_same_urls = {e["url"].rstrip("/") for e in existing_same}
            had_primary_role = any(e.get("role") == "primary" for e in existing_same)
            preserved_eh = next((str(e.get("edge_header")) for e in existing_same if e.get("edge_header")), "")
            preserved_ek = next((str(e.get("edge_key")) for e in existing_same if e.get("edge_key")), "")

            repl: list[dict[str, Any]] = []
            for idx_i, item in enumerate(new_eps):
                if not isinstance(item, dict):
                    continue
                u = str(item.get("url") or "").strip().rstrip("/")
                k = str(item.get("key") or "").strip()
                if not u:
                    continue
                if target_tier == "untrusted_relay" and not k.startswith("sshtok_"):
                    return False
                entry: dict[str, Any] = {
                    "url": u,
                    "key": k,
                    "role": ("primary" if (had_primary_role and idx_i == 0) else line),
                    "line": line,
                    "tls_tier": target_tier,
                }
                if item.get("slot_id"):
                    entry["slot_id"] = str(item["slot_id"])
                if same_line and preserved_eh:
                    entry["edge_header"] = preserved_eh
                    if preserved_ek:
                        entry["edge_key"] = preserved_ek
                repl.append(entry)
            if not repl:
                return False

            self.line_epochs[line] = epoch
            self.lines[line] = repl
            if line not in self.line_order:
                self.line_order.append(line)

            first_url = repl[0]["url"]
            repl_urls = {e["url"] for e in repl}
            all_urls = {e["url"] for e in self.endpoints}
            self.http_files_blocked_urls.intersection_update(all_urls)

            moved_active = False
            if same_line and update_active:
                self.active_url = first_url
                moved_active = True
                if self.file_url in existing_same_urls or self.file_url not in all_urls:
                    self.file_url = first_url
            else:
                if self.active_url in existing_same_urls and self.active_url not in repl_urls:
                    self.active_url = first_url
                elif self.active_url not in all_urls:
                    self.active_url = first_url
                if same_line or (self.file_url in existing_same_urls and self.file_url not in repl_urls) or (self.file_url not in all_urls):
                    self.file_url = first_url

            self._last_renew_moved_active = moved_active
            self._save_state()
            return True
        except Exception:
            return False

    # Alias for direct internal/test callers
    _apply_inband_renew = apply_inband_renew

    def _post_mcp(
        self,
        ep: dict[str, Any],
        payload: dict[str, Any],
        *,
        timeout: float | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        self._last_renew_applied = False
        self._last_renew_moved_active = False
        extra: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if idempotency_key:
            extra["X-Idempotency-Key"] = str(idempotency_key)
        headers = self._endpoint_headers(ep, extra)
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(
            f"{ep['url']}/mcp",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        t_out = float(self.mcp_timeout_s if timeout is None else timeout)
        with urllib.request.urlopen(req, timeout=t_out) as resp:
            ct = _get_header(resp.headers, "Content-Type").lower()
            if "text/html" in ct:
                raise RuntimeError(f"relay_interstitial_html:{ep['url']}")
            self._last_renew_applied = bool(self.apply_inband_renew(resp.headers, ep["url"]))
            sid = _get_header(resp.headers, "Mcp-Session-Id").strip()
            if sid and sid != self.session_id:
                self.session_id = sid
                self._save_state()
            if "text/event-stream" in ct:
                return _read_sse_stream_jsonrpc(resp, expected_id=payload.get("id"))
            raw = resp.read().decode("utf-8", "replace")
            if "application/json" not in ct and raw.lstrip().startswith("<"):
                raise RuntimeError(f"relay_interstitial_html:{ep['url']}")
            return json.loads(raw) if raw.strip() else {}

    def _ambiguous_http_msg(self, code: int, idem_key: str) -> str:
        if self.lang == "en":
            return (
                f"ambiguous_side_effect_http_{code}: request may have reached PC; "
                f"inspect state via Observe/Info/FileRead before retrying (idem={idem_key})"
            )
        return (
            f"ambiguous_side_effect_http_{code}：请求可能已达本机，"
            f"请先用 Observe/Info/FileRead 核查状态后再决定是否重试 (idem={idem_key})"
        )

    def _ambiguous_exc_msg(self, exc: BaseException, idem_key: str) -> str:
        if self.lang == "en":
            return (
                f"ambiguous_side_effect_error:{type(exc).__name__}:{exc} — "
                f"request may have reached PC; inspect state via Observe/Info/FileRead before retrying (idem={idem_key})"
            )
        return (
            f"ambiguous_side_effect_error:{type(exc).__name__}:{exc} — "
            f"请求可能已达本机，请先用 Observe/Info/FileRead 核查状态后再决定是否重试 (idem={idem_key})"
        )

    def _set_active_after_success(self, ep_tried: dict[str, Any]) -> None:
        if not self._last_renew_moved_active:
            u = ep_tried["url"].rstrip("/")
            if self._find_endpoint_by_url(u) is None:
                return
            if u != self.active_url:
                self.active_url = u
                self._save_state()

    def mcp_call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        req_id: Any = 1,
        timeout: float | None = None,
        idempotency_key: str | None = None,
        *,
        max_endpoints: int | None = None,
    ) -> dict[str, Any]:
        base_timeout = float(self.mcp_timeout_s if timeout is None else timeout)
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        arg_ts = ((params or {}).get("arguments") or {}).get("timeout_s") if isinstance(params, dict) else None
        req_timeout = (
            max(base_timeout, max(0.0, min(600.0, float(arg_ts))) + 12.0)
            if (isinstance(arg_ts, (int, float)) and not isinstance(arg_ts, bool))
            else base_timeout
        )
        if req_id is not None:
            payload["id"] = req_id

        is_idem = _is_idempotent_mcp_call(method, params)
        idem_key = str(idempotency_key).strip() if idempotency_key else uuid.uuid4().hex
        all_eps = self.endpoints
        primary_url = all_eps[0]["url"] if all_eps else ""
        now_m = time.monotonic()
        trying_failback = (
            is_idem
            and bool(primary_url)
            and bool(self.active_url)
            and self.active_url != primary_url
            and len(all_eps) > 1
            and (now_m - self._last_failback_try) >= self.failback_interval_s
        )
        if trying_failback:
            self._last_failback_try = now_m

        candidates = self._ordered_endpoints(prefer_url=self.active_url, failback_first=trying_failback)
        if max_endpoints is not None and max_endpoints > 0:
            candidates = candidates[:max_endpoints]

        tried_urls: set[str] = set()
        last_err: BaseException | None = None

        for pos, ep_tried in enumerate(candidates):
            ep_url = ep_tried["url"].rstrip("/")
            if ep_url in tried_urls:
                continue
            tried_urls.add(ep_url)
            session_reinit_tried = False
            has_more = any(c["url"].rstrip("/") not in tried_urls for c in candidates[pos + 1 :])
            is_failback_probe = trying_failback and pos == 0 and ep_url == primary_url

            try:
                res = self._post_mcp(
                    ep_tried,
                    payload,
                    timeout=self.failback_probe_timeout_s if is_failback_probe else req_timeout,
                    idempotency_key=idem_key,
                )
                self._set_active_after_success(ep_tried)
                return res
            except urllib.error.HTTPError as he:
                err_body = _read_http_error_body(he)
                if (not session_reinit_tried) and _is_mcp_session_expired_error(he, err_body, method):
                    session_reinit_tried = True
                    self.session_id = None
                    renew_moved = False
                    try:
                        self._post_mcp(
                            ep_tried,
                            {
                                "jsonrpc": "2.0",
                                "id": f"reinit_{uuid.uuid4().hex[:8]}",
                                "method": "initialize",
                                "params": {
                                    "protocolVersion": "2025-03-26",
                                    "capabilities": {},
                                    "clientInfo": {
                                        "name": self.agent_identity or "gemini-agent-sandbox",
                                        "version": CLIENT_SDK_VERSION,
                                    },
                                },
                            },
                            timeout=req_timeout,
                        )
                        renew_moved = renew_moved or self._last_renew_moved_active
                        cur_ep = (
                            (self._find_endpoint_by_url(self.active_url) if renew_moved else None)
                            or self._find_endpoint_by_url(ep_url)
                            or ep_tried
                        )
                        try:
                            self._post_mcp(
                                cur_ep,
                                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                                timeout=min(10.0, req_timeout),
                            )
                            renew_moved = renew_moved or self._last_renew_moved_active
                        except Exception:
                            pass
                    except urllib.error.HTTPError as init_he:
                        init_body = _read_http_error_body(init_he)
                        if has_more and (
                            _is_tunnel_or_edge_http_error(init_he)
                            or _is_endpoint_auth_error(init_he)
                            or _is_safe_pre_origin_http_error(init_he, init_body)
                        ):
                            last_err = init_he
                            self.session_id = None
                            continue
                        raise
                    except Exception as init_exc:
                        if has_more:
                            last_err = init_exc
                            self.session_id = None
                            continue
                        raise

                    cur_ep = (
                        (self._find_endpoint_by_url(self.active_url) if renew_moved else None)
                        or self._find_endpoint_by_url(ep_url)
                        or ep_tried
                    )
                    try:
                        res = self._post_mcp(cur_ep, payload, timeout=req_timeout, idempotency_key=idem_key)
                        renew_moved = renew_moved or self._last_renew_moved_active
                        if not renew_moved:
                            self._set_active_after_success(cur_ep)
                        return res
                    except urllib.error.HTTPError as rep_he:
                        rep_body = _read_http_error_body(rep_he)
                        if is_idem:
                            if (_is_tunnel_or_edge_http_error(rep_he) or _is_endpoint_auth_error(rep_he)) and has_more:
                                last_err = rep_he
                                self.session_id = None
                                continue
                            raise
                        if _is_safe_pre_origin_http_error(rep_he, rep_body):
                            if has_more:
                                last_err = rep_he
                                self.session_id = None
                                continue
                            raise
                        if rep_he.code in (502, 504, 520, 524):
                            raise RuntimeError(self._ambiguous_http_msg(rep_he.code, idem_key)) from rep_he
                        raise
                    except Exception as rep_exc:
                        if is_idem:
                            if has_more:
                                last_err = rep_exc
                                self.session_id = None
                                continue
                            raise
                        if _is_safe_pre_origin_exc(rep_exc):
                            if has_more:
                                last_err = rep_exc
                                self.session_id = None
                                continue
                            raise
                        raise RuntimeError(self._ambiguous_exc_msg(rep_exc, idem_key)) from rep_exc

                if is_failback_probe and has_more:
                    last_err = he
                    continue
                if is_idem:
                    if (_is_tunnel_or_edge_http_error(he) or _is_endpoint_auth_error(he)) and has_more:
                        last_err = he
                        self.session_id = None
                        continue
                    raise
                if _is_safe_pre_origin_http_error(he, err_body):
                    if has_more:
                        last_err = he
                        self.session_id = None
                        continue
                    raise
                if he.code in (502, 504, 520, 524):
                    raise RuntimeError(self._ambiguous_http_msg(he.code, idem_key)) from he
                raise
            except Exception as exc:
                if is_idem:
                    last_err = exc
                    if not is_failback_probe:
                        self.session_id = None
                    if has_more:
                        continue
                    raise
                if _is_safe_pre_origin_exc(exc):
                    if has_more:
                        last_err = exc
                        self.session_id = None
                        continue
                    raise
                raise RuntimeError(self._ambiguous_exc_msg(exc, idem_key)) from exc

        if last_err is not None:
            raise last_err
        raise RuntimeError("all_ingress_endpoints_unreachable")

    def _mcp_filetransfer_call(
        self,
        arguments: dict[str, Any],
        *,
        timeout: float | None = None,
        max_endpoints: int | None = None,
    ) -> dict[str, Any]:
        eff_timeout = max(60.0, float(self.mcp_timeout_s)) if timeout is None else float(timeout)
        res = self.mcp_call(
            "tools/call",
            {"name": "FileTransfer", "arguments": arguments},
            req_id=int(time.time() * 1000) % 1000000,
            timeout=eff_timeout,
            max_endpoints=max_endpoints,
        )
        if "error" in res:
            raise RuntimeError(f"mcp_filetransfer_rpc_error:{res['error']}")
        content = (res.get("result") or {}).get("content") or []
        raw_txt = content[0].get("text", "{}") if content else "{}"
        data = json.loads(raw_txt) if raw_txt else {}
        if not isinstance(data, dict):
            raise RuntimeError("mcp_filetransfer_invalid_response")
        return data

    def _mcp_upload_file(
        self,
        local_path: str,
        remote_path: str,
        *,
        chunk_mb: float = 2.0,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        total_size = os.path.getsize(local_path)
        file_sha = _local_sha256(local_path)
        chunk_bytes = max(65536, min(2 * 1024 * 1024, int(float(chunk_mb) * 1024 * 1024)))
        init_data = self._mcp_filetransfer_call(
            {
                "op": "upload_init",
                "path": remote_path,
                "total_size": total_size,
                "sha256": file_sha,
                "overwrite": bool(overwrite),
            }
        )
        if not init_data.get("ok"):
            raise RuntimeError(f"mcp_upload_init_failed:{init_data.get('error')}")
        uid = init_data["upload_id"]
        max_ck = min(chunk_bytes, int(init_data.get("max_chunk_bytes") or chunk_bytes))
        offset = 0
        try:
            with open(local_path, "rb") as fp:
                while True:
                    fp.seek(offset)
                    chunk = fp.read(max_ck)
                    if not chunk:
                        break
                    chunk_args = {
                        "op": "upload_chunk",
                        "upload_id": uid,
                        "offset": offset,
                        "data_b64": base64.b64encode(chunk).decode("ascii"),
                    }
                    if max_ck > 512 * 1024:
                        # Single-channel fast probe (30s) before halving — avoids 60s x 3 stall on oversized chunks
                        try:
                            ck_res = self._mcp_filetransfer_call(chunk_args, timeout=30.0, max_endpoints=1)
                        except Exception as ck_exc:
                            if _is_timeout_exc(ck_exc):
                                max_ck = max(512 * 1024, max_ck // 2)
                                fp.seek(offset)
                                continue
                            # Non-timeout transport fault on primary channel: fall back across all endpoints
                            ck_res = self._mcp_filetransfer_call(chunk_args)
                    else:
                        ck_res = self._mcp_filetransfer_call(chunk_args)

                    if not ck_res.get("ok"):
                        raise RuntimeError(f"mcp_upload_chunk_failed:{ck_res.get('error')}")
                    offset = max(offset + len(chunk), int(ck_res.get("received_bytes") or 0))
            done_data = self._mcp_filetransfer_call(
                {
                    "op": "upload_complete",
                    "upload_id": uid,
                    "sha256": file_sha,
                }
            )
            if not done_data.get("ok"):
                raise RuntimeError(f"mcp_upload_complete_failed:{done_data.get('error')}")
            done_data["transport"] = "mcp_filetransfer"
            return done_data
        except Exception:
            try:
                self._mcp_filetransfer_call({"op": "upload_abort", "upload_id": uid})
            except Exception:
                pass
            raise

    def _mcp_download_file(self, remote_path: str, local_path: str, *, resume: bool = True) -> dict[str, Any]:
        for retry_full in (False, True):
            existing = os.path.getsize(local_path) if (resume and not retry_full and os.path.isfile(local_path)) else 0
            offset = existing
            first_chunk = True
            expected_sha = ""
            need_full_retry = False
            parent_d = os.path.dirname(os.path.abspath(local_path))
            if parent_d:
                os.makedirs(parent_d, exist_ok=True)
            while True:
                res = self._mcp_filetransfer_call(
                    {
                        "op": "download_chunk",
                        "path": remote_path,
                        "offset": offset,
                        "max_bytes": 2 * 1024 * 1024,
                    }
                )
                if not res.get("ok"):
                    if res.get("error") == "offset_out_of_range" and existing > 0 and not retry_full:
                        need_full_retry = True
                        break
                    raise RuntimeError(f"mcp_download_failed:{res.get('error')}")
                expected_sha = str(res.get("sha256") or expected_sha).strip().lower()
                total_size = int(res.get("total_size") or 0)
                size_bytes = int(res.get("size_bytes") or 0)
                eof = bool(res.get("eof"))
                if first_chunk and existing > 0 and existing == total_size and size_bytes == 0 and eof:
                    actual_sha = _local_sha256(local_path)
                    if not expected_sha or actual_sha == expected_sha:
                        return {
                            "ok": True,
                            "path": local_path,
                            "size_bytes": existing,
                            "sha256": actual_sha,
                            "already_complete": True,
                            "transport": "mcp_filetransfer",
                        }
                    need_full_retry = True
                    break
                raw_b = base64.b64decode(res.get("data_b64") or "")
                if not raw_b and not eof:
                    raise RuntimeError("mcp_download_stalled")
                mode = "ab" if (not first_chunk or existing > 0) else "wb"
                with open(local_path, mode) as fp:
                    fp.write(raw_b)
                first_chunk = False
                offset += len(raw_b)
                if eof:
                    break
            if need_full_retry:
                continue
            actual_sha = _local_sha256(local_path)
            if expected_sha and actual_sha != expected_sha:
                if existing > 0 and not retry_full:
                    continue
                raise RuntimeError(f"download_sha256_mismatch:{actual_sha}!={expected_sha}")
            return {
                "ok": True,
                "path": local_path,
                "size_bytes": os.path.getsize(local_path),
                "sha256": actual_sha,
                "transport": "mcp_filetransfer",
            }
        raise RuntimeError("mcp_download_failed")

    def _abort_http_upload(self, ep: dict[str, Any], uid: str | None) -> None:
        if not uid:
            return
        try:
            del_req = urllib.request.Request(
                f"{ep['url']}/files/upload/{uid}",
                headers=self._endpoint_headers(ep, include_epoch=False),
                method="DELETE",
            )
            with urllib.request.urlopen(del_req, timeout=10) as r_del:
                r_del.read()
        except Exception:
            pass

    def _mark_http_files_waf_blocked(self, url: str) -> None:
        norm = str(url or "").strip().rstrip("/")
        if norm and norm not in self.http_files_blocked_urls:
            self.http_files_blocked_urls.add(norm)
            self._save_state()

    def upload_file(
        self,
        local_path: str,
        remote_path: str,
        chunk_mb: float | None = None,
        overwrite: bool = False,
        via: str = "auto",
    ) -> dict[str, Any]:
        via_mode = str(via or "auto").strip().lower()
        eff_chunk_mb = float(self.upload_chunk_mb if chunk_mb is None else chunk_mb)
        if not os.path.isfile(local_path):
            raise FileNotFoundError(local_path)
        if via_mode == "mcp":
            return self._mcp_upload_file(local_path, remote_path, chunk_mb=min(2.0, eff_chunk_mb), overwrite=overwrite)

        total_size = os.path.getsize(local_path)
        file_sha = _local_sha256(local_path)
        chunk_bytes = max(65536, min(64 * 1024 * 1024, int(eff_chunk_mb * 1024 * 1024)))
        candidates = self._ordered_endpoints(prefer_url=self.file_url, exclude_urls=self.http_files_blocked_urls)
        tried_urls: set[str] = set()
        last_err: BaseException | None = None
        saw_non_auth_edge_err = any(
            ep["url"].rstrip("/") in self.http_files_blocked_urls for ep in self.endpoints
        )

        for ep in candidates:
            ep_url = ep["url"].rstrip("/")
            if ep_url in tried_urls:
                continue
            tried_urls.add(ep_url)
            uid: str | None = None
            renewed_any = False
            try:
                init_req = urllib.request.Request(
                    f"{ep_url}/files/upload/init",
                    data=json.dumps(
                        {"path": remote_path, "total_size": total_size, "sha256": file_sha, "overwrite": bool(overwrite)}
                    ).encode("utf-8"),
                    headers=self._endpoint_headers(ep, {"Content-Type": "application/json"}),
                    method="POST",
                )
                with urllib.request.urlopen(init_req, timeout=30) as r_init:
                    if "text/html" in _get_header(r_init.headers, "Content-Type").lower():
                        raise RuntimeError(f"relay_interstitial_html:{ep_url}")
                    if self.apply_inband_renew(r_init.headers, ep_url, update_active=False):
                        renewed_any = True
                    init_data = json.loads(r_init.read().decode("utf-8", "replace"))
                if not isinstance(init_data, dict) or not init_data.get("ok") or not init_data.get("upload_id"):
                    raise ValueError(f"upload_init_rejected:{init_data}")
                uid = str(init_data["upload_id"])
                max_ck = max(65536, min(chunk_bytes, int(init_data.get("max_chunk_bytes") or chunk_bytes)))
                offset = 0
                with open(local_path, "rb") as fp:
                    while True:
                        chunk = fp.read(max_ck)
                        if not chunk:
                            break
                        for ck_try in range(3):
                            try:
                                c_req = urllib.request.Request(
                                    f"{ep_url}/files/upload/{uid}/chunk?offset={offset}",
                                    data=chunk,
                                    headers=self._endpoint_headers(ep, {"Content-Type": "application/octet-stream"}),
                                    method="PUT",
                                )
                                with urllib.request.urlopen(c_req, timeout=self.download_timeout_s) as r_ck:
                                    if "text/html" in _get_header(r_ck.headers, "Content-Type").lower():
                                        raise RuntimeError(f"relay_interstitial_html:{ep_url}")
                                    if self.apply_inband_renew(r_ck.headers, ep_url, update_active=False):
                                        renewed_any = True
                                    r_ck.read()
                                break
                            except urllib.error.HTTPError as ck_he:
                                is_waf_403 = _is_edge_waf_403_http(ck_he)
                                if is_waf_403:
                                    self._mark_http_files_waf_blocked(ep_url)
                                if ck_try < 2 and _is_tunnel_or_edge_http_error(ck_he) and not is_waf_403:
                                    time.sleep(0.4 * (ck_try + 1))
                                    continue
                                raise
                            except (FileNotFoundError, PermissionError, IsADirectoryError):
                                raise
                            except (
                                TimeoutError,
                                socket.timeout,
                                urllib.error.URLError,
                                ConnectionError,
                                http.client.IncompleteRead,
                                http.client.RemoteDisconnected,
                                OSError,
                            ):
                                if ck_try < 2:
                                    time.sleep(0.4 * (ck_try + 1))
                                    continue
                                raise
                        offset += len(chunk)
                comp_req = urllib.request.Request(
                    f"{ep_url}/files/upload/{uid}/complete",
                    data=json.dumps({"sha256": file_sha}).encode("utf-8"),
                    headers=self._endpoint_headers(ep, {"Content-Type": "application/json"}),
                    method="POST",
                )
                with urllib.request.urlopen(comp_req, timeout=self.download_timeout_s) as r_done:
                    if "text/html" in _get_header(r_done.headers, "Content-Type").lower():
                        raise RuntimeError(f"relay_interstitial_html:{ep_url}")
                    if self.apply_inband_renew(r_done.headers, ep_url, update_active=False):
                        renewed_any = True
                    done_data = json.loads(r_done.read().decode("utf-8", "replace"))
                if not isinstance(done_data, dict) or not done_data.get("ok"):
                    raise ValueError(f"upload_complete_rejected:{done_data}")
                if not renewed_any and ep_url != self.file_url and self._find_endpoint_by_url(ep_url) is not None:
                    self.file_url = ep_url
                    self._save_state()
                done_data["transport"] = "http_files"
                return done_data
            except json.JSONDecodeError as exc:
                self._abort_http_upload(ep, uid)
                saw_non_auth_edge_err = True
                last_err = exc
                continue
            except (FileNotFoundError, PermissionError, IsADirectoryError, ValueError):
                self._abort_http_upload(ep, uid)
                raise
            except urllib.error.HTTPError as he:
                self._abort_http_upload(ep, uid)
                if _is_edge_waf_403_http(he):
                    self._mark_http_files_waf_blocked(ep_url)
                if _is_tunnel_or_edge_http_error(he):
                    saw_non_auth_edge_err = True
                    last_err = he
                    continue
                if _is_endpoint_auth_error(he):
                    last_err = he
                    continue
                raise
            except Exception as exc:
                self._abort_http_upload(ep, uid)
                saw_non_auth_edge_err = True
                last_err = exc
                continue

        if via_mode == "auto" and saw_non_auth_edge_err:
            return self._mcp_upload_file(local_path, remote_path, chunk_mb=min(2.0, eff_chunk_mb), overwrite=overwrite)
        if last_err is not None:
            raise last_err
        raise RuntimeError("upload_failed_all_endpoints")

    def download_file(
        self,
        remote_path: str,
        local_path: str,
        resume: bool = True,
        via: str = "auto",
    ) -> dict[str, Any]:
        via_mode = str(via or "auto").strip().lower()
        if via_mode == "mcp":
            return self._mcp_download_file(remote_path, local_path, resume=resume)

        candidates = self._ordered_endpoints(prefer_url=self.file_url, exclude_urls=self.http_files_blocked_urls)
        tried_urls: set[str] = set()
        last_err: BaseException | None = None
        saw_non_auth_edge_err = any(
            ep["url"].rstrip("/") in self.http_files_blocked_urls for ep in self.endpoints
        )

        for ep in candidates:
            ep_url = ep["url"].rstrip("/")
            if ep_url in tried_urls:
                continue
            tried_urls.add(ep_url)
            existing = os.path.getsize(local_path) if (resume and os.path.isfile(local_path)) else 0
            attempt_resume = existing > 0
            force_full = False
            renewed_any = False
            for attempt in range(2):
                use_range = attempt_resume and not force_full
                try:
                    extra = {"Range": f"bytes={existing}-"} if use_range else {}
                    req = urllib.request.Request(
                        f"{ep_url}/files/download?path={_urlquote(remote_path, safe='')}",
                        headers=self._endpoint_headers(ep, extra),
                        method="GET",
                    )
                    with urllib.request.urlopen(req, timeout=self.download_timeout_s) as resp:
                        ct = _get_header(resp.headers, "Content-Type").lower()
                        if "text/html" in ct:
                            raise RuntimeError(f"relay_interstitial_html:{ep_url}")
                        if self.apply_inband_renew(resp.headers, ep_url, update_active=False):
                            renewed_any = True
                        status = getattr(resp, "status", 200)
                        expected_sha = _get_header(resp.headers, "X-File-SHA256").strip().lower()
                        cl_raw = _get_header(resp.headers, "Content-Length").strip()
                        expected_len = int(cl_raw) if cl_raw.isdigit() else None
                        mode = "ab" if (status == 206 and use_range) else "wb"
                        parent_d = os.path.dirname(os.path.abspath(local_path))
                        if parent_d:
                            os.makedirs(parent_d, exist_ok=True)
                        got_bytes = 0
                        with open(local_path, mode) as fp:
                            while True:
                                buf = resp.read(65536)
                                if not buf:
                                    break
                                fp.write(buf)
                                got_bytes += len(buf)
                        if expected_len is not None and got_bytes < expected_len:
                            raise http.client.IncompleteRead(b"", expected_len - got_bytes)
                    actual_sha = _local_sha256(local_path)
                    if expected_sha and actual_sha != expected_sha:
                        raise RuntimeError(f"download_sha256_mismatch:{actual_sha}!={expected_sha}")
                    if not renewed_any and ep_url != self.file_url and self._find_endpoint_by_url(ep_url) is not None:
                        self.file_url = ep_url
                        self._save_state()
                    return {
                        "ok": True,
                        "path": local_path,
                        "size_bytes": os.path.getsize(local_path),
                        "sha256": actual_sha,
                        "transport": "http_files",
                    }
                except urllib.error.HTTPError as he:
                    if he.code == 416 and use_range and attempt == 0:
                        cr = _get_header(he.headers, "Content-Range")
                        total = None
                        if "/" in cr:
                            tail = cr.rsplit("/", 1)[1].strip()
                            if tail.isdigit():
                                total = int(tail)
                        expected_sha = _get_header(he.headers, "X-File-SHA256").strip().lower()
                        if total is not None and total == existing:
                            actual_sha = _local_sha256(local_path)
                            if not expected_sha or actual_sha == expected_sha:
                                if not renewed_any and ep_url != self.file_url and self._find_endpoint_by_url(ep_url) is not None:
                                    self.file_url = ep_url
                                    self._save_state()
                                return {
                                    "ok": True,
                                    "path": local_path,
                                    "size_bytes": existing,
                                    "sha256": actual_sha,
                                    "already_complete": True,
                                    "transport": "http_files",
                                }
                        attempt_resume = False
                        force_full = True
                        continue
                    if _is_edge_waf_403_http(he):
                        self._mark_http_files_waf_blocked(ep_url)
                    if _is_tunnel_or_edge_http_error(he):
                        saw_non_auth_edge_err = True
                        last_err = he
                        break
                    if _is_endpoint_auth_error(he):
                        last_err = he
                        break
                    raise
                except (FileNotFoundError, PermissionError, IsADirectoryError):
                    raise
                except Exception as exc:
                    if use_range and attempt == 0 and str(exc).startswith("download_sha256_mismatch:"):
                        attempt_resume = False
                        force_full = True
                        last_err = exc
                        continue
                    new_size = os.path.getsize(local_path) if os.path.isfile(local_path) else 0
                    if resume and attempt == 0 and new_size > existing and "relay_interstitial_html" not in str(exc):
                        existing = new_size
                        attempt_resume = True
                        force_full = False
                        last_err = exc
                        continue
                    saw_non_auth_edge_err = True
                    last_err = exc
                    break

        if via_mode == "auto" and saw_non_auth_edge_err:
            return self._mcp_download_file(remote_path, local_path, resume=resume)
        if last_err is not None:
            raise last_err
        raise RuntimeError("download_failed_all_endpoints")

    @staticmethod
    def format_tool_signatures(tools_resp: Any) -> list[str]:
        """Format MCP tools/list response into compact `Name(p1, p2)` signatures."""
        if isinstance(tools_resp, dict):
            tools = (tools_resp.get("result") or {}).get("tools") or tools_resp.get("tools") or []
        elif isinstance(tools_resp, list):
            tools = tools_resp
        else:
            tools = []
        sigs: list[str] = []
        for t in tools:
            if not isinstance(t, dict):
                continue
            name = str(t.get("name") or "").strip()
            if not name:
                continue
            schema = t.get("inputSchema") or t.get("input_schema") or {}
            props = schema.get("properties") if isinstance(schema, dict) else {}
            req_list = schema.get("required") if isinstance(schema, dict) else []
            req_set = set(req_list) if isinstance(req_list, list) else set()
            if isinstance(props, dict) and props:
                ordered_keys = [k for k in props.keys() if k in req_set] + [k for k in props.keys() if k not in req_set]
                sigs.append(f"{name}({', '.join(str(k) for k in ordered_keys)})")
            else:
                sigs.append(f"{name}()")
        return sigs

    def bootstrap_connect(self) -> dict[str, Any]:
        """Run full Step-0/Step-1 handshake: network probe -> initialize -> initialized -> tools/list -> Info."""
        self.check_sandbox_network()
        init_res = self.mcp_call(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {
                    "name": self.agent_identity or "gemini-agent-sandbox",
                    "version": CLIENT_SDK_VERSION,
                },
            },
            req_id=1,
        )
        try:
            self.mcp_call(
                "notifications/initialized",
                {},
                req_id=None,
                timeout=min(10.0, self.mcp_timeout_s),
            )
        except Exception:
            pass
        tools_res = self.mcp_call("tools/list", {}, req_id=2)
        sigs = self.format_tool_signatures(tools_res)
        info_res = self.mcp_call("tools/call", {"name": "Info", "arguments": {}}, req_id=3)
        print("INIT:", init_res)
        print("TOOLS:", sigs)
        print("INFO:", info_res)
        return {"init": init_res, "tools": sigs, "info": info_res}
