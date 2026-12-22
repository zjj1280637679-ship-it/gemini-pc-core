"""Loopback-only Control Plane & Three-Pillar Coordinator (127.0.0.1:18095).

Enforces:
- Strictly bound to 127.0.0.1 with 6-way R_loopback anti-DNS-Rebinding guard.
- Dynamic optional loading of channel lines (4-Case physical deletion survival!).
- Honest stage aggregation: channels=OK ONLY when >=1 line is READY_VERIFIED.
- Zero external dependencies; zero secrets persisted or leaked in diagnostics.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import importlib
import json
import locale
import os
import re
import secrets
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from core.api_hub import ApiHub
from core.config_redact import (
    LONG_SECRET_TOKEN_PREFIXES,
    SECRET_TOKEN_PREFIXES,
    atomic_write_text,
    redact_object,
    redact_text_by_value,
    scan_text_for_secrets,
)
from core.decision_kernel import ChannelHealthState, EpochVector
from core.framing import (
    check_loopback_zero_trust,
    read_bounded_body,
    send_bytes_framed,
    send_json_framed,
)
from core.tuning import RuntimeTuningStore
from handshake.bus import HandshakeBus, LocalTransportDescriptor
from ingress.guidance import build_line_guidance, compute_line_scores
from ingress.proxy_listener import IsolatedProxyListener, LineTrustProfile
from ingress.readiness import ActiveReadinessProber
from station.builtin_win_control import BuiltinWindowsMcpServer
from station.gemini_pc_adapter import (
    GeminiPcStationAdapter,
    build_gemini_agent_invitation,
    build_gemini_agent_sandbox_prompt,
    build_gemini_agent_skill_doc,
    get_client_sdk_bytes_and_sha256,
)

ROOT_DIR = Path(__file__).resolve().parent
UI_DIR = ROOT_DIR / "ui"
ASSETS_DIR = ROOT_DIR / "assets"


def detect_system_default_lang() -> tuple[str, str]:
    """Detect OS display language with zero third-party dependencies.

    Returns `(lang, raw_locale)` where `lang` is `"zh"` or `"en"`.
    On Windows, inspects `kernel32.GetUserDefaultUILanguage()` (Primary LANGID 0x04 -> `"zh"`, else `"en"`).
    """
    if os.name == "nt":
        try:
            k32 = ctypes.windll.kernel32
            lang_id = int(k32.GetUserDefaultUILanguage())
            raw_loc = f"0x{lang_id:04x}"
            try:
                buf = ctypes.create_unicode_buffer(85)
                if k32.GetUserDefaultLocaleName(buf, len(buf)) > 0 and buf.value:
                    raw_loc = str(buf.value).strip()
            except Exception:
                pass
            primary_id = lang_id & 0x3FF
            return ("zh" if primary_id == 0x04 else "en"), raw_loc
        except Exception:
            pass
    raw_loc = ""
    try:
        loc_pair = locale.getlocale()
        if loc_pair and loc_pair[0]:
            raw_loc = str(loc_pair[0])
    except Exception:
        raw_loc = ""
    if not raw_loc:
        raw_loc = str(os.environ.get("LC_ALL") or os.environ.get("LANG") or "")
    low = raw_loc.strip().lower()
    return ("zh" if (low.startswith("zh") or low.startswith("chinese")) else "en"), (raw_loc or "unknown")


class ManagedLineSlot:
    """Pairs one AST-isolated channel runner with its dedicated loopback proxy + active prober."""

    def __init__(
        self,
        *,
        name: str,
        tls_tier: str,
        runner: Any,
        proxy: IsolatedProxyListener,
        prober: ActiveReadinessProber,
    ) -> None:
        self.name = name
        self.tls_tier = tls_tier
        self.runner = runner
        self.proxy = proxy
        self.prober = prober
        self._url_seen_url: str | None = None
        self._url_seen_at_mono: float = 0.0

    def start(self) -> dict[str, Any]:
        self.proxy.start()
        self.runner.local_port = self.proxy.port
        self.prober.start()
        self.prober.notify_started()
        res = self.runner.start()
        if self.runner.public_url():
            self.prober.notify_url_discovered(self.runner.public_url())
        return self.snapshot(extra=res)

    def stop(self, *, return_snapshot: bool = True) -> dict[str, Any]:
        self._url_seen_url = None
        self._url_seen_at_mono = 0.0
        self.runner.stop()
        self.prober.notify_stopped("user_stopped")
        self.proxy.stop()
        return self.snapshot() if return_snapshot else {"name": self.name, "running": False}

    def probe_now(self) -> dict[str, Any]:
        self.prober.probe_once()
        return self.snapshot()

    def snapshot(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        r_st = self.runner.status()
        h_st = self.prober.hysteresis.snapshot()
        diag = self.runner.diagnostics() if hasattr(self.runner, "diagnostics") else {}
        is_running = bool(r_st.get("running"))
        cur_pub = r_st.get("public_url")
        uptime_s: float | None = None
        if is_running and cur_pub:
            if cur_pub != self._url_seen_url:
                self._url_seen_url = str(cur_pub)
                self._url_seen_at_mono = time.monotonic()
            if r_st.get("primary_uptime_s") is not None:
                uptime_s = float(r_st["primary_uptime_s"])
            elif self._url_seen_at_mono > 0.0:
                uptime_s = round(max(0.0, time.monotonic() - self._url_seen_at_mono), 1)
        else:
            self._url_seen_url = None
            self._url_seen_at_mono = 0.0
        out = {
            "name": self.name,
            "tls_tier": self.tls_tier,
            "running": is_running,
            "pid": r_st.get("pid"),
            "proxy_port": self.proxy.port or int(r_st.get("bind_port") or 0),
            "public_url": cur_pub,
            "uptime_s": uptime_s,
            "configured_url": r_st.get("configured_url") or r_st.get("named_public_url") or r_st.get("static_domain"),
            "health_state": h_st["state"],
            "v5": h_st["v5"],
            "ready_verified": h_st["ready_verified"],
            "route_epoch": h_st["route_epoch"],
            "latency_ms": h_st["last_latency_ms"],
            "last_reason": r_st.get("last_error") or h_st["last_reason"],
            "sse": self.proxy.sse_counter.snapshot(),
            "diagnostics": diag,
            "extra_status": {
                k: v
                for k, v in r_st.items()
                if k not in ("name", "tls_tier", "running", "pid", "local_port", "public_url", "last_error", "ephemeral_ssh_token")
            },
        }
        if extra and "ephemeral_ssh_token" in extra:
            out["ephemeral_ssh_token"] = extra["ephemeral_ssh_token"]
        return out


class CoreRuntime:
    """Assembles Pillar 1 (Ingress), Pillar 2 (Handshake), and Pillar 3 (Gemini PC Station)."""

    def __init__(
        self,
        *,
        state_dir: Path | str | None = None,
        control_port: int = 18095,
        upstream_url: str = "http://127.0.0.1:18765",
        upstream_bearer: str | None = None,
        settle_window_s: float = 12.0,
    ) -> None:
        self.state_dir = Path(state_dir) if state_dir else ROOT_DIR
        self.control_port = int(control_port)
        self._explicit_settle_window_s: float | None = (
            max(0.0, float(settle_window_s)) if settle_window_s != 12.0 else None
        )
        self.settle_window_s = max(0.0, float(settle_window_s))
        self._connect_settle_until_mono: float = 0.0
        self._connect_wave_lines: set[str] = set()
        self.session_token = "core_" + secrets.token_urlsafe(24)
        self._renew_hmac_key: str = "rhk_" + secrets.token_urlsafe(24)
        self.external_upstream_url = upstream_url.rstrip("/")
        self.station_mode: str = "builtin"  # "builtin" (self-sovereign default) | "auto" | "external"
        self.active_engine: str = "none"  # "builtin" | "external" | "none"
        self.ui_lang_pref: str = "auto"  # "auto" | "zh" | "en"
        self.ui_enabled: bool = (UI_DIR / "index.html").is_file()
        self._state_lock = threading.RLock()
        self._persist_lock = threading.RLock()
        self._presence_lock = threading.Lock()
        self._agent_entry_seq: int = 0
        self._agent_last_entry_at: float = 0.0
        self._agent_last_activity_at: float = 0.0
        self._agent_disconnected_at: float = 0.0
        self._agent_last_plane: str = ""
        self._agent_last_agent_identity: str = ""
        self._agent_last_self_reported: bool = False
        self._agent_last_client_name: str = ""
        self._agent_last_path: str = ""
        self._agent_last_rpc_method: str = ""
        self._agent_total_requests: int = 0
        self._agent_access_log: list[dict[str, Any]] = []
        self._agent_log_path = self.state_dir / "state" / "agent_access_log.json"
        self._agent_popup_enabled: bool = True
        self._agent_popup_cooldown_s: float = 60.0
        self._agent_popup_duration_s: float = 10.0
        self._load_agent_access_log()
        self._builtin_access_token: str | None = None
        self._builtin_mcp: BuiltinWindowsMcpServer | None = None
        self._auto_rotate_key_on_disconnect: bool = True
        self._last_disconnect_rotated_key: bool = False
        self.tuning = RuntimeTuningStore(state_dir=self.state_dir)
        self.hub = ApiHub()
        self.epochs = EpochVector()
        self.bus = HandshakeBus(
            epochs=self.epochs,
            transport=LocalTransportDescriptor("loopback_http", f"127.0.0.1:{self.control_port}"),
        )
        self.station = GeminiPcStationAdapter(
            bus=self.bus,
            epochs=self.epochs,
            upstream_url=self.external_upstream_url,
        )
        env_bearer = upstream_bearer or os.environ.get("GPC_UPSTREAM_BEARER") or ""
        if env_bearer:
            self.station.set_upstream_bearer(env_bearer)

        self.lines: dict[str, ManagedLineSlot] = {}
        self.missing_lines: list[str] = []
        self._prefs_path = self.state_dir / "state" / "ingress_prefs.json"
        self._local_secrets_path = self.state_dir / "state" / "local_secrets.json"
        self._load_available_lines()
        self._restore_persisted_line_configs()
        self._register_hub_nodes_and_edges()
        self.tuning.subscribe(self.hub.broadcast_tuning)
        self.hub.broadcast_tuning([], self.tuning.values())
        if self._explicit_settle_window_s is not None and "connect.settle_window_s" not in self.tuning.snapshot()["overrides"]:
            self.settle_window_s = self._explicit_settle_window_s

    def _load_json_file(self, path: Path) -> dict[str, Any]:
        if not path.is_file():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def _save_persisted_line_configs(self) -> None:
        """Persist non-secret line prefs and local-only secrets separately under data/state/."""
        with self._persist_lock:
            prefs: dict[str, Any] = {
                "station": {
                    "mode": self.station_mode,
                    "external_upstream_url": self.external_upstream_url,
                },
                "ui": {
                    "lang": self.ui_lang_pref,
                },
            }
            sec: dict[str, Any] = {}
            if self._builtin_access_token:
                sec["builtin_access_token"] = self._builtin_access_token
            cf = self.lines.get("cloudflared")
            if cf is not None:
                cfg = cf.runner.config
                prefs["cloudflared"] = {
                    "mode": cfg.mode,
                    "named_public_url": cfg.named_public_url,
                    "protocol": cfg.protocol,
                }
                if cfg.named_tunnel_token:
                    sec["cloudflared_named_token"] = cfg.named_tunnel_token
            ssh = self.lines.get("ssh_backup")
            if ssh is not None:
                prefs["ssh_backup"] = {
                    "provider": ssh.runner.config.provider,
                    "token_ttl_s": ssh.runner.config.token_ttl_s,
                }
            ts = self.lines.get("tailscale_funnel")
            if ts is not None:
                prefs["tailscale_funnel"] = {
                    "https_port": int(ts.runner.config.https_port or 443),
                }
            dt = self.lines.get("devtunnel")
            if dt is not None:
                prefs["devtunnel"] = {
                    "tunnel_id": dt.runner.config.tunnel_id,
                    "bind_port": int(dt.runner.config.bind_port or 18097),
                }
            zr = self.lines.get("zrok")
            if zr is not None:
                prefs["zrok"] = {
                    "share_name": zr.runner.config.share_name,
                }
            ng = self.lines.get("ngrok")
            if ng is not None:
                prefs["ngrok"] = {
                    "static_domain": ng.runner.config.static_domain,
                    "region": ng.runner.config.region,
                }
                if ng.runner.config.authtoken:
                    sec["ngrok_authtoken"] = ng.runner.config.authtoken
            cd = self.lines.get("custom_domain")
            if cd is not None:
                prefs["custom_domain"] = {
                    "public_url": cd.runner.config.public_url,
                    "bind_port": cd.runner.preferred_bind_port(),
                    "auth_mode": cd.runner.config.auth_mode,
                    "header_name": cd.runner.config.header_name,
                    "proxy_note": cd.runner.config.proxy_note,
                }
                if cd.runner.config.gateway_token:
                    sec["custom_domain_gateway_token"] = cd.runner.config.gateway_token
            try:
                atomic_write_text(self._prefs_path, json.dumps(prefs, ensure_ascii=False, indent=2) + "\n")
                if sec:
                    atomic_write_text(self._local_secrets_path, json.dumps(sec, ensure_ascii=False, indent=2) + "\n")
                elif self._local_secrets_path.is_file():
                    self._local_secrets_path.unlink()
            except OSError:
                pass

    def _restore_persisted_line_configs(self) -> None:
        prefs = self._load_json_file(self._prefs_path)
        sec = self._load_json_file(self._local_secrets_path)
        if isinstance(prefs.get("station"), dict):
            sm = str(prefs["station"].get("mode") or "auto").strip().lower()
            if sm in ("auto", "builtin", "external"):
                self.station_mode = sm
            ext_u = str(prefs["station"].get("external_upstream_url") or "").strip().rstrip("/")
            if ext_u.startswith(("http://127.0.0.1:", "http://localhost:")):
                self.external_upstream_url = ext_u
        if isinstance(prefs.get("ui"), dict):
            ul = str(prefs["ui"].get("lang") or "auto").strip().lower()
            if ul in ("auto", "zh", "en"):
                self.ui_lang_pref = ul
        if isinstance(sec.get("builtin_access_token"), str) and sec["builtin_access_token"].strip():
            self._builtin_access_token = sec["builtin_access_token"].strip()
        try:
            if "cloudflared" in self.lines and isinstance(prefs.get("cloudflared"), dict):
                p = prefs["cloudflared"]
                self.lines["cloudflared"].runner.configure(
                    mode=p.get("mode"),
                    named_public_url=p.get("named_public_url"),
                    protocol=p.get("protocol"),
                    named_tunnel_token=sec.get("cloudflared_named_token"),
                )
        except Exception:
            pass
        try:
            if "ssh_backup" in self.lines and isinstance(prefs.get("ssh_backup"), dict):
                p = prefs["ssh_backup"]
                self.lines["ssh_backup"].runner.configure(
                    provider=p.get("provider"),
                    token_ttl_s=p.get("token_ttl_s"),
                )
        except Exception:
            pass
        try:
            if "tailscale_funnel" in self.lines and isinstance(prefs.get("tailscale_funnel"), dict):
                p = prefs["tailscale_funnel"]
                self.lines["tailscale_funnel"].runner.configure(https_port=p.get("https_port"))
        except Exception:
            pass
        try:
            if "devtunnel" in self.lines and isinstance(prefs.get("devtunnel"), dict):
                p = prefs["devtunnel"]
                slot = self.lines["devtunnel"]
                slot.runner.configure(
                    tunnel_id=p.get("tunnel_id"),
                    bind_port=p.get("bind_port"),
                )
                slot.proxy.set_preferred_bind_port(slot.runner.preferred_bind_port())
        except Exception:
            pass
        try:
            if "zrok" in self.lines and isinstance(prefs.get("zrok"), dict):
                p = prefs["zrok"]
                self.lines["zrok"].runner.configure(share_name=p.get("share_name"))
        except Exception:
            pass
        try:
            if "ngrok" in self.lines and isinstance(prefs.get("ngrok"), dict):
                p = prefs["ngrok"]
                self.lines["ngrok"].runner.configure(
                    static_domain=p.get("static_domain"),
                    region=p.get("region"),
                    authtoken=sec.get("ngrok_authtoken"),
                )
        except Exception:
            pass
        try:
            if "custom_domain" in self.lines and isinstance(prefs.get("custom_domain"), dict):
                p = prefs["custom_domain"]
                slot = self.lines["custom_domain"]
                slot.runner.configure(
                    public_url=p.get("public_url"),
                    bind_port=p.get("bind_port"),
                    auth_mode=p.get("auth_mode"),
                    header_name=p.get("header_name"),
                    proxy_note=p.get("proxy_note"),
                    gateway_token=sec.get("custom_domain_gateway_token"),
                )
                slot.proxy.set_preferred_bind_port(slot.runner.preferred_bind_port())
        except Exception:
            pass

    def _load_available_lines(self) -> None:
        """Dynamically discover installed channel line modules (physical ablation survival)."""
        specs = [
            ("cloudflared", "ingress.line_cloudflared", "CloudflaredLine", "provider_edge", False),
            ("ssh_backup", "ingress.line_ssh_backup", "SshBackupLine", "untrusted_relay", True),
            ("tailscale_funnel", "ingress.line_tailscale_funnel", "TailscaleFunnelLine", "provider_edge", False),
            ("devtunnel", "ingress.line_devtunnel", "DevTunnelLine", "provider_edge", False),
            ("zrok", "ingress.line_zrok", "ZrokLine", "provider_edge", False),
            ("ngrok", "ingress.line_ngrok", "NgrokLine", "provider_edge", False),
            ("custom_domain", "ingress.line_custom_domain", "CustomDomainLine", "self", False),
        ]
        for name, mod_name, cls_name, tls_tier, req_scoped in specs:
            try:
                mod = importlib.import_module(mod_name)
                cls = getattr(mod, cls_name)
            except Exception:
                self.missing_lines.append(name)
                continue

            holder: dict[str, Any] = {}

            def _make_on_url(slot_ref: dict[str, Any]):
                def _cb(url: str) -> None:
                    pr = slot_ref.get("prober")
                    if pr is not None:
                        pr.notify_url_discovered(url)
                return _cb

            runner = cls(
                state_dir=self.state_dir,
                local_port=0,
                on_url_discovered=_make_on_url(holder),
            )
            line_verifier = getattr(runner, "verify_ephemeral_token", None)
            edge_verifier = getattr(runner, "verify_edge_request", None)
            renew_getter = (
                lambda _ln=name, _tier=tls_tier: self.hub.resolve_downward_standby_renew(_ln, _tier)
            )
            pref_port = int(runner.preferred_bind_port()) if hasattr(runner, "preferred_bind_port") else 0
            proxy = IsolatedProxyListener(
                profile=LineTrustProfile(line_name=name, tls_tier=tls_tier, require_scoped_token=req_scoped),
                bus=self.bus,
                station_id=self.station.station_id,
                public_url_getter=runner.public_url,
                upstream_bearer_getter=self.station.get_upstream_bearer,
                line_token_verifier=line_verifier,
                edge_secret_verifier=edge_verifier,
                renew_payload_getter=renew_getter,
                renew_hmac_key_getter=self._get_renew_hmac_key,
                on_agent_activity=self._record_agent_activity,
                client_sdk_getter=get_client_sdk_bytes_and_sha256,
                skill_doc_getter=self.build_skill_doc,
                allow_upstream_bootstrap_fallback_getter=lambda: self.active_engine == "external",
                bind_port=pref_port,
                strict_bind_port=(name == "custom_domain" and pref_port > 0),
            )
            prober = ActiveReadinessProber(
                line_name=name,
                tls_tier=tls_tier,
                epochs=self.epochs,
                bus=self.bus,
                url_getter=runner.public_url,
                running_getter=lambda r=runner: bool(r.status().get("running")),
            )
            holder["prober"] = prober
            self.lines[name] = ManagedLineSlot(
                name=name,
                tls_tier=tls_tier,
                runner=runner,
                proxy=proxy,
                prober=prober,
            )

    def _get_renew_hmac_key(self) -> str:
        with self._state_lock:
            return self._renew_hmac_key

    _IDENTITY_SECRET_RE = re.compile(
        rf"(\b(?:{'|'.join(SECRET_TOKEN_PREFIXES)})_[A-Za-z0-9_\-]{{12,}}\b"
        rf"|\b(?:{'|'.join(LONG_SECRET_TOKEN_PREFIXES)})_[A-Za-z0-9_\-]{{24,}}\b"
        r"|\bAIza[0-9A-Za-z_\-]{16,}\b"
        r"|\bghp_[A-Za-z0-9]{16,}\b"
        r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
        r"|\bsk-[A-Za-z0-9_\-]{16,}\b"
        r"|\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
        r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
    )

    @classmethod
    def _normalize_agent_identity(cls, raw: str) -> tuple[str, bool]:
        """Sanitize an agent identity string (zero secrets, zero control chars) and classify self_reported."""
        s = str(raw or "")
        if "%" in s:
            try:
                s = urllib.parse.unquote(s)
            except Exception:
                pass
        s = "".join(ch for ch in s if ord(ch) >= 32 and ord(ch) != 127).strip()
        if not s:
            return "", False
        s = cls._IDENTITY_SECRET_RE.sub("[REDACTED_SECRET]", s)
        if scan_text_for_secrets(s):
            s = "[REDACTED_SECRET]"
        s = s[:120].strip()
        if (
            not s
            or (s.startswith("<") and s.endswith(">"))
            or "<在此填入" in s
            or "<FILL_YOUR_" in s
            or s.lower() == "gemini-agent-sandbox"
        ):
            return "", False
        return s, True

    def _load_agent_access_log(self) -> None:
        if not self._agent_log_path.is_file():
            return
        try:
            raw = json.loads(self._agent_log_path.read_text(encoding="utf-8-sig"))
            entries = raw.get("entries") if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            if not isinstance(entries, list):
                return
            clean: list[dict[str, Any]] = []
            max_seq = 0
            for item in entries[:300]:
                if not isinstance(item, dict):
                    continue
                seq = int(item.get("entry_seq") or 0)
                if seq > max_seq:
                    max_seq = seq
                norm_id, self_rep = self._normalize_agent_identity(str(item.get("agent_identity") or ""))
                raw_sum = str(item.get("action_summary") or "").strip()[:140]
                clean_sum = redact_text_by_value(raw_sum) if raw_sum else ""
                ev_type = str(item.get("event_type") or "entry").strip()[:24] or "entry"
                clean.append(
                    {
                        "entry_seq": seq,
                        "event_type": ev_type,
                        "timestamp": float(item.get("timestamp") or 0.0),
                        "iso_time": str(item.get("iso_time") or "")[:32],
                        "plane": str(item.get("plane") or "")[:32],
                        "tls_tier": str(item.get("tls_tier") or "")[:32],
                        "agent_identity": norm_id,
                        "self_reported": bool(item.get("self_reported")) and self_rep,
                        "path": str(item.get("path") or "")[:64],
                        "status": int(item.get("status") or 200),
                        "body_bytes": max(0, int(item.get("body_bytes") or 0)),
                        "rpc_method": str(item.get("rpc_method") or "")[:64],
                        "tool_name": str(item.get("tool_name") or "")[:64],
                        "action_summary": clean_sum,
                    }
                )
            with self._presence_lock:
                self._agent_access_log = clean
                if max_seq > self._agent_entry_seq:
                    self._agent_entry_seq = max_seq
                if clean:
                    top = clean[0]
                    self._agent_last_agent_identity = top["agent_identity"]
                    self._agent_last_self_reported = top["self_reported"]
                    self._agent_last_client_name = top["agent_identity"] or "gemini-agent-sandbox"
                    self._agent_last_plane = top["plane"]
                    self._agent_last_path = top["path"]
                    self._agent_last_rpc_method = top["rpc_method"]
                    self._agent_last_entry_at = top["timestamp"]
        except Exception:
            pass

    def _persist_agent_access_log_locked(self) -> None:
        payload = {
            "schema": "agent-access-log/v1",
            "count": len(self._agent_access_log),
            "entries": self._agent_access_log[:300],
        }
        try:
            atomic_write_text(self._agent_log_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass

    def _record_agent_activity(self, event: dict[str, Any]) -> None:
        """Record sanitized cloud Agent activity from an authenticated public ingress listener.

        Desktop entry popups stay rate-limited by `is_new_entry` (`entry_seq` + cooldown), while
        every `tools/call` and `/files/*` operation is persisted to the local audit log with a
        redacted short summary so users can always inspect what the agent executed.
        """
        now_ts = time.time()
        plane = str(event.get("plane") or "").strip()[:32]
        tls_tier = str(event.get("tls_tier") or "").strip()[:32]
        path = str(event.get("path") or "").strip()[:64]
        method = str(event.get("method") or "").strip().upper()[:12]
        http_status = int(event.get("status") or 200)
        body_bytes = max(0, int(event.get("body_bytes") or 0))
        rpc_method = str(event.get("rpc_method") or "").strip()[:64]
        tool_name = str(event.get("tool_name") or "").strip()[:64]
        raw_sum = str(event.get("action_summary") or "").strip()
        clean_sum = redact_text_by_value(" ".join(raw_sum.replace("\r", " ").replace("\n", " ").split()))[:140] if raw_sum else ""
        raw_id = str(event.get("agent_identity") or event.get("client_name") or "")
        norm_id, self_rep = self._normalize_agent_identity(raw_id)
        with self._presence_lock:
            idle_s = (
                (now_ts - self._agent_last_activity_at)
                if self._agent_last_activity_at > 0.0
                else float("inf")
            )
            reentered_after_disconnect = (
                self._agent_disconnected_at > 0.0 and self._agent_last_activity_at <= self._agent_disconnected_at
            )
            identity_changed = bool(self_rep and norm_id and norm_id != self._agent_last_agent_identity)
            plane_changed = bool(plane and self._agent_last_plane and plane != self._agent_last_plane)
            is_new_entry = (
                self._agent_entry_seq == 0
                or self._agent_last_activity_at == 0.0
                or reentered_after_disconnect
                or rpc_method == "initialize"
                or identity_changed
                or plane_changed
                or idle_s >= self._agent_popup_cooldown_s
            )
            self._agent_last_activity_at = now_ts
            self._agent_total_requests += 1
            if plane:
                self._agent_last_plane = plane
            if path:
                self._agent_last_path = path
            if rpc_method:
                self._agent_last_rpc_method = rpc_method
            if self_rep:
                self._agent_last_agent_identity = norm_id
                self._agent_last_self_reported = True
                self._agent_last_client_name = norm_id
            elif is_new_entry and not self._agent_last_self_reported:
                self._agent_last_agent_identity = ""
                self._agent_last_self_reported = False
                if not self._agent_last_client_name:
                    self._agent_last_client_name = "gemini-agent-sandbox"
            if is_new_entry:
                self._agent_entry_seq += 1
                self._agent_last_entry_at = now_ts

            # Fail-closed audit logging: ALWAYS log every tools/call (regardless of body size),
            # every /files/* op, AND any unparsed / non-discovery POST /mcp (never silently drop!)
            pure_discovery_rpcs = (
                "initialize",
                "notifications/initialized",
                "tools/list",
                "ping",
                "resources/list",
                "prompts/list",
            )
            is_tool_call = rpc_method == "tools/call"
            is_file_op = path.startswith("/files/")
            is_non_discovery_mcp = (path == "/mcp" and method == "POST" and rpc_method not in pure_discovery_rpcs)
            if is_new_entry or is_tool_call or is_file_op or is_non_discovery_mcp:
                if is_tool_call:
                    ev_type = "tool_call"
                elif is_file_op:
                    ev_type = "file_transfer"
                elif is_non_discovery_mcp:
                    ev_type = "mcp_unparsed" if rpc_method in ("", "(unparsed_mcp)", "(unknown_mcp)") else "mcp_call"
                else:
                    ev_type = "entry"
                entry_id = norm_id if self_rep else self._agent_last_agent_identity
                entry_self_rep = True if self_rep else self._agent_last_self_reported
                logged_rpc = rpc_method if rpc_method else ("(unparsed_mcp)" if (path == "/mcp" and method == "POST") else "")
                logged_tool = tool_name if tool_name else ("(unparsed)" if ev_type == "mcp_unparsed" else "")
                logged_sum = clean_sum or (f"{logged_rpc} ({body_bytes}B)" if ev_type == "mcp_unparsed" else "")
                entry = {
                    "entry_seq": self._agent_entry_seq,
                    "event_type": ev_type,
                    "timestamp": round(now_ts, 3),
                    "iso_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now_ts)),
                    "plane": self._agent_last_plane,
                    "tls_tier": tls_tier,
                    "agent_identity": entry_id,
                    "self_reported": entry_self_rep,
                    "path": path or self._agent_last_path,
                    "status": http_status,
                    "body_bytes": body_bytes,
                    "rpc_method": logged_rpc,
                    "tool_name": logged_tool,
                    "action_summary": logged_sum,
                }
                self._agent_access_log.insert(0, entry)
                if len(self._agent_access_log) > 300:
                    self._agent_access_log = self._agent_access_log[:300]
                self._persist_agent_access_log_locked()

    def agent_presence_snapshot(self, *, include_recent: bool = True) -> dict[str, Any]:
        """Return zero-secret real-time cloud Agent presence telemetry for /health and /api/overview."""
        now_ts = time.time()
        with self._presence_lock:
            active_window_s = max(300.0, float(self._agent_popup_cooldown_s))
            active = bool(
                self._agent_last_activity_at > 0.0
                and self._agent_last_activity_at > self._agent_disconnected_at
                and (now_ts - self._agent_last_activity_at) <= active_window_s
            )
            out: dict[str, Any] = {
                "active": active,
                "entry_seq": self._agent_entry_seq,
                "popup_enabled": bool(self._agent_popup_enabled),
                "popup_cooldown_s": float(self._agent_popup_cooldown_s),
                "popup_duration_s": float(self._agent_popup_duration_s),
                "last_entry_at": round(self._agent_last_entry_at, 3) if self._agent_last_entry_at else 0.0,
                "last_activity_at": round(self._agent_last_activity_at, 3) if self._agent_last_activity_at else 0.0,
                "last_plane": self._agent_last_plane,
                "last_agent_identity": self._agent_last_agent_identity,
                "last_self_reported": bool(self._agent_last_self_reported),
                "last_client_name": self._agent_last_agent_identity or self._agent_last_client_name,
                "last_path": self._agent_last_path,
                "last_rpc_method": self._agent_last_rpc_method,
                "total_requests": self._agent_total_requests,
                "log_count": len(self._agent_access_log),
            }
            if include_recent:
                out["recent_entries"] = list(self._agent_access_log[:50])
            return out

    def get_agent_access_log(self) -> dict[str, Any]:
        snap = self.agent_presence_snapshot(include_recent=False)
        with self._presence_lock:
            entries = list(self._agent_access_log[:200])
        return {
            "ok": True,
            "count": len(entries),
            "active": snap["active"],
            "last_agent_identity": snap["last_agent_identity"],
            "entries": entries,
        }

    def clear_agent_access_log(self) -> dict[str, Any]:
        with self._presence_lock:
            cleared = len(self._agent_access_log)
            self._agent_access_log.clear()
            self._persist_agent_access_log_locked()
        return {"ok": True, "cleared": cleared}

    def _apply_runtime_tuning(self, values: dict[str, Any]) -> None:
        if "connect.settle_window_s" in values:
            self.settle_window_s = max(0.0, float(values["connect.settle_window_s"]))
        with self._presence_lock:
            if "ui.agent_entry_popup_enabled" in values:
                self._agent_popup_enabled = bool(values["ui.agent_entry_popup_enabled"])
            if "ui.agent_entry_popup_cooldown_s" in values:
                self._agent_popup_cooldown_s = max(0.0, min(3600.0, float(values["ui.agent_entry_popup_cooldown_s"])))
            if "ui.agent_entry_popup_duration_s" in values:
                self._agent_popup_duration_s = max(3.0, min(60.0, float(values["ui.agent_entry_popup_duration_s"])))

    def _apply_station_tuning(self, values: dict[str, Any]) -> None:
        if "station.auto_rotate_key_on_disconnect" in values:
            with self._state_lock:
                self._auto_rotate_key_on_disconnect = bool(values["station.auto_rotate_key_on_disconnect"])
        if self._builtin_mcp is not None and hasattr(self._builtin_mcp, "apply_tuning"):
            self._builtin_mcp.apply_tuning(values)

    def _register_hub_nodes_and_edges(self) -> None:
        """Register all participating modules and explicit directed contract edges in `self.hub` (`M22`)."""
        self.hub.register_node(
            node_id="core.tuning",
            module_id="M21",
            kind="core",
            title_zh="数据驱动热调节参数存储",
            title_en="Runtime Tuning Store",
            actions={
                "snapshot": self.tuning.snapshot,
                "update": self.tuning.update,
                "reset": self.tuning.reset,
                "reload": self.tuning.reload_if_changed,
            },
            status_fn=lambda: {
                "revision": self.tuning.snapshot()["revision"],
                "override_count": len(self.tuning.snapshot()["overrides"]),
            },
        )
        self.hub.register_node(
            node_id="core.runtime",
            module_id="M15",
            kind="core",
            title_zh="控制面编排总控",
            title_en="Core Runtime Orchestrator",
            actions={
                "apply_tuning": self._apply_runtime_tuning,
                "overview": self.overview,
                "build_prompt": self.build_prompt,
            },
            subscribed_tuning_groups=("connect", "ui"),
            status_fn=lambda: {
                "settle_window_s": self.settle_window_s,
                "active_engine": self.active_engine,
            },
        )
        self.hub.register_node(
            node_id="handshake.bus",
            module_id="M12",
            kind="handshake",
            title_zh="P2 零信任握手总线",
            title_en="Zero-Trust Handshake Bus",
            actions={
                "list_entities": self.bus.list_entities,
            },
            status_fn=lambda: {
                "entity_count": len(self.bus.list_entities()),
            },
        )
        self.hub.register_node(
            node_id="station.builtin",
            module_id="M13",
            kind="station",
            title_zh="内置原生 Windows MCP 工位",
            title_en="Built-in Native Windows MCP Station",
            actions={
                "apply_tuning": self._apply_station_tuning,
                "snapshot": self.station.snapshot,
            },
            subscribed_tuning_groups=("station", "proxy", "browser"),
            status_fn=lambda: {
                "active_engine": self.active_engine,
                "builtin_running": bool(self._builtin_mcp is not None and self._builtin_mcp.port > 0),
            },
        )
        self.hub.register_node(
            node_id="station.file_ops",
            module_id="M26",
            kind="station",
            title_zh="银路线文件编辑/检索与事务回滚",
            title_en="Silver File Edit, Search & Tx Rollback",
            actions={
                "list_txs": lambda: (
                    self._builtin_mcp.snapshot_store.list_txs() if self._builtin_mcp is not None else []
                ),
            },
            status_fn=lambda: {
                "saved_tx_count": (
                    len(self._builtin_mcp.snapshot_store.list_txs()) if self._builtin_mcp is not None else 0
                ),
            },
        )
        self.hub.register_node(
            node_id="station.shell_ops",
            module_id="M27",
            kind="station",
            title_zh="银路线 Job-Object 与异步命令池",
            title_en="Silver Job-Object & Async Shell Pool",
            actions={
                "list_tasks": lambda: (
                    self._builtin_mcp.shell_manager.list_tasks()
                    if self._builtin_mcp is not None
                    else {"ok": True, "count": 0, "active_count": 0, "tasks": []}
                ),
            },
            status_fn=lambda: {
                "active_tasks": (
                    self._builtin_mcp.shell_manager.list_tasks().get("active_count", 0)
                    if self._builtin_mcp is not None
                    else 0
                ),
            },
        )
        self.hub.register_node(
            node_id="station.desktop_ops",
            module_id="M28",
            kind="station",
            title_zh="银路线桌面截图/UIA/键鼠与看门狗",
            title_en="Silver Desktop Capture, UIA, Input & Latch Watchdog",
            actions={
                "release_all_latches": lambda: (
                    self._builtin_mcp.desktop.release_all_latches()
                    if self._builtin_mcp is not None
                    else {"ok": True, "released_buttons": [], "released_keys": []}
                ),
            },
            status_fn=lambda: {
                "obs_epoch": (
                    self._builtin_mcp.desktop.current_obs_epoch() if self._builtin_mcp is not None else 0
                ),
                "active_latches": (
                    self._builtin_mcp.desktop.active_latches()
                    if self._builtin_mcp is not None
                    else {"buttons": [], "keys": []}
                ),
            },
        )
        self.hub.register_node(
            node_id="station.agy_cli",
            module_id="M29",
            kind="station",
            title_zh="金路线本地 Antigravity CLI 委派",
            title_en="Gold Local Antigravity CLI Delegation",
            actions={
                "status": lambda: (
                    self._builtin_mcp.agy_manager.status()
                    if self._builtin_mcp is not None
                    else {"ok": True, "installed": False, "active_tasks": 0}
                ),
                "apply_tuning": lambda vals: (
                    self._builtin_mcp.agy_manager.apply_tuning(vals) if self._builtin_mcp is not None else None
                ),
            },
            subscribed_tuning_groups=("station",),
            status_fn=lambda: (
                {
                    "installed": bool(self._builtin_mcp.agy_manager.status().get("installed")),
                    "active_tasks": int(self._builtin_mcp.agy_manager.status().get("active_tasks", 0)),
                }
                if self._builtin_mcp is not None
                else {"installed": False, "active_tasks": 0}
            ),
        )
        self.hub.register_node(
            node_id="station.ws_core",
            module_id="M30",
            kind="station",
            title_zh="共享纯标准库 RFC 6455 WebSocket 内核",
            title_en="Shared Pure-Stdlib RFC 6455 WebSocket Core",
            actions={},
            status_fn=lambda: {"protocol": "rfc6455", "zero_pip_deps": True},
        )
        self.hub.register_node(
            node_id="station.browser_cdp",
            module_id="M31",
            kind="station",
            title_zh="银路线直接 CDP 网页调试控制",
            title_en="Silver Direct CDP Browser Control",
            actions={
                "status": lambda: (
                    self._builtin_mcp.browser_cdp.status()
                    if self._builtin_mcp is not None
                    else {"ok": True, "route": "cdp", "running": False}
                ),
            },
            subscribed_tuning_groups=("browser",),
            status_fn=lambda: (
                {
                    "cdp_port": int(self._builtin_mcp.browser_cdp.cdp_port),
                    "allow_private_urls": bool(self._builtin_mcp.browser_cdp.allow_private_urls),
                }
                if self._builtin_mcp is not None
                else {"cdp_port": int(self.tuning.get("browser.cdp_port")), "allow_private_urls": False}
            ),
        )
        self.hub.register_node(
            node_id="station.browser_ext",
            module_id="M32",
            kind="station",
            title_zh="金路线 MV3 浏览器扩展回环桥接",
            title_en="Gold MV3 Browser Extension Loopback Bridge",
            actions={
                "status": lambda: (
                    self._builtin_mcp.browser_ext.status()
                    if self._builtin_mcp is not None
                    else {"ok": True, "route": "extension", "connected": False}
                ),
            },
            subscribed_tuning_groups=("browser",),
            status_fn=lambda: (
                {
                    "connected": bool(self._builtin_mcp.browser_ext.is_connected()),
                    "ws_port": int(self._builtin_mcp.browser_ext.bound_port or self._builtin_mcp.browser_ext.ws_port),
                }
                if self._builtin_mcp is not None
                else {"connected": False, "ws_port": int(self.tuning.get("browser.ext_ws_port"))}
            ),
        )
        self.hub.register_node(
            node_id="station.adapter",
            module_id="M14",
            kind="station",
            title_zh="云端沙盒提示词适配器",
            title_en="Gemini Sandbox Prompt Adapter",
            actions={
                "client_tuning": self.tuning.client_values,
            },
            subscribed_tuning_groups=("client",),
            status_fn=lambda: {
                "station_mode": self.station_mode,
            },
        )

        line_meta = {
            "cloudflared": ("M06", "Cloudflare 通道", "Cloudflare Ingress"),
            "ssh_backup": ("M07", "纯银 OpenSSH 双槽通道", "Pure-Silver OpenSSH Dual-Slot"),
            "tailscale_funnel": ("M08", "Tailscale Funnel 通道", "Tailscale Funnel Ingress"),
            "devtunnel": ("M24", "Microsoft Dev Tunnels 通道", "Microsoft Dev Tunnels Ingress"),
            "zrok": ("M25", "zrok 通道", "zrok Ingress"),
            "ngrok": ("M09", "ngrok 通道", "ngrok Ingress"),
            "custom_domain": ("M10", "自有域名网关", "Custom Domain Gateway"),
        }

        for lname, slot in self.lines.items():
            mid, t_zh, t_en = line_meta.get(lname, ("M04", lname, lname))
            sub_groups = ["readiness", "proxy"]
            if lname == "ssh_backup":
                sub_groups.append("ssh_backup")

            def _make_line_apply(s: ManagedLineSlot):
                def _apply(values: dict[str, Any]) -> None:
                    if hasattr(s.prober, "apply_tuning"):
                        s.prober.apply_tuning(values)
                    if hasattr(s.proxy, "apply_tuning"):
                        s.proxy.apply_tuning(values)
                    if hasattr(s.runner, "apply_tuning"):
                        s.runner.apply_tuning(values)
                return _apply

            actions_map: dict[str, Any] = {
                "apply_tuning": _make_line_apply(slot),
                "inband_delivery_stats": lambda s=slot: s.proxy.inband_delivery_stats(),
                "status": lambda s=slot: s.runner.status(),
            }
            if hasattr(slot.runner, "active_endpoints"):
                actions_map["active_endpoints"] = lambda s=slot: s.runner.active_endpoints()
            if hasattr(slot.runner, "line_epoch"):
                actions_map["line_epoch"] = lambda s=slot: s.runner.line_epoch()

            nid = f"ingress.{lname}"
            self.hub.register_node(
                node_id=nid,
                module_id=mid,
                kind="ingress",
                title_zh=t_zh,
                title_en=t_en,
                actions=actions_map,
                subscribed_tuning_groups=tuple(sub_groups),
                tls_tier=slot.tls_tier,
                status_fn=lambda s=slot: {
                    "tls_tier": s.tls_tier,
                    "running": bool(s.runner.status().get("running")),
                    "health_state": s.prober.hysteresis.snapshot()["state"],
                },
            )
            self.hub.register_edge(
                edge_id=f"e_tuning_{lname}",
                source="core.tuning",
                target=nid,
                contract="hot_tuning_broadcast",
                relation="tuning_push",
                trust_direction="control",
                description=f"Push readiness/proxy tuning parameters to {lname}.",
            )
            self.hub.register_edge(
                edge_id=f"e_route_{lname}",
                source=nid,
                target="handshake.bus",
                contract="p2_route_verification",
                relation="handshake_route",
                trust_direction="control",
                description=f"Verify registered station routes & scoped tokens for {lname}.",
            )
            self.hub.register_edge(
                edge_id=f"e_delivery_{lname}",
                source="core.runtime",
                target=nid,
                contract="inband_delivery_aggregate",
                relation="delivery_aggregate",
                trust_direction="control",
                description=f"Aggregate wire-truth in-band renewal delivery stats from {lname}.",
            )

        # Register explicit downward standby renewal edges (strict trust lattice: self/provider_edge -> untrusted_relay)
        if self.hub.has_node("ingress.ssh_backup"):
            for lname, slot in self.lines.items():
                if lname != "ssh_backup" and slot.tls_tier in ("self", "provider_edge"):
                    self.hub.register_edge(
                        edge_id=f"e_downward_{lname}_to_ssh",
                        source=f"ingress.{lname}",
                        target="ingress.ssh_backup",
                        contract="downward_standby_renew",
                        relation="downward_renew",
                        trust_direction="downward",
                        description=f"One-way downward standby sshtok_* sync from {lname} ({slot.tls_tier}) to ssh_backup.",
                    )

        self.hub.register_edge(
            edge_id="e_tuning_runtime",
            source="core.tuning",
            target="core.runtime",
            contract="hot_tuning_broadcast",
            relation="tuning_push",
            trust_direction="control",
            description="Push connect.settle_window_s to CoreRuntime.",
        )
        self.hub.register_edge(
            edge_id="e_tuning_station",
            source="core.tuning",
            target="station.builtin",
            contract="hot_tuning_broadcast",
            relation="tuning_push",
            trust_direction="control",
            description="Push station idempotency & file transfer limits to BuiltinWindowsMcpServer.",
        )
        self.hub.register_edge(
            edge_id="e_tuning_adapter",
            source="core.tuning",
            target="station.adapter",
            contract="prompt_client_tuning",
            relation="prompt_build",
            trust_direction="control",
            description="Inject client.* defaults into generated bilingual Gemini sandbox prompts.",
        )
        self.hub.register_edge(
            edge_id="e_bus_station",
            source="handshake.bus",
            target="station.builtin",
            contract="upstream_mcp_forward",
            relation="handshake_route",
            trust_direction="control",
            description="Forward verified /mcp and /files/* requests to the registered station.",
        )
        self.hub.register_edge(
            edge_id="e_station_file_ops",
            source="station.builtin",
            target="station.file_ops",
            contract="silver_file_ops_tx",
            relation="station_dispatch",
            trust_direction="control",
            description="Dispatch FileEdit, FileSearch, FileWrite snapshots, and Rollback to M26.",
        )
        self.hub.register_edge(
            edge_id="e_station_shell_ops",
            source="station.builtin",
            target="station.shell_ops",
            contract="silver_shell_job_pool",
            relation="station_dispatch",
            trust_direction="control",
            description="Dispatch sync/async Shell, ShellTask, and ShellTaskKill to M27.",
        )
        self.hub.register_edge(
            edge_id="e_station_desktop_ops",
            source="station.builtin",
            target="station.desktop_ops",
            contract="silver_desktop_gui_watchdog",
            relation="station_dispatch",
            trust_direction="control",
            description="Dispatch Observe PNG/UIA, Info diagnostics, and Act input/latches to M28.",
        )
        self.hub.register_edge(
            edge_id="e_station_agy_cli",
            source="station.builtin",
            target="station.agy_cli",
            contract="gold_agy_cli_delegate",
            relation="station_dispatch",
            trust_direction="control",
            description="Delegate complex multi-step workflows via AgyDelegate to local agy CLI (M29).",
        )
        self.hub.register_edge(
            edge_id="e_tuning_agy_cli",
            source="core.tuning",
            target="station.agy_cli",
            contract="hot_tuning_broadcast",
            relation="tuning_push",
            trust_direction="control",
            description="Push station.agy_* default mode, timeout, and skip-permission guards to M29.",
        )
        self.hub.register_edge(
            edge_id="e_station_browser_cdp",
            source="station.builtin",
            target="station.browser_cdp",
            contract="silver_cdp_browser_control",
            relation="station_dispatch",
            trust_direction="control",
            description="Dispatch Silver direct remote debugging Browser ops to M31.",
        )
        self.hub.register_edge(
            edge_id="e_station_browser_ext",
            source="station.builtin",
            target="station.browser_ext",
            contract="gold_mv3_extension_bridge",
            relation="station_dispatch",
            trust_direction="control",
            description="Dispatch Gold MV3 browser extension ops over loopback WS to M32.",
        )
        self.hub.register_edge(
            edge_id="e_browser_cdp_ws",
            source="station.browser_cdp",
            target="station.ws_core",
            contract="rfc6455_ws_client",
            relation="transport_share",
            trust_direction="control",
            description="Share pure-stdlib RFC 6455 WebSocket client framing (M30).",
        )
        self.hub.register_edge(
            edge_id="e_browser_ext_ws",
            source="station.browser_ext",
            target="station.ws_core",
            contract="rfc6455_ws_loopback_server",
            relation="transport_share",
            trust_direction="control",
            description="Share pure-stdlib RFC 6455 loopback WebSocket server framing (M30).",
        )
        self.hub.register_edge(
            edge_id="e_tuning_browser",
            source="core.tuning",
            target="station.browser_cdp",
            contract="hot_tuning_broadcast",
            relation="tuning_push",
            trust_direction="control",
            description="Push browser.cdp_port, browser.default_route, and SSRF allow_private_urls to M31/M32.",
        )

    def configure_line(self, line_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        slot = self.lines.get(line_name)
        if slot is None:
            raise KeyError(f"line_not_installed:{line_name}")
        if line_name == "cloudflared":
            slot.runner.configure(
                mode=payload.get("mode"),
                named_public_url=payload.get("named_public_url"),
                named_tunnel_token=payload.get("named_tunnel_token"),
                clear_token=bool(payload.get("clear_token", False)),
                protocol=payload.get("protocol"),
            )
        elif line_name == "ssh_backup":
            slot.runner.configure(
                provider=payload.get("provider"),
                token_ttl_s=payload.get("token_ttl_s"),
            )
        elif line_name == "tailscale_funnel":
            slot.runner.configure(https_port=payload.get("https_port"))
        elif line_name == "devtunnel":
            slot.runner.configure(
                tunnel_id=payload.get("tunnel_id"),
                bind_port=payload.get("bind_port"),
            )
            slot.proxy.set_preferred_bind_port(slot.runner.preferred_bind_port())
        elif line_name == "zrok":
            slot.runner.configure(share_name=payload.get("share_name"))
        elif line_name == "ngrok":
            slot.runner.configure(
                authtoken=payload.get("authtoken"),
                clear_token=bool(payload.get("clear_token", False)),
                static_domain=payload.get("static_domain"),
                region=payload.get("region"),
            )
        elif line_name == "custom_domain":
            slot.runner.configure(
                public_url=payload.get("public_url"),
                bind_port=payload.get("bind_port"),
                auth_mode=payload.get("auth_mode"),
                header_name=payload.get("header_name"),
                gateway_token=payload.get("gateway_token"),
                clear_token=bool(payload.get("clear_token", False)),
                proxy_note=payload.get("proxy_note"),
            )
            slot.proxy.set_preferred_bind_port(slot.runner.preferred_bind_port())
        else:
            raise ValueError(f"configure_unsupported:{line_name}")
        self._save_persisted_line_configs()
        if payload.get("restart") or payload.get("start"):
            if slot.runner.status().get("running"):
                slot.stop()
            return slot.start()
        return slot.snapshot()

    def pin_and_start_ssh(self, payload: dict[str, Any]) -> dict[str, Any]:
        slot = self.lines.get("ssh_backup")
        if slot is None:
            raise KeyError("line_not_installed:ssh_backup")
        provider = payload.get("provider")
        if provider:
            slot.runner.configure(provider=str(provider))
        pin_res = slot.runner.pin_host_key(
            provider=str(provider) if provider else None,
            force=bool(payload.get("force", False)),
        )
        self._save_persisted_line_configs()
        if slot.runner.status().get("running"):
            slot.stop()
        line_res = slot.start()
        return {"pin": pin_res, "line": line_res}

    def generate_custom_domain_token(self) -> dict[str, Any]:
        slot = self.lines.get("custom_domain")
        if slot is None:
            raise KeyError("line_not_installed:custom_domain")
        raw_tok = slot.runner.generate_token()
        self._save_persisted_line_configs()
        return {
            "gateway_token": raw_tok,
            "header_name": slot.runner.config.header_name,
            "line": slot.snapshot(),
        }

    def _detect_registered_direct_line(self) -> tuple[str, Any, bool] | None:
        """Return `(line_name, slot, already_running)` if the user has already routed/configured a stable registered path.

        Registered routes (`custom_domain`, `cloudflared` named mode, `tailscale_funnel`, `devtunnel`, `zrok`, `ngrok`)
        are already pre-selected by the user (if a service cannot work in their network, they cannot
        register/configure it). Launching ephemeral fallback routing on top of them would be pure tautology.
        """
        candidates: list[tuple[str, Any]] = []
        for lname in ("custom_domain", "cloudflared", "tailscale_funnel", "devtunnel", "zrok", "ngrok"):
            slot = self.lines.get(lname)
            if slot is None:
                continue
            if lname == "cloudflared":
                if str(getattr(slot.runner.config, "mode", "quick") or "quick").lower() != "named":
                    continue
            candidates.append((lname, slot))

        # 1. If the user already started a registered route, keep that single route (never stack fallback lines).
        for lname, slot in candidates:
            if slot.runner.status().get("running"):
                return lname, slot, True

        # 2. Otherwise check if the user has explicitly configured / signed into a registered route.
        for lname, slot in candidates:
            if lname == "custom_domain":
                if slot.runner.configured_public_url():
                    return lname, slot, False
            elif lname == "cloudflared":
                cfg = slot.runner.config
                if cfg.named_public_url and cfg.named_tunnel_token:
                    return lname, slot, False
            elif lname == "tailscale_funnel":
                diag = slot.runner.diagnostics()
                if diag.get("binary_installed") and diag.get("logged_in") and not diag.get("all_funnel_ports_occupied"):
                    return lname, slot, False
            elif lname == "devtunnel":
                diag = slot.runner.diagnostics()
                if diag.get("binary_installed") and diag.get("logged_in"):
                    return lname, slot, False
            elif lname == "zrok":
                diag = slot.runner.diagnostics()
                if diag.get("binary_installed") and diag.get("enabled"):
                    return lname, slot, False
            elif lname == "ngrok":
                cfg = slot.runner.config
                if cfg.authtoken or cfg.static_domain:
                    return lname, slot, False
        return None

    def start_fallback_cascade(self, *, include_ssh_auto_pin: bool = True) -> dict[str, Any]:
        """One-click connect: direct single line for user-registered routes; fallback cascade ONLY for no-signup free."""
        results: dict[str, Any] = {}
        # 0. Ensure P3 station is registered & ready before opening public ingress
        if not self.station.snapshot().get("registered_ready"):
            ok_st, st_msg, _ = self.register_station_auto()
            results["station"] = {"status": "ready" if ok_st else "degraded", "reason": st_msg}

        # 1. Registered stable route: user already routed by signing up/configuring -> direct single line, ZERO extra routing!
        reg_pick = self._detect_registered_direct_line()
        if reg_pick is not None:
            reg_name, reg_slot, already_running = reg_pick
            results["mode"] = "direct_registered"
            results["selected_line"] = reg_name
            reg_snap = reg_slot.snapshot()
            if already_running and reg_snap["health_state"] != "DEGRADED":
                if not reg_snap["ready_verified"]:
                    reg_slot.probe_now()
                results[reg_name] = {"status": "already_running"}
            else:
                try:
                    if already_running:
                        reg_slot.stop(return_snapshot=False)
                    reg_slot.start()
                    results[reg_name] = {"status": "restarted" if already_running else "started"}
                except Exception as exc:
                    results[reg_name] = {"status": "error", "error": str(exc)}
            with self._state_lock:
                self._connect_wave_lines = {reg_name}
                self._connect_settle_until_mono = 0.0
            return results

        # 2. No-signup free route ONLY: ephemeral tunnels have no user pre-routing, so start primary + standby fallback.
        results["mode"] = "no_signup_fallback"
        cf = self.lines.get("cloudflared")
        if cf is not None:
            cf_snap = cf.snapshot()
            if cf_snap["running"] and cf_snap["health_state"] != "DEGRADED":
                if not cf_snap["ready_verified"]:
                    cf.probe_now()
                results["cloudflared"] = {"status": "already_running"}
            else:
                try:
                    if cf_snap["running"]:
                        cf.stop(return_snapshot=False)
                    cf.start()
                    results["cloudflared"] = {"status": "restarted" if cf_snap["running"] else "started"}
                except Exception as exc:
                    results["cloudflared"] = {"status": "error", "error": str(exc)}

        ssh = self.lines.get("ssh_backup")
        if ssh is not None:
            ssh_snap = ssh.snapshot()
            if ssh_snap["running"] and ssh_snap["health_state"] != "DEGRADED":
                if not ssh_snap["ready_verified"]:
                    ssh.probe_now()
                results["ssh_backup"] = {"status": "already_running"}
            else:
                try:
                    if ssh_snap["running"]:
                        ssh.stop(return_snapshot=False)
                    diag = ssh.runner.diagnostics()
                    if include_ssh_auto_pin and not diag.get("all_pareto_pinned", diag.get("known_hosts_pinned")):
                        try:
                            ssh.runner.pin_host_key()
                        except Exception:
                            if not ssh.runner.diagnostics().get("known_hosts_pinned"):
                                raise
                    st = ssh.start()
                    results["ssh_backup"] = {
                        "status": "restarted" if ssh_snap["running"] else "started",
                        "has_ephemeral_token": bool(st.get("ephemeral_ssh_token")),
                    }
                except Exception as exc:
                    results["ssh_backup"] = {"status": "error", "error": str(exc)}

        wave_lines = {
            lname
            for lname, info in results.items()
            if lname in self.lines and isinstance(info, dict) and info.get("status") in ("started", "restarted", "already_running")
        }
        with self._state_lock:
            self._connect_wave_lines = wave_lines
            self._connect_settle_until_mono = (time.monotonic() + self.settle_window_s) if wave_lines else 0.0

        return results

    def probe_all_running(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name, slot in self.lines.items():
            if slot.runner.status().get("running"):
                out[name] = slot.probe_now()["health_state"]
        return out

    def stop_all_ingress(self) -> dict[str, str]:
        """Cleanly close all public ingress tunnels & return to loopback-only Local Standby."""
        with self._state_lock:
            self._connect_wave_lines.clear()
            self._connect_settle_until_mono = 0.0
            self._renew_hmac_key = "rhk_" + secrets.token_urlsafe(24)
            should_rotate = bool(self._auto_rotate_key_on_disconnect and self._builtin_access_token)
            self._last_disconnect_rotated_key = False
        with self._presence_lock:
            self._agent_disconnected_at = time.time()
        stopped: dict[str, str] = {}
        for name, slot in self.lines.items():
            was_running = bool(slot.runner.status().get("running"))
            if was_running or slot.prober.hysteresis.snapshot().get("state") != "STOPPED":
                slot.stop(return_snapshot=False)
                stopped[name] = "stopped"
        if should_rotate:
            self.rotate_builtin_key()
            with self._state_lock:
                self._last_disconnect_rotated_key = True
        if self._builtin_mcp is not None:
            try:
                self._builtin_mcp.desktop.release_all_latches()
            except Exception:
                pass
        return stopped

    def rotate_builtin_key(self) -> dict[str, Any]:
        """Atomically rotate the built-in local access key, invalidate prior sessions, and persist cleanly."""
        with self._state_lock:
            new_tok = "bpc_" + secrets.token_urlsafe(24)
            self._builtin_access_token = new_tok
            if self._builtin_mcp is not None:
                self._builtin_mcp.rotate_access_token(new_tok)
            if self.active_engine == "builtin":
                self.station.set_upstream_bearer(new_tok)
            eng = self.active_engine
        self._save_persisted_line_configs()
        return {
            "ok": True,
            "rotated": True,
            "active_engine": eng,
            "has_builtin_key": True,
            "key": new_tok,
        }

    def _ensure_builtin_started(self) -> BuiltinWindowsMcpServer:
        with self._state_lock:
            if self._builtin_mcp is None:
                if not self._builtin_access_token:
                    self._builtin_access_token = "bpc_" + secrets.token_urlsafe(24)
                    self._save_persisted_line_configs()
                is_installed_app = (
                    ROOT_DIR.name.lower() == "app"
                    and not (ROOT_DIR / ".git").exists()
                    and (ROOT_DIR.parent / "uninstall.ps1").is_file()
                )
                wp_dirs: list[Path] = [ROOT_DIR] if is_installed_app else []
                wp_files: list[Path] = (
                    [ROOT_DIR.parent / "uninstall.ps1", ROOT_DIR.parent / "Uninstall_GeminiPCCore.vbs"]
                    if is_installed_app
                    else []
                )
                self._builtin_mcp = BuiltinWindowsMcpServer(
                    access_token=self._builtin_access_token,
                    staging_dir=self.state_dir / "staging_uploads",
                    state_dir=self.state_dir,
                    ext_ws_port=(0 if self.control_port == 0 else int(self.tuning.get("browser.ext_ws_port"))),
                    protected_dirs=[self.state_dir / "state"],
                    write_protected_dirs=wp_dirs,
                    write_protected_files=wp_files,
                )
            if not self._builtin_mcp.port:
                self._builtin_mcp.start()
                self._builtin_mcp.apply_tuning(self.tuning.values())
            return self._builtin_mcp

    def register_station_auto(self) -> tuple[bool, str, dict[str, Any]]:
        """Register PC Control upstream according to station_mode (`auto` | `builtin` | `external`).

        Performs external network probing OUTSIDE `_state_lock` so concurrent control-plane calls
        never head-of-line block behind slow TCP RST timeouts while still guaranteeing at most ONE
        BuiltinWindowsMcpServer instance.
        """
        with self._state_lock:
            mode = self.station_mode
            ext_url = self.external_upstream_url

        if mode in ("auto", "external"):
            # Probe external upstream OUTSIDE the lock to avoid blocking concurrent threads!
            ext_ok, ext_meta = self.station._probe_station_metadata(ext_url)
            if ext_ok:
                with self._state_lock:
                    self.station.upstream_url = ext_url
                    ok_ext, msg_ext, data_ext = self.station.register()
                    if ok_ext:
                        self.active_engine = "external"
                        return True, msg_ext, data_ext
            if mode == "external":
                with self._state_lock:
                    self.active_engine = "none"
                return False, str(ext_meta.get("error") or "station_probe_failed"), ext_meta

        # Fallback (in `auto` when external is absent) OR explicit `builtin` mode:
        with self._state_lock:
            builtin = self._ensure_builtin_started()
            self.station.upstream_url = builtin.url
            self.station.set_upstream_bearer(builtin.access_token)
            ok_b, msg_b, data_b = self.station.register()
            self.active_engine = "builtin" if ok_b else "none"
            return ok_b, msg_b, data_b

    def set_station_mode(self, mode: str, external_upstream_url: str | None = None) -> tuple[bool, str, dict[str, Any]]:
        m = (mode or "auto").strip().lower()
        if m not in ("auto", "builtin", "external"):
            raise ValueError("invalid_station_mode")
        with self._state_lock:
            self.station_mode = m
            if external_upstream_url and external_upstream_url.strip():
                self.external_upstream_url = external_upstream_url.strip().rstrip("/")
        self._save_persisted_line_configs()
        return self.register_station_auto()

    def resolve_ui_lang(self) -> dict[str, str]:
        """Resolve effective UI language (`auto` follows Windows display language; manual `zh`/`en` overrides)."""
        sys_default, sys_locale = detect_system_default_lang()
        with self._state_lock:
            cfg = self.ui_lang_pref if self.ui_lang_pref in ("auto", "zh", "en") else "auto"
        eff = cfg if cfg in ("zh", "en") else sys_default
        return {
            "configured": cfg,
            "effective": eff,
            "system_default": sys_default,
            "system_locale": sys_locale,
        }

    def set_ui_lang(self, lang_val: str) -> dict[str, str]:
        val = (lang_val or "").strip().lower()
        if val not in ("auto", "zh", "en"):
            raise ValueError("invalid_ui_lang")
        with self._state_lock:
            self.ui_lang_pref = val
        self._save_persisted_line_configs()
        return self.resolve_ui_lang()

    def reveal_builtin_key(self) -> dict[str, Any]:
        """Return local built-in engine key ONLY over authenticated 6-way loopback."""
        with self._state_lock:
            if self.active_engine == "builtin" or self.station_mode == "builtin":
                b = self._ensure_builtin_started()
                return {"ok": True, "active_engine": self.active_engine, "has_builtin_key": True, "key": b.access_token}
            return {"ok": True, "active_engine": self.active_engine, "has_builtin_key": bool(self._builtin_access_token), "key": self._builtin_access_token}

    def primary_verified_line(self) -> dict[str, Any] | None:
        """Select highest-S_upg READY_VERIFIED line strictly per Formula F1 (consistent with overview())."""
        tier_rank = {"self": 0, "provider_edge": 1, "untrusted_relay": 2}
        verified: list[dict[str, Any]] = []
        for slot in self.lines.values():
            snap = slot.snapshot()
            if snap["ready_verified"] and snap["public_url"]:
                diag = snap.get("diagnostics") or {}
                snap["scores"] = compute_line_scores(slot.name, diag)
                snap["guidance"] = build_line_guidance(
                    line_name=slot.name,
                    snap=snap,
                    diag=diag,
                    control_port=self.control_port,
                    state_dir=str(self.state_dir),
                )
                verified.append(snap)
        if not verified:
            return None
        verified.sort(
            key=lambda s: (
                -int(s["scores"]["upgrade"]["total"]),
                tier_rank.get(str(s.get("tls_tier")), 9),
                s["guidance"]["tier_rank"],
            )
        )
        return verified[0]

    def overview(self) -> dict[str, Any]:
        self.tuning.reload_if_changed()
        line_snaps: list[dict[str, Any]] = []
        verified_lines: list[dict[str, Any]] = []
        for slot in self.lines.values():
            snap = slot.snapshot()
            diag = dict(snap.get("diagnostics") or {})
            last_r = str(snap.get("last_reason") or "").lower()
            if slot.name == "ngrok" and "coexistence_conflict" in last_r:
                diag["coexistence_conflict"] = True
            elif slot.name == "tailscale_funnel" and "all_funnel_ports_occupied" in last_r:
                diag["all_funnel_ports_occupied"] = True
            elif slot.name == "custom_domain" and "preferred_bind_port_in_use" in last_r:
                diag["port_in_use_conflict"] = True
            snap["scores"] = compute_line_scores(slot.name, diag)
            snap["guidance"] = build_line_guidance(
                line_name=slot.name,
                snap=snap,
                diag=diag,
                control_port=self.control_port,
                state_dir=str(self.state_dir),
            )
            line_snaps.append(snap)
            if snap["ready_verified"] and snap["public_url"]:
                verified_lines.append(snap)

        # Counterfactual World-Modulated Order (F10):
        # Strictly descending by (feasibility_v5 T>SUSP>F, effective_cold, upgrade_total, tier_rank)
        line_snaps.sort(
            key=lambda s: (
                -int(s["scores"]["effective"]["feasibility_rank"]),
                -int(s["scores"]["effective"]["effective_cold"]),
                -int(s["scores"]["upgrade"]["total"]),
                int(s["guidance"]["tier_rank"]),
            )
        )

        # Primary selection among READY_VERIFIED: prefer highest upgrade quality S_upg (secure+fast+stable),
        # then self > provider_edge > untrusted_relay!
        tier_rank = {"self": 0, "provider_edge": 1, "untrusted_relay": 2}
        verified_lines.sort(
            key=lambda s: (
                -int(s["scores"]["upgrade"]["total"]),
                tier_rank.get(str(s.get("tls_tier")), 9),
                s["guidance"]["tier_rank"],
            )
        )

        primary = verified_lines[0] if verified_lines else None
        standbys = verified_lines[1:] if len(verified_lines) > 1 else []
        primary_name = primary["name"] if primary else None
        standby_names = {s["name"] for s in standbys}

        for snap in line_snaps:
            if snap["name"] == primary_name:
                snap["fallback_role"] = "primary"
            elif snap["name"] in standby_names:
                snap["fallback_role"] = "hot_standby"
            elif snap["running"]:
                snap["fallback_role"] = "probing"
            else:
                snap["fallback_role"] = "standby_idle"

        station_snap = self.station.snapshot()
        station_snap["station_mode"] = self.station_mode
        station_snap["active_engine"] = self.active_engine
        station_snap["external_upstream_url"] = self.external_upstream_url
        station_snap["builtin_available"] = True
        station_snap["has_builtin_key"] = bool(self._builtin_access_token)
        if self._builtin_mcp is not None:
            agy_st = self._builtin_mcp.agy_manager.status()
            station_snap["agy_cli"] = {
                "installed": bool(agy_st.get("installed")),
                "version": str(agy_st.get("version") or ""),
                "default_mode": str(agy_st.get("default_mode") or "accept-edits"),
                "active_tasks": int(agy_st.get("active_tasks") or 0),
            }
            ext_st = self._builtin_mcp.browser_ext.status()
            station_snap["browser"] = {
                "default_route": str(self._builtin_mcp.default_browser_route),
                "cdp_port": int(self._builtin_mcp.browser_cdp.cdp_port),
                "ext_connected": bool(ext_st.get("connected")),
                "ext_ws_port": int(ext_st.get("ws_port") or 0),
                "ext_authorized_tabs": int(ext_st.get("authorized_tabs_count") or 0),
                "ext_paused": bool(ext_st.get("paused")),
                "extension_dir": str(ROOT_DIR / "browser_extension"),
            }
        channels_ok = len(verified_lines) > 0
        verified_endpoints = [
            {
                "name": s["name"],
                "public_url": s["public_url"],
                "tls_tier": s["tls_tier"],
                "latency_ms": s["latency_ms"],
                "role": "primary" if idx == 0 else f"fallback_{idx}",
                "edge_header_name": (
                    s.get("extra_status", {}).get("header_name")
                    if s["name"] == "custom_domain" and s.get("extra_status", {}).get("auth_mode") == "header_token"
                    else None
                ),
            }
            for idx, s in enumerate(verified_lines)
        ]

        # Build prompt_freshness signature & primary/standby decoupled transparency (zero secrets!)
        sig_pairs: list[tuple[str, str]] = []
        active_urls: list[str] = []
        seen_active_urls: set[str] = set()
        for s in verified_lines:
            lname = str(s["name"])
            if lname == "ssh_backup" and "ssh_backup" in self.lines and hasattr(self.lines["ssh_backup"].runner, "active_endpoints"):
                ssh_active = self.lines["ssh_backup"].runner.active_endpoints()
                if ssh_active:
                    for ep in ssh_active:
                        u = str(ep.get("url") or "").strip().rstrip("/")
                        if u:
                            sig_pairs.append(("ssh_backup", u))
                            if u not in seen_active_urls:
                                seen_active_urls.add(u)
                                active_urls.append(u)
                    continue
            u = str(s.get("public_url") or "").strip().rstrip("/")
            if u:
                sig_pairs.append((lname, u))
                if u not in seen_active_urls:
                    seen_active_urls.add(u)
                    active_urls.append(u)
        sig_pairs = sorted(set(sig_pairs))
        endpoints_signature = hashlib.sha256(
            json.dumps(sig_pairs, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]

        primary_line_name: str | None = str(primary["name"]) if primary else None
        primary_url_str: str | None = str(primary["public_url"]).strip().rstrip("/") if (primary and primary.get("public_url")) else None

        ssh_snap = next((s for s in line_snaps if s["name"] == "ssh_backup"), None)
        ssh_extra = (ssh_snap.get("extra_status") or {}) if ssh_snap else {}
        primary_sig_tuple: list[str] = []
        if primary_line_name and primary_url_str:
            primary_sig_tuple = [primary_line_name, primary_url_str]
            if primary_line_name == "ssh_backup":
                primary_tok_fp = str(ssh_extra.get("primary_slot_token_fp") or "").strip()
                if primary_tok_fp:
                    primary_sig_tuple.append(primary_tok_fp)

        primary_signature = (
            hashlib.sha256(
                json.dumps([primary_sig_tuple], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest()[:16]
            if primary_sig_tuple
            else ""
        )
        standby_pairs = sorted(
            {
                (ln, u)
                for (ln, u) in sig_pairs
                if not (ln == primary_line_name and u == primary_url_str)
            }
        )
        standby_signature = (
            hashlib.sha256(
                json.dumps(standby_pairs, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest()[:16]
            if standby_pairs
            else ""
        )

        probing_lines = [s["name"] for s in line_snaps if s["running"] and not (s["ready_verified"] and s["public_url"])]
        ready_lines = [s["name"] for s in verified_lines]
        silver_slot_count = int(ssh_extra.get("slot_count") or 1) if ssh_snap else 0
        silver_active_slots = int(ssh_extra.get("active_slot_count") or 0) if ssh_snap else 0
        silver_expired_count = int(ssh_extra.get("expired_count") or 0) if ssh_snap else 0
        silver_rotation_count = int(ssh_extra.get("rotation_count") or 0) if ssh_snap else 0
        silver_last_rotated_epoch = int(ssh_extra.get("last_rotated_epoch") or 0) if ssh_snap else 0
        silver_line_epoch = int(ssh_extra.get("line_epoch") or 0) if ssh_snap else 0
        silver_running = bool(ssh_snap and ssh_snap.get("running"))
        pending_peer_or_slot = bool(probing_lines) or bool(silver_running and silver_active_slots < silver_slot_count)

        # Primary-scoped provider & rotation count (strictly decoupled from standby slot churn!)
        if primary_line_name == "ssh_backup":
            primary_provider: str | None = str(
                ssh_extra.get("primary_slot_provider") or ssh_extra.get("provider") or "ssh_backup"
            )
            primary_rotation_count = int(ssh_extra.get("primary_slot_rotation_count") or 0)
        elif primary_line_name:
            primary_provider = primary_line_name
            primary_rotation_count = 0
        else:
            primary_provider = None
            primary_rotation_count = 0

        # Standby bounded countdown (e.g. Pinggy 60m hot standby when CF Quick is primary)
        standby_countdown: dict[str, Any] | None = None
        if primary_line_name != "ssh_backup" and ssh_snap and ssh_snap.get("running"):
            for sl in (ssh_extra.get("slots") or []):
                if (
                    isinstance(sl, dict)
                    and sl.get("running")
                    and sl.get("public_url")
                    and sl.get("expected_lifetime_s") is not None
                ):
                    standby_countdown = {
                        "label": f"{sl.get('provider') or 'ssh_backup'} ({sl.get('slot_id') or 'slot_0'})",
                        "provider": sl.get("provider"),
                        "kind": "bounded_countdown",
                        "uptime_s": sl.get("uptime_s"),
                        "expected_lifetime_s": sl.get("expected_lifetime_s"),
                        "remaining_s": sl.get("remaining_s"),
                        "hard_remaining_s": sl.get("hard_remaining_s"),
                        "next_rotate_in_s": sl.get("next_rotate_in_s"),
                    }
                    break

        # Honest primary_countdown structured descriptor (zero fabricated countdowns!)
        running_total = sum(1 for s in line_snaps if s["running"])
        if primary is None:
            primary_countdown: dict[str, Any] = {
                "line": None,
                "provider": None,
                "label": "",
                "kind": "reconnecting" if running_total > 0 else "idle",
                "uptime_s": None,
                "expected_lifetime_s": None,
                "remaining_s": None,
                "hard_remaining_s": None,
                "next_rotate_in_s": None,
                "next_event": "none",
                "standby_countdown": None,
            }
        elif primary_line_name == "ssh_backup":
            p_exp = ssh_extra.get("primary_expected_lifetime_s")
            p_up = ssh_extra.get("primary_uptime_s")
            p_rem = ssh_extra.get("primary_remaining_s")
            p_hard = ssh_extra.get("primary_hard_remaining_s")
            p_rot = ssh_extra.get("primary_next_rotate_in_s")
            if p_exp is not None:
                p_kind = "bounded_countdown"
                p_next_ev = "proactive_rotate" if p_rot is not None else "session_limit"
            else:
                p_kind = "dynamic_event"
                p_next_ev = "none"
            primary_countdown = {
                "line": "ssh_backup",
                "provider": primary_provider,
                "label": f"OpenSSH ({primary_provider})",
                "kind": p_kind,
                "uptime_s": p_up,
                "expected_lifetime_s": p_exp,
                "remaining_s": p_rem,
                "hard_remaining_s": p_hard,
                "next_rotate_in_s": p_rot,
                "next_event": p_next_ev,
                "standby_countdown": None,
            }
        elif primary_line_name == "cloudflared":
            cf_mode = str((primary.get("diagnostics") or {}).get("mode") or "quick").lower()
            is_fixed = cf_mode == "named"
            primary_countdown = {
                "line": "cloudflared",
                "provider": "cloudflared",
                "label": "Cloudflare Named" if is_fixed else "Cloudflare Quick",
                "kind": "fixed_domain" if is_fixed else "session_unbounded",
                "uptime_s": primary.get("uptime_s"),
                "expected_lifetime_s": None,
                "remaining_s": None,
                "hard_remaining_s": None,
                "next_rotate_in_s": None,
                "next_event": "none",
                "standby_countdown": standby_countdown,
            }
        elif primary_line_name in ("tailscale_funnel", "custom_domain"):
            primary_countdown = {
                "line": primary_line_name,
                "provider": primary_line_name,
                "label": "Tailscale Funnel" if primary_line_name == "tailscale_funnel" else "Custom Domain",
                "kind": "fixed_domain",
                "uptime_s": primary.get("uptime_s"),
                "expected_lifetime_s": None,
                "remaining_s": None,
                "hard_remaining_s": None,
                "next_rotate_in_s": None,
                "next_event": "none",
                "standby_countdown": standby_countdown,
            }
        elif primary_line_name == "devtunnel":
            dt_fixed = bool((primary.get("diagnostics") or {}).get("tunnel_id"))
            primary_countdown = {
                "line": "devtunnel",
                "provider": "devtunnel",
                "label": "Microsoft Dev Tunnels",
                "kind": "fixed_domain" if dt_fixed else "session_unbounded",
                "uptime_s": primary.get("uptime_s"),
                "expected_lifetime_s": None,
                "remaining_s": None,
                "hard_remaining_s": None,
                "next_rotate_in_s": None,
                "next_event": "none",
                "standby_countdown": standby_countdown,
            }
        elif primary_line_name == "zrok":
            zr_fixed = bool((primary.get("diagnostics") or {}).get("share_name"))
            primary_countdown = {
                "line": "zrok",
                "provider": "zrok",
                "label": "zrok",
                "kind": "fixed_domain" if zr_fixed else "session_unbounded",
                "uptime_s": primary.get("uptime_s"),
                "expected_lifetime_s": None,
                "remaining_s": None,
                "hard_remaining_s": None,
                "next_rotate_in_s": None,
                "next_event": "none",
                "standby_countdown": standby_countdown,
            }
        else:
            ng_static = bool((primary.get("diagnostics") or {}).get("static_domain"))
            primary_countdown = {
                "line": primary_line_name,
                "provider": primary_line_name,
                "label": primary_line_name or "",
                "kind": "fixed_domain" if ng_static else "session_unbounded",
                "uptime_s": primary.get("uptime_s"),
                "expected_lifetime_s": None,
                "remaining_s": None,
                "hard_remaining_s": None,
                "next_rotate_in_s": None,
                "next_event": "none",
                "standby_countdown": standby_countdown,
            }

        agg_inband = self.hub.aggregate_inband_delivery("ssh_backup")
        inband_delivered_line_epoch = int(agg_inband.get("delivered_line_epoch") or 0)
        inband_deliveries_count = int(agg_inband.get("deliveries_count") or 0)
        latest_inband_delivered = bool(silver_line_epoch > 0 and inband_delivered_line_epoch >= silver_line_epoch)

        snap_by_name = {s["name"]: s for s in line_snaps}
        with self._state_lock:
            wave_names = [ln for ln in self._connect_wave_lines if ln in snap_by_name]
            settle_until = self._connect_settle_until_mono
        wave_total = len(wave_names)
        wave_settled = 0
        for ln in wave_names:
            ls = snap_by_name[ln]
            if not ls["running"]:
                wave_settled += 1
            elif ls["ready_verified"] and ls["public_url"]:
                if ln == "ssh_backup":
                    if silver_active_slots >= silver_slot_count:
                        wave_settled += 1
                else:
                    wave_settled += 1
        now_m = time.monotonic()
        all_wave_done = (wave_total == 0) or (wave_settled >= wave_total)
        settling = bool(now_m < settle_until and pending_peer_or_slot and not all_wave_done)
        settle_remaining_s = round(max(0.0, settle_until - now_m), 1) if settling else 0.0

        # Real-time connected vs trying lifetime comparison (gives user honest basis on whether waiting is worthwhile)
        def _classify_non_ssh_lifetime(ls: dict[str, Any]) -> tuple[str, int, str]:
            ln = str(ls["name"])
            d = ls.get("diagnostics") or {}
            if ln == "cloudflared":
                if str(d.get("mode") or "quick").lower() == "named":
                    return "fixed_domain", 4, "Cloudflare Named"
                return "session_unbounded", 3, "Cloudflare Quick"
            if ln == "tailscale_funnel":
                return "fixed_domain", 4, "Tailscale Funnel"
            if ln == "devtunnel":
                if d.get("tunnel_id"):
                    return "fixed_domain", 4, "Microsoft Dev Tunnels"
                return "session_unbounded", 3, "Microsoft Dev Tunnels"
            if ln == "zrok":
                if d.get("share_name"):
                    return "fixed_domain", 4, "zrok Reserved"
                return "session_unbounded", 3, "zrok"
            if ln == "custom_domain":
                return "fixed_domain", 4, "Custom Domain"
            if ln == "ngrok":
                if d.get("static_domain"):
                    return "fixed_domain", 4, "ngrok Static"
                return "session_unbounded", 3, "ngrok"
            return "session_unbounded", 3, ln

        def _classify_ssh_provider_lifetime(prov_n: str) -> tuple[str, int, str, float | None, float]:
            if prov_n == "a.pinggy.io":
                return "bounded_countdown", 2, "a.pinggy.io", 3600.0, 3000.0
            return "dynamic_event", 1, "localhost.run", None, 0.0

        sc_connected: list[dict[str, Any]] = []
        sc_trying: list[dict[str, Any]] = []
        for ls in line_snaps:
            ln = str(ls["name"])
            if ln == "ssh_backup":
                if not ls["running"]:
                    continue
                slots_list = list(ssh_extra.get("slots") or [])
                cfg_prov = str(ssh_extra.get("provider") or "auto")
                pareto_order = ("a.pinggy.io", "localhost.run") if cfg_prov == "auto" else (cfg_prov,)
                for sl in slots_list:
                    if not isinstance(sl, dict):
                        continue
                    p_name = str(sl.get("provider") or pareto_order[0])
                    lk, lr, lbl, exp_s, rot_s = _classify_ssh_provider_lifetime(p_name)
                    sl_url = str(sl.get("public_url") or "").strip().rstrip("/")
                    if sl.get("running") and sl_url and ls["ready_verified"]:
                        sc_connected.append(
                            {
                                "line": "ssh_backup",
                                "slot_id": sl.get("slot_id"),
                                "provider": p_name,
                                "label": lbl,
                                "url": sl_url,
                                "host": urllib.parse.urlsplit(sl_url).hostname or sl_url,
                                "lifetime_kind": lk,
                                "lifetime_rank": lr,
                                "expected_lifetime_s": sl.get("expected_lifetime_s", exp_s),
                                "remaining_s": sl.get("remaining_s"),
                                "hard_remaining_s": sl.get("hard_remaining_s"),
                            }
                        )
                    else:
                        sc_trying.append(
                            {
                                "line": "ssh_backup",
                                "slot_id": sl.get("slot_id"),
                                "provider": p_name,
                                "label": lbl,
                                "lifetime_kind": lk,
                                "lifetime_rank": lr,
                                "expected_lifetime_s": exp_s,
                                "proactive_rotate_s": rot_s,
                            }
                        )
                # Include planned unspawned slot(s) during stagger warmup
                for miss_idx in range(len(slots_list), silver_slot_count):
                    p_name = pareto_order[miss_idx % len(pareto_order)]
                    lk, lr, lbl, exp_s, rot_s = _classify_ssh_provider_lifetime(p_name)
                    sc_trying.append(
                        {
                            "line": "ssh_backup",
                            "slot_id": f"slot_{miss_idx}",
                            "provider": p_name,
                            "label": lbl,
                            "lifetime_kind": lk,
                            "lifetime_rank": lr,
                            "expected_lifetime_s": exp_s,
                            "proactive_rotate_s": rot_s,
                        }
                    )
            else:
                lk, lr, lbl = _classify_non_ssh_lifetime(ls)
                u = str(ls.get("public_url") or "").strip().rstrip("/")
                if ls["ready_verified"] and u:
                    sc_connected.append(
                        {
                            "line": ln,
                            "slot_id": None,
                            "provider": ln,
                            "label": lbl,
                            "url": u,
                            "host": urllib.parse.urlsplit(u).hostname or u,
                            "lifetime_kind": lk,
                            "lifetime_rank": lr,
                            "expected_lifetime_s": None,
                            "remaining_s": None,
                            "hard_remaining_s": None,
                        }
                    )
                elif ls["running"]:
                    sc_trying.append(
                        {
                            "line": ln,
                            "slot_id": None,
                            "provider": ln,
                            "label": lbl,
                            "lifetime_kind": lk,
                            "lifetime_rank": lr,
                            "expected_lifetime_s": None,
                            "proactive_rotate_s": None,
                        }
                    )

        sc_connected.sort(key=lambda x: -int(x["lifetime_rank"]))
        sc_trying.sort(key=lambda x: -int(x["lifetime_rank"]))
        best_conn_rank = max((int(c["lifetime_rank"]) for c in sc_connected), default=0)
        best_try_rank = max((int(t["lifetime_rank"]) for t in sc_trying), default=0)
        settle_comparison = {
            "connected": sc_connected,
            "trying": sc_trying,
            "best_connected_rank": best_conn_rank,
            "best_trying_rank": best_try_rank,
            "wait_upgrades_lifetime": bool(best_try_rank > best_conn_rank),
        }

        prompt_freshness = {
            "endpoints_signature": endpoints_signature,
            "primary_line": primary_line_name,
            "primary_provider": primary_provider,
            "primary_url": primary_url_str,
            "primary_signature": primary_signature,
            "standby_signature": standby_signature,
            "active_urls": active_urls,
            "primary_rotation_count": primary_rotation_count,
            "primary_countdown": primary_countdown,
            "settle_comparison": settle_comparison,
            "ready_count": len(verified_lines),
            "running_count": running_total,
            "pending_peer_or_slot": pending_peer_or_slot,
            "last_rotated_epoch": silver_last_rotated_epoch,
            "silver_line_epoch": silver_line_epoch,
            "silver_active_slots": silver_active_slots,
            "silver_expired_count": silver_expired_count,
            "silver_rotation_count": silver_rotation_count,
            "inband_delivered_line_epoch": inband_delivered_line_epoch,
            "inband_deliveries_count": inband_deliveries_count,
            "latest_inband_delivered": latest_inband_delivered,
            "settling": settling,
            "settle_remaining_s": settle_remaining_s,
            "wave_total": wave_total,
            "wave_settled": wave_settled,
            "probing_lines": probing_lines,
            "ready_lines": ready_lines,
        }

        return {
            "version": (ROOT_DIR / "VERSION").read_text(encoding="utf-8").strip() if (ROOT_DIR / "VERSION").is_file() else "0.1.0",
            "control_port": self.control_port,
            "data_dir": str(self.state_dir),
            "ui_enabled": bool(self.ui_enabled),
            "ui_lang": self.resolve_ui_lang(),
            "loopback_only": not channels_ok,
            "stages": {
                "ingress": "OK" if channels_ok else "DEGRADED",
                "ingress_reason": "ready_verified" if channels_ok else "no_public_ingress",
                "handshake": "OK" if station_snap["registered_ready"] else "DEGRADED",
                "station": "OK" if station_snap["registered_ready"] else "DEGRADED",
            },
            "epochs": self.epochs.snapshot(),
            "primary_public_url": primary["public_url"] if primary else None,
            "primary_tls_tier": primary["tls_tier"] if primary else None,
            "verified_endpoints": verified_endpoints,
            "prompt_freshness": prompt_freshness,
            "agent_presence": self.agent_presence_snapshot(include_recent=True),
            "fallback_summary": {
                "primary_line": primary_name,
                "primary_url": primary["public_url"] if primary else None,
                "standby_urls": [s["public_url"] for s in standbys],
                "ready_count": len(verified_lines),
                "running_count": sum(1 for s in line_snaps if s["running"]),
                "total_lines": len(line_snaps),
                "has_hot_standby": len(standbys) > 0,
            },
            "lines": line_snaps,
            "missing_lines": list(self.missing_lines),
            "handshake": {
                "transport": self.bus.transport.snapshot(),
                "entities": self.bus.list_entities(),
                "recent_route_events": self.bus.recent_route_events(),
                "audit_tail": self.bus.audit_tail(),
            },
            "station": station_snap,
            "plugins_installed": [],  # K_plug = ∅ proves zero-plugin completeness
        }

    def _format_engine_label(self, eff_lang: str) -> str:
        if eff_lang == "en":
            return (
                "Local Windows MCP Service"
                if self.active_engine == "builtin"
                else "Local External MCP Service (" + self.station.upstream_url + ")"
            )
        return (
            "本地 Windows MCP 服务"
            if self.active_engine == "builtin"
            else "本地外部 MCP 服务 (" + self.station.upstream_url + ")"
        )

    def _current_initial_line_epochs(self, verified_eps: list[dict[str, Any]]) -> dict[str, int]:
        initial_line_epochs: dict[str, int] = {}
        if any(e.get("name") == "ssh_backup" for e in verified_eps):
            ssh_slot_ep = self.lines.get("ssh_backup")
            if ssh_slot_ep is not None and hasattr(ssh_slot_ep.runner, "line_epoch"):
                ep_num = int(ssh_slot_ep.runner.line_epoch())
                if ep_num >= 0:
                    initial_line_epochs["ssh_backup"] = ep_num
        return initial_line_epochs

    def build_skill_doc(self, lang: str | None = None) -> str:
        """Build the post-auth zero-secret skill document served via `X-Core-Bootstrap: skill_doc`."""
        ov = self.overview()
        verified_eps = ov.get("verified_endpoints") or []
        req_lang = (lang or "").strip().lower()
        eff_lang = req_lang if req_lang in ("zh", "en") else self.resolve_ui_lang()["effective"]
        return build_gemini_agent_skill_doc(
            initial_line_epochs=self._current_initial_line_epochs(verified_eps) or None,
            client_tuning=self.tuning.client_values(),
            engine_label=self._format_engine_label(eff_lang),
            lang=eff_lang,
        )

    def build_prompt(self, key_hint: str | None = None, *, lang: str | None = None) -> dict[str, Any]:
        ov = self.overview()
        verified_eps = ov.get("verified_endpoints") or []
        req_lang = (lang or "").strip().lower()
        eff_lang = req_lang if req_lang in ("zh", "en") else self.resolve_ui_lang()["effective"]
        if key_hint is None:
            key_hint = "<ENTER_YOUR_ACCESS_KEY>" if eff_lang == "en" else "<在此填入你的访问密钥>"

        def _live_ssh_endpoints() -> list[dict[str, Any]]:
            ssh_slot = self.lines.get("ssh_backup")
            if ssh_slot is None:
                return []
            if hasattr(ssh_slot.runner, "active_endpoints"):
                eps = ssh_slot.runner.active_endpoints()
                if eps:
                    return eps
            u = ssh_slot.runner.public_url() if hasattr(ssh_slot.runner, "public_url") else None
            tok = ssh_slot.runner.current_ephemeral_token() if hasattr(ssh_slot.runner, "current_ephemeral_token") else None
            if u:
                return [{"slot_id": "slot_0", "url": u, "key": tok or "", "line": "ssh_backup", "tls_tier": "untrusted_relay"}]
            return []

        # Pair per-endpoint scoped tokens (Fork 3 -> B2 / F5 / F13) for BOTH Primary and Fallbacks,
        # and expand ALL active dual-slot endpoints of `ssh_backup` (slot_0 + slot_1) with their own sshtok_*.
        def _live_custom_domain_edge_auth() -> tuple[str | None, str | None]:
            cd_slot = self.lines.get("custom_domain")
            if cd_slot is None:
                return None, None
            cfg = getattr(cd_slot.runner, "config", None)
            if cfg is None or getattr(cfg, "auth_mode", "none") != "header_token":
                return None, None
            hname = str(getattr(cfg, "header_name", "") or "").strip()
            gtok = str(getattr(cfg, "gateway_token", "") or "").strip()
            if hname and gtok:
                return hname, gtok
            return None, None

        primary_public_url: str | None = ov["primary_public_url"]
        primary_scoped_key: str | None = None
        primary_line: str | None = verified_eps[0].get("name") if verified_eps else None
        primary_slot_id: str | None = None
        primary_edge_header: str | None = None
        primary_edge_key: str | None = None
        fallbacks: list[dict[str, Any]] = []

        if verified_eps and verified_eps[0].get("name") == "custom_domain":
            primary_edge_header, primary_edge_key = _live_custom_domain_edge_auth()

        if verified_eps and verified_eps[0].get("name") == "ssh_backup":
            ssh_eps = _live_ssh_endpoints()
            if ssh_eps:
                primary_public_url = ssh_eps[0]["url"]
                primary_scoped_key = ssh_eps[0].get("key") or None
                primary_slot_id = ssh_eps[0].get("slot_id")
                for extra_slot in ssh_eps[1:]:
                    fallbacks.append(
                        {
                            "name": "ssh_backup",
                            "line": "ssh_backup",
                            "slot_id": extra_slot.get("slot_id"),
                            "public_url": extra_slot["url"],
                            "tls_tier": "untrusted_relay",
                            "scoped_key": extra_slot.get("key") or "",
                        }
                    )

        for ep in verified_eps[1:]:
            if ep.get("name") == "ssh_backup":
                ssh_eps = _live_ssh_endpoints()
                if ssh_eps:
                    for s_ep in ssh_eps:
                        fallbacks.append(
                            {
                                "name": "ssh_backup",
                                "line": "ssh_backup",
                                "slot_id": s_ep.get("slot_id"),
                                "public_url": s_ep["url"],
                                "tls_tier": "untrusted_relay",
                                "scoped_key": s_ep.get("key") or "",
                            }
                        )
                    continue
            ep_copy = dict(ep)
            ep_copy.setdefault("line", ep_copy.get("name"))
            if ep.get("name") == "custom_domain":
                cd_hdr, cd_tok = _live_custom_domain_edge_auth()
                if cd_hdr:
                    ep_copy["edge_header_name"] = cd_hdr
                if cd_tok:
                    ep_copy["edge_key"] = cd_tok
            fallbacks.append(ep_copy)

        eng_label = self._format_engine_label(eff_lang)
        prompt_text = build_gemini_agent_invitation(
            public_url=primary_public_url,
            key_placeholder_or_value=key_hint,
            primary_scoped_key=primary_scoped_key,
            primary_line=primary_line,
            primary_slot_id=primary_slot_id,
            primary_edge_header=primary_edge_header,
            primary_edge_key=primary_edge_key,
            ready_verified=not ov["loopback_only"],
            tls_tier=ov["primary_tls_tier"] or "provider_edge",
            station_ready=ov["station"]["registered_ready"],
            fallback_endpoints=fallbacks,
            renew_verify_key=self._get_renew_hmac_key() if verified_eps else "",
            engine_label=eng_label,
            lang=eff_lang,
        )
        has_up_bearer = self.station.get_upstream_bearer() is not None
        ssh_in_verified = any(ep.get("name") == "ssh_backup" for ep in verified_eps)
        ssh_failover_armed = (not ssh_in_verified) or has_up_bearer
        return {
            "ready": bool(primary_public_url and ov["station"]["registered_ready"]),
            "lang": eff_lang,
            "prompt_stage": "invitation",
            "skill_doc_bootstrap": "POST /mcp (X-Core-Bootstrap: skill_doc)",
            "public_url": primary_public_url,
            "fallback_urls": [f["public_url"] for f in fallbacks],
            "endpoints_signature": (ov.get("prompt_freshness") or {}).get("endpoints_signature", ""),
            "active_engine": self.active_engine,
            "has_local_upstream_bearer": has_up_bearer,
            "ssh_failover_armed": ssh_failover_armed,
            "tls_tier": ov["primary_tls_tier"],
            "prompt": prompt_text,
        }

    def stop_all(self) -> None:
        for slot in self.lines.values():
            try:
                slot.prober.stop()
                slot.stop()
            except Exception:
                pass
        if self._builtin_mcp is not None:
            try:
                self._builtin_mcp.stop()
            except Exception:
                pass


class ControlPlaneServer:
    """Loopback-only HTTP/1.1 Control Plane enforcing R_loopback 6-way guard."""

    def __init__(self, runtime: CoreRuntime, *, bind_port: int | None = None, serve_ui: bool = True) -> None:
        self.runtime = runtime
        self.bind_port = runtime.control_port if bind_port is None else int(bind_port)
        self.serve_ui = bool(serve_ui)
        self.runtime.ui_enabled = bool(self.serve_ui and (UI_DIR / "index.html").is_file())
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._panel_auth_lock = threading.Lock()
        self._panel_tickets: dict[str, float] = {}
        self._panel_cookies: dict[str, float] = {}

    def _mint_panel_ticket(self) -> str:
        now = time.monotonic()
        tkt = "tkt_" + secrets.token_urlsafe(24)
        with self._panel_auth_lock:
            expired = [k for k, exp in self._panel_tickets.items() if exp <= now]
            for k in expired:
                self._panel_tickets.pop(k, None)
            if len(self._panel_tickets) >= 32:
                self._panel_tickets.clear()
            self._panel_tickets[tkt] = now + 30.0
        return tkt

    def _extract_panel_cookie(self, handler: BaseHTTPRequestHandler) -> str:
        raw = str(handler.headers.get("Cookie") or "")
        for part in raw.split(";"):
            kv = part.strip()
            if kv.startswith("gpc_panel="):
                return kv[len("gpc_panel="):].strip()
        return ""

    def _mint_panel_cookie_locked(self, now: float) -> str:
        expired = [k for k, exp in self._panel_cookies.items() if exp <= now]
        for k in expired:
            self._panel_cookies.pop(k, None)
        if len(self._panel_cookies) >= 32:
            self._panel_cookies.clear()
        ck = secrets.token_urlsafe(24)
        self._panel_cookies[ck] = now + 86400.0
        return ck

    def _claim_panel_session(self, handler: BaseHTTPRequestHandler, ticket: str) -> tuple[bool, str | None]:
        now = time.monotonic()
        tkt = (ticket or "").strip()
        ck_in = self._extract_panel_cookie(handler)
        hdr_tok = (handler.headers.get("X-Core-Token") or "").strip()
        with self._panel_auth_lock:
            if tkt:
                exp = self._panel_tickets.pop(tkt, None)
                if exp is not None and exp > now:
                    ck = self._mint_panel_cookie_locked(now)
                    return True, ck
                return False, None
            if hdr_tok and hmac.compare_digest(hdr_tok, self.runtime.session_token):
                ck = self._mint_panel_cookie_locked(now)
                return True, ck
            if ck_in:
                exp = self._panel_cookies.get(ck_in)
                if exp is not None and exp > now:
                    self._panel_cookies[ck_in] = now + 86400.0
                    return True, None
        return False, None

    def start(self) -> int:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                parent._handle(self, "GET")

            def do_POST(self) -> None:
                parent._handle(self, "POST")

            def do_PATCH(self) -> None:
                parent._handle(self, "PATCH")

        class _Reusable(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = (os.name != "nt")

            def server_bind(self) -> None:
                if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                super().server_bind()

        # Coexistence Race #2 (F9): if another tunnel/app occupies `bind_port` (e.g. 18095),
        # auto-shift cleanly across +1..+20 (and finally ephemeral 0) instead of crashing!
        if self.bind_port == 0:
            self._httpd = _Reusable(("127.0.0.1", 0), Handler)
        else:
            bound_srv: ThreadingHTTPServer | None = None
            last_os_err: OSError | None = None
            for cand_port in list(range(self.bind_port, min(65535, self.bind_port + 21))) + [0]:
                try:
                    bound_srv = _Reusable(("127.0.0.1", cand_port), Handler)
                    break
                except OSError as exc:
                    last_os_err = exc
                    continue
            if bound_srv is None:
                raise last_os_err or OSError(f"control_plane_bind_failed:{self.bind_port}")
            self._httpd = bound_srv
        self.bind_port = int(self._httpd.server_address[1])
        self.runtime.control_port = self.bind_port
        self.runtime.bus.transport.address = f"127.0.0.1:{self.bind_port}"
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="core-control-plane",
            daemon=True,
        )
        self._thread.start()
        return self.bind_port

    def stop(self) -> None:
        with self._panel_auth_lock:
            self._panel_tickets.clear()
            self._panel_cookies.clear()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except OSError:
                pass
            self._httpd = None

    def _handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        raw_path = handler.path or "/"
        clean_path = raw_path.split("?", 1)[0]
        peer_ip = handler.client_address[0] if handler.client_address else ""

        # Public loopback static UI + /health + app identity icons + ticket claim enforce 5-way DNS-Rebinding guard
        is_ui_or_health = (
            method == "GET"
            and clean_path
            in (
                "/",
                "/health",
                "/ui/app.js",
                "/favicon.svg",
                "/icon.png",
                "/manifest.json",
            )
        ) or (method == "POST" and clean_path == "/api/panel/claim-ticket")
        ok, reason = check_loopback_zero_trust(
            peer_ip=peer_ip,
            headers=handler.headers,
            raw_path=raw_path,
            expected_token=self.runtime.session_token,
            require_token=not is_ui_or_health,
        )
        if not ok:
            code = 401 if reason == "missing_or_invalid_session_token" else 403
            send_json_framed(handler, code, {"ok": False, "error": reason}, drain_before_send=True)
            return

        if method == "GET" and clean_path == "/health":
            ov = self.runtime.overview()
            send_json_framed(
                handler,
                200,
                {
                    "ok": True,
                    "role": "control_plane",
                    "loopback_only": ov["loopback_only"],
                    "stages": ov["stages"],
                    "epochs": ov["epochs"],
                    "agent_presence": self.runtime.agent_presence_snapshot(include_recent=False),
                },
                drain_before_send=True,
            )
            return

        if method == "GET" and clean_path == "/":
            index_file = UI_DIR / "index.html"
            if (not self.serve_ui) or (not index_file.is_file()):
                send_json_framed(
                    handler,
                    200,
                    {
                        "ok": True,
                        "role": "control_plane",
                        "ui_enabled": False,
                        "api_endpoints": [
                            "/health",
                            "/api/overview",
                            "/api/prompt",
                            "/api/tuning",
                            "/api/tuning/reset",
                            "/api/tuning/reload",
                            "/api/topology",
                            "/api/agent-log",
                            "/api/agent-log/clear",
                            "/api/station/rotate-builtin-key",
                            "/api/ingress/fallback-start",
                            "/api/ingress/disconnect-all",
                            "/api/ingress/probe-all",
                        ],
                    },
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            html = index_file.read_text(encoding="utf-8")
            lang_info = self.runtime.resolve_ui_lang()
            eff_lang = lang_info["effective"]
            lang_mode = "manual" if lang_info["configured"] in ("zh", "en") else "auto"
            # Multi-user local isolation: NEVER embed the session token in unauthenticated GET / HTML!
            # Launchers mint a single-use 30s ticket via POST /api/panel/bootstrap-ticket and claim via /api/panel/claim-ticket.
            html = html.replace("__CORE_SESSION_TOKEN__", "")
            html = html.replace("__CORE_DEFAULT_LANG__", lang_info["system_default"])
            html = html.replace("__CORE_UI_LANG__", eff_lang)
            html = html.replace("__CORE_UI_LANG_MODE__", lang_mode)
            html = html.replace("__CORE_HTML_LANG__", "zh-CN" if eff_lang == "zh" else "en")
            send_bytes_framed(
                handler,
                200,
                "text/html; charset=utf-8",
                html.encode("utf-8"),
                extra_headers={
                    "Cache-Control": "no-store",
                    "X-Frame-Options": "DENY",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
                },
            )
            return

        if method == "GET" and clean_path == "/ui/app.js":
            app_js_file = UI_DIR / "app.js"
            if (not self.serve_ui) or (not app_js_file.is_file()):
                send_json_framed(handler, 404, {"ok": False, "error": "ui_disabled_or_absent"})
                return
            js = app_js_file.read_bytes()
            send_bytes_framed(
                handler,
                200,
                "application/javascript; charset=utf-8",
                js,
                extra_headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
            )
            return

        if method == "GET" and clean_path == "/favicon.svg":
            svg_p = ASSETS_DIR / "gemini_pc_core.svg"
            if svg_p.is_file():
                send_bytes_framed(handler, 200, "image/svg+xml; charset=utf-8", svg_p.read_bytes())
                return

        if method == "GET" and clean_path == "/icon.png":
            png_p = ASSETS_DIR / "gemini_pc_core.png"
            if png_p.is_file():
                send_bytes_framed(handler, 200, "image/png", png_p.read_bytes())
                return

        if method == "GET" and clean_path == "/manifest.json":
            send_json_framed(
                handler,
                200,
                {
                    "name": "Gemini PC Core",
                    "short_name": "GeminiPC",
                    "start_url": "/",
                    "display": "standalone",
                    "background_color": "#FBF6EC",
                    "theme_color": "#D96B27",
                    "icons": [{"src": "/icon.png", "sizes": "256x256", "type": "image/png"}],
                },
            )
            return

        body, err_code, err_reason, force_close = read_bounded_body(handler)
        if err_code is not None:
            send_json_framed(handler, err_code, {"ok": False, "error": err_reason}, force_close=force_close)
            return
        payload: dict[str, Any] = {}
        if body:
            try:
                parsed = json.loads(body.decode("utf-8", "replace"))
                if isinstance(parsed, dict):
                    payload = parsed
            except ValueError:
                send_json_framed(handler, 400, {"ok": False, "error": "invalid_json"})
                return

        if method == "GET" and clean_path == "/api/overview":
            send_json_framed(handler, 200, redact_object(self.runtime.overview()))
            return

        if method == "GET" and clean_path == "/api/tuning":
            self.runtime.tuning.reload_if_changed()
            send_json_framed(handler, 200, redact_object(self.runtime.tuning.snapshot()))
            return

        if method in ("POST", "PATCH") and clean_path == "/api/tuning":
            try:
                res = self.runtime.tuning.update(payload)
                send_json_framed(handler, 200, redact_object(res))
            except ValueError as exc:
                send_json_framed(handler, 400, {"ok": False, "error": str(exc)})
            return

        if method == "POST" and clean_path == "/api/tuning/reset":
            try:
                keys = payload.get("keys") if isinstance(payload, dict) else None
                res = self.runtime.tuning.reset(keys=keys)
                send_json_framed(handler, 200, redact_object(res))
            except ValueError as exc:
                send_json_framed(handler, 400, {"ok": False, "error": str(exc)})
            return

        if method == "POST" and clean_path == "/api/tuning/reload":
            res = self.runtime.tuning.reload_if_changed(force=True)
            send_json_framed(handler, 200, redact_object(res))
            return

        if method == "GET" and clean_path == "/api/topology":
            ver_txt = (ROOT_DIR / "VERSION").read_text(encoding="utf-8").strip() if (ROOT_DIR / "VERSION").is_file() else None
            send_json_framed(handler, 200, redact_object(self.runtime.hub.topology(hub_version=ver_txt)))
            return

        if method == "GET" and clean_path == "/api/agent-log":
            send_json_framed(handler, 200, redact_object(self.runtime.get_agent_access_log()))
            return

        if method == "POST" and clean_path == "/api/agent-log/clear":
            send_json_framed(handler, 200, self.runtime.clear_agent_access_log())
            return

        if method == "GET" and clean_path == "/api/prompt":
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(raw_path).query)
            q_lang = (qs.get("lang", [""])[0] or "").strip().lower()
            send_json_framed(handler, 200, self.runtime.build_prompt(lang=q_lang if q_lang in ("zh", "en") else None))
            return

        if method == "POST" and clean_path == "/api/ui/prefs":
            try:
                lang_res = self.runtime.set_ui_lang(str(payload.get("lang") or ""))
            except ValueError as exc:
                send_json_framed(handler, 400, {"ok": False, "error": str(exc)})
                return
            send_json_framed(handler, 200, {"ok": True, "ui_lang": lang_res})
            return

        if method == "POST" and clean_path == "/api/station/register":
            if payload.get("upstream_url"):
                self.runtime.external_upstream_url = str(payload["upstream_url"]).strip().rstrip("/")
            ok_r, r_msg, r_data = self.runtime.register_station_auto()
            # Never return raw secrets in generic overview, only explicitly requested mint result
            send_json_framed(handler, 200 if ok_r else 502, {"ok": ok_r, "reason": r_msg, "active_engine": self.runtime.active_engine, "data": r_data})
            return

        if method == "POST" and clean_path == "/api/station/mode":
            try:
                ok_m, m_msg, m_data = self.runtime.set_station_mode(
                    str(payload.get("mode") or "auto"),
                    external_upstream_url=payload.get("upstream_url"),
                )
            except Exception as exc:
                send_json_framed(handler, 400, {"ok": False, "error": str(exc)})
                return
            send_json_framed(handler, 200 if ok_m else 502, {"ok": ok_m, "reason": m_msg, "mode": self.runtime.station_mode, "active_engine": self.runtime.active_engine, "data": m_data})
            return

        if method == "POST" and clean_path == "/api/panel/claim-ticket":
            tkt = str(payload.get("ticket") or "")
            ok_claim, new_ck = self._claim_panel_session(handler, tkt)
            if not ok_claim:
                send_json_framed(
                    handler,
                    401,
                    {"ok": False, "error": "panel_auth_required"},
                    extra_headers={"Cache-Control": "no-store"},
                )
                return
            xh: dict[str, str] = {"Cache-Control": "no-store"}
            if new_ck:
                xh["Set-Cookie"] = f"gpc_panel={new_ck}; HttpOnly; SameSite=Strict; Path=/"
            send_json_framed(
                handler,
                200,
                {"ok": True, "session_token": self.runtime.session_token},
                extra_headers=xh,
            )
            return

        if method == "POST" and clean_path == "/api/panel/bootstrap-ticket":
            tkt = self._mint_panel_ticket()
            send_json_framed(
                handler,
                200,
                {"ok": True, "ticket": tkt, "expires_in_s": 30},
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if method == "POST" and clean_path == "/api/station/reveal-builtin-key":
            send_json_framed(handler, 200, self.runtime.reveal_builtin_key())
            return

        if method == "POST" and clean_path == "/api/station/rotate-builtin-key":
            send_json_framed(handler, 200, self.runtime.rotate_builtin_key())
            return

        if method == "GET" and clean_path == "/api/browser/extension":
            builtin = self.runtime._ensure_builtin_started()
            st = builtin.browser_ext.status()
            send_json_framed(
                handler,
                200,
                {
                    "ok": True,
                    "ws_port": int(st.get("ws_port") or 0),
                    "connected": bool(st.get("connected")),
                    "extension_dir": str(ROOT_DIR / "browser_extension"),
                    "pairing_token": builtin.browser_ext.pairing_token,
                    "status": st,
                },
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if method == "POST" and clean_path == "/api/browser/extension/rotate-token":
            builtin = self.runtime._ensure_builtin_started()
            new_tok = builtin.browser_ext.rotate_token()
            send_json_framed(
                handler,
                200,
                {
                    "ok": True,
                    "rotated": True,
                    "ws_port": int(builtin.browser_ext.bound_port or builtin.browser_ext.ws_port),
                    "pairing_token": new_tok,
                },
                extra_headers={"Cache-Control": "no-store"},
            )
            return

        if method == "POST" and clean_path == "/api/station/set-upstream-bearer":
            self.runtime.station.set_upstream_bearer(str(payload.get("bearer") or ""))
            send_json_framed(handler, 200, {"ok": True, "has_local_upstream_bearer": self.runtime.station.get_upstream_bearer() is not None})
            return

        if method == "POST" and clean_path == "/api/ingress/fallback-start":
            res = self.runtime.start_fallback_cascade(
                include_ssh_auto_pin=bool(payload.get("include_ssh_auto_pin", True))
            )
            send_json_framed(handler, 200, {"ok": True, "results": res})
            return

        if method == "POST" and clean_path == "/api/ingress/probe-all":
            res = self.runtime.probe_all_running()
            send_json_framed(handler, 200, {"ok": True, "probed": res})
            return

        if method == "POST" and clean_path == "/api/ingress/disconnect-all":
            res = self.runtime.stop_all_ingress()
            send_json_framed(
                handler,
                200,
                {
                    "ok": True,
                    "stopped": res,
                    "builtin_key_rotated": bool(self.runtime._last_disconnect_rotated_key),
                },
            )
            return

        if method == "POST" and clean_path.startswith("/api/lines/"):
            parts = clean_path.strip("/").split("/")
            if len(parts) == 4:
                _, _, line_name, action = parts
                slot = self.runtime.lines.get(line_name)
                if slot is None:
                    send_json_framed(handler, 404, {"ok": False, "error": f"line_not_installed:{line_name}"})
                    return
                try:
                    if action == "start":
                        res = slot.start()
                        send_json_framed(handler, 200, {"ok": True, "line": res})
                        return
                    if action == "stop":
                        res = slot.stop()
                        send_json_framed(handler, 200, {"ok": True, "line": res})
                        return
                    if action == "probe":
                        res = slot.probe_now()
                        send_json_framed(handler, 200, {"ok": True, "line": res})
                        return
                    if action == "configure":
                        res = self.runtime.configure_line(line_name, payload)
                        send_json_framed(handler, 200, {"ok": True, "line": res})
                        return
                    if action == "pin-and-start" and line_name == "ssh_backup":
                        res = self.runtime.pin_and_start_ssh(payload)
                        send_json_framed(handler, 200, {"ok": True, **res})
                        return
                    if action == "generate-token" and line_name == "custom_domain":
                        res = self.runtime.generate_custom_domain_token()
                        send_json_framed(handler, 200, {"ok": True, **res})
                        return
                    send_json_framed(handler, 404, {"ok": False, "error": "unknown_line_action"})
                    return
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                    return
                except Exception as exc:
                    send_json_framed(handler, 400, {"ok": False, "error": str(exc)})
                    return

        send_json_framed(handler, 404, {"ok": False, "error": "not_found"})
