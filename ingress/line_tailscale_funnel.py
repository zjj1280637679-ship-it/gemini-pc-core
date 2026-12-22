"""AST-isolated Tailscale Funnel (`*.ts.net`) ingress channel line (Spec 01).

Zero imports from sibling line modules (`line_cloudflared`, `line_ssh_backup`, `line_ngrok`,
`line_custom_domain`) or legacy repos.

Six-axis profile:
- Cold start: (direct=1, free=2, no_domain=2) => S_cold = 5
- Upgrade:    (secure=2, fast=2, stable=2)    => S_upg  = 6 (Total 11/12)
Uses official Let's Encrypt TLS on a permanent free `*.ts.net` hostname via Google SSO (no credit card).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from core.config_redact import atomic_write_text

LINE_NAME = "tailscale_funnel"
TLS_TIER = "provider_edge"

TS_URL_RE = re.compile(r"https://[a-z0-9](?:[a-z0-9.-]{0,120}[a-z0-9])?\.ts\.net(?::\d+)?\b", re.IGNORECASE)
TS_ENABLE_URL_RE = re.compile(r"https://login\.tailscale\.com/f/funnel[^\s\"'<>]*", re.IGNORECASE)
ALLOWED_FUNNEL_PORTS = (443, 8443, 10000)


def find_tailscale_binary() -> str | None:
    found = shutil.which("tailscale")
    if found:
        return found
    for cand in (
        Path(r"C:\Program Files\Tailscale\tailscale.exe"),
        Path(r"C:\Program Files (x86)\Tailscale\tailscale.exe"),
    ):
        if cand.is_file():
            return str(cand)
    return None


@dataclass
class TailscaleFunnelConfig:
    https_port: int = 443  # Official Tailscale Funnel supports 443, 8443, 10000


class TailscaleFunnelLine:
    """Isolated Tailscale Funnel runner (`start`, `stop`, `configure`, `diagnostics`, `status`)."""

    name = LINE_NAME
    tls_tier = TLS_TIER

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int,
        config: TailscaleFunnelConfig | None = None,
        popen_fn: Callable[..., Any] | None = None,
        run_fn: Callable[..., Any] | None = None,
        binary_path: str | None = None,
        on_url_discovered: Callable[[str], None] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or TailscaleFunnelConfig()
        self._popen = popen_fn or subprocess.Popen
        self._run = run_fn or subprocess.run
        self._binary_override = binary_path
        self._on_url = on_url_discovered
        self._lock = threading.RLock()
        self._proc: Any = None
        self._reader: threading.Thread | None = None
        self._stopping = threading.Event()
        self._public_url: str | None = None
        self._detected_dns_name: str | None = None
        self._active_https_port: int | None = None
        self._port_conflict_avoided: int | None = None
        self._funnel_enable_url: str | None = None
        self._last_error: str = ""
        self._telemetry_path = self.state_dir / "state" / "line_tailscale_funnel_telemetry.json"

    def configure(self, *, https_port: int | None = None) -> dict[str, Any]:
        with self._lock:
            if https_port is not None:
                hp = int(https_port)
                if hp not in ALLOWED_FUNNEL_PORTS:
                    raise ValueError(f"tailscale_funnel_port_must_be_in_{ALLOWED_FUNNEL_PORTS}")
                self.config.https_port = hp
            self._persist()
            return self.status()

    def _probe_tailscale_cli_status(self, exe: str) -> dict[str, Any]:
        """Read-only `tailscale status --json` check (never leaks keys)."""
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = self._run(
                [exe, "status", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                creationflags=creationflags,
            )
            if proc.returncode != 0:
                return {"logged_in": False, "backend_state": "cli_error", "dns_name": None}
            data = json.loads(proc.stdout or "{}")
            bstate = str(data.get("BackendState") or "Unknown")
            self_info = data.get("Self") if isinstance(data.get("Self"), dict) else {}
            dns_raw = str(self_info.get("DNSName") or "").strip().rstrip(".")
            dns_name = dns_raw if dns_raw.endswith(".ts.net") else None
            auth_raw = str(data.get("AuthURL") or "").strip()
            auth_url = auth_raw if auth_raw.startswith("https://") else None
            return {
                "logged_in": bstate == "Running" and bool(dns_name),
                "backend_state": bstate,
                "dns_name": dns_name,
                "auth_url": auth_url,
            }
        except Exception:
            return {"logged_in": False, "backend_state": "unreachable", "dns_name": None, "auth_url": None}

    def _format_funnel_url(self, dns_name: str, https_port: int | None = None) -> str:
        hp = int(https_port or self.config.https_port or 443)
        return f"https://{dns_name}" if hp == 443 else f"https://{dns_name}:{hp}"

    def _probe_foreign_funnel_ports(self, exe: str) -> set[int]:
        """Inspect `tailscale funnel status --json` so we NEVER overwrite another app's Funnel port."""
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        occupied: set[int] = set()
        my_target = f"127.0.0.1:{self.local_port}"
        try:
            proc = self._run(
                [exe, "funnel", "status", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                creationflags=creationflags,
            )
            if proc.returncode != 0 or not (proc.stdout or "").strip():
                return occupied
            data = json.loads(proc.stdout)
            if not isinstance(data, dict):
                return occupied
            web = data.get("Web") or {}
            if isinstance(web, dict):
                for host_port, cfg in web.items():
                    m_p = re.search(r":(\d+)$", str(host_port))
                    p_num = int(m_p.group(1)) if m_p else 443
                    if p_num not in ALLOWED_FUNNEL_PORTS:
                        continue
                    blob = json.dumps(cfg, ensure_ascii=False)
                    if my_target not in blob:
                        occupied.add(p_num)
            tcp = data.get("TCP") or {}
            if isinstance(tcp, dict):
                for k_port, cfg in tcp.items():
                    if str(k_port).isdigit() and int(k_port) in ALLOWED_FUNNEL_PORTS:
                        blob = json.dumps(cfg, ensure_ascii=False)
                        if my_target not in blob:
                            occupied.add(int(k_port))
        except Exception:
            pass
        return occupied

    def _is_our_funnel_port(self, exe: str, https_port: int) -> bool:
        """Return True ONLY if `tailscale funnel status --json` maps `https_port` to our local_port."""
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        my_target = f"127.0.0.1:{self.local_port}"
        try:
            proc = self._run(
                [exe, "funnel", "status", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                creationflags=creationflags,
            )
            if proc.returncode != 0 or not (proc.stdout or "").strip():
                return False
            data = json.loads(proc.stdout)
            if not isinstance(data, dict):
                return False
            web = data.get("Web") or {}
            if isinstance(web, dict):
                for host_port, cfg in web.items():
                    m_p = re.search(r":(\d+)$", str(host_port))
                    p_num = int(m_p.group(1)) if m_p else 443
                    if p_num == int(https_port) and my_target in json.dumps(cfg, ensure_ascii=False):
                        return True
            tcp = data.get("TCP") or {}
            if isinstance(tcp, dict):
                cfg = tcp.get(str(int(https_port)))
                if cfg is not None and my_target in json.dumps(cfg, ensure_ascii=False):
                    return True
        except Exception:
            pass
        return False

    def diagnostics(self) -> dict[str, Any]:
        exe = self._binary_override or find_tailscale_binary()
        cli_st = self._probe_tailscale_cli_status(exe) if exe else {"logged_in": False, "backend_state": "not_installed", "dns_name": None, "auth_url": None}
        with self._lock:
            if cli_st.get("dns_name"):
                self._detected_dns_name = cli_st["dns_name"]
            return {
                "binary_installed": bool(exe),
                "binary_path": exe,
                "winget_available": bool(shutil.which("winget")),
                "logged_in": bool(cli_st.get("logged_in")),
                "backend_state": cli_st.get("backend_state"),
                "dns_name": cli_st.get("dns_name"),
                "auth_url": cli_st.get("auth_url"),
                "funnel_enable_url": self._funnel_enable_url,
                "https_port": int(self.config.https_port or 443),
                "allowed_ports": list(ALLOWED_FUNNEL_PORTS),
            }

    def start(self) -> dict[str, Any]:
        exe = self._binary_override or find_tailscale_binary()
        if not exe:
            with self._lock:
                self._last_error = "tailscale_binary_not_found"
                self._persist()
            raise RuntimeError("tailscale_binary_not_found")

        cli_st = self._probe_tailscale_cli_status(exe)
        if not cli_st.get("logged_in"):
            with self._lock:
                self._last_error = f"tailscale_not_logged_in:{cli_st.get('backend_state')}"
                self._persist()
            raise RuntimeError(self._last_error)

        dns_name = str(cli_st["dns_name"])
        desired_hp = int(self.config.https_port or 443)
        foreign_ports = self._probe_foreign_funnel_ports(exe)
        hp = desired_hp
        avoided: int | None = None
        if desired_hp in foreign_ports:
            free_ports = [p for p in ALLOWED_FUNNEL_PORTS if p not in foreign_ports]
            if not free_ports:
                with self._lock:
                    self._last_error = "tailscale_all_funnel_ports_occupied_by_other_apps"
                    self._persist()
                raise RuntimeError(self._last_error)
            hp = free_ports[0]
            avoided = desired_hp
        # Foreground `tailscale funnel` (no `--bg`) cleanly withdraws exposure when stopped
        argv = [exe, "funnel", f"--https={hp}", f"http://127.0.0.1:{self.local_port}"]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        with self._lock:
            self._stopping.clear()
            self._last_error = ""
            self._funnel_enable_url = None
            self._detected_dns_name = dns_name
            self._active_https_port = hp
            self._port_conflict_avoided = avoided
            self._public_url = self._format_funnel_url(dns_name, hp)
            self._proc = self._popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
            self._reader = threading.Thread(target=self._watch_output, args=(self._proc,), daemon=True)
            self._reader.start()
            self._persist()
            url = self._public_url
        if self._on_url is not None and url:
            try:
                self._on_url(url)
            except Exception:
                pass
        return self.status()

    def _watch_output(self, proc: Any) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            for line in stream:
                with self._lock:
                    if self._stopping.is_set() or self._proc is not proc:
                        break
                low = line.lower()
                m_en = TS_ENABLE_URL_RE.search(line)
                if m_en:
                    with self._lock:
                        if self._proc is proc:
                            self._funnel_enable_url = m_en.group(0).rstrip(".,;)")
                            self._last_error = "tailscale_funnel_not_enabled_in_admin_console"
                            self._persist()
                elif "funnel is not enabled" in low or "enable funnel" in low:
                    with self._lock:
                        if self._proc is not proc:
                            break
                        self._last_error = "tailscale_funnel_not_enabled_in_admin_console"
                        self._persist()
                m = TS_URL_RE.search(line)
                if m:
                    url = m.group(0).rstrip("/")
                    notify = False
                    with self._lock:
                        if self._proc is not proc:
                            break
                        if self._public_url != url:
                            self._public_url = url
                            notify = True
                            self._persist()
                    if notify and self._on_url is not None:
                        try:
                            self._on_url(url)
                        except Exception:
                            pass
        rc = proc.wait()
        with self._lock:
            if self._proc is not proc:
                return
            if not self._stopping.is_set() and rc != 0 and not self._last_error:
                self._last_error = f"exited_code_{rc}"
            self._persist()

    def stop(self) -> None:
        self._stopping.set()
        with self._lock:
            proc = self._proc
            reader = self._reader
            active_hp = self._active_https_port
            self._proc = None
            self._reader = None
            self._public_url = None
            self._active_https_port = None
            self._persist()
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        # On Windows, TerminateProcess skips SIGINT handlers in `tailscale funnel`.
        # Explicitly turn off ONLY our own port mapping if still active (never touch foreign ports!).
        if active_hp is not None:
            exe = self._binary_override or find_tailscale_binary()
            if exe and self._is_our_funnel_port(exe, active_hp):
                try:
                    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                    self._run(
                        [exe, "funnel", f"--https={int(active_hp)}", "off"],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=3,
                        creationflags=creationflags,
                    )
                except Exception:
                    pass
        if reader is not None and reader is not threading.current_thread():
            try:
                reader.join(timeout=1.5)
            except Exception:
                pass

    def public_url(self) -> str | None:
        with self._lock:
            return self._public_url

    def status(self) -> dict[str, Any]:
        with self._lock:
            alive = self._proc is not None and self._proc.poll() is None
            return {
                "name": self.name,
                "tls_tier": self.tls_tier,
                "https_port": int(self._active_https_port or self.config.https_port or 443),
                "port_conflict_avoided": self._port_conflict_avoided,
                "dns_name": self._detected_dns_name,
                "funnel_enable_url": self._funnel_enable_url,
                "running": alive,
                "pid": getattr(self._proc, "pid", None) if alive else None,
                "local_port": self.local_port,
                "public_url": self._public_url if alive else None,
                "last_error": self._last_error,
            }

    def _persist(self) -> None:
        try:
            atomic_write_text(
                self._telemetry_path,
                json.dumps(
                    {
                        "line": self.name,
                        "tls_tier": self.tls_tier,
                        "https_port": int(self.config.https_port or 443),
                        "dns_name": self._detected_dns_name,
                        "public_url": self._public_url,
                        "last_error": self._last_error,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
            )
        except OSError:
            pass
