"""AST-isolated Microsoft Dev Tunnels (`devtunnel`) ingress channel line (Module M24).

Zero imports from sibling line modules (`line_cloudflared`, `line_ssh_backup`,
`line_tailscale_funnel`, `line_ngrok`, `line_zrok`, `line_custom_domain`) or legacy repos.
Supports both persistent named tunnels (`tunnel_id` + fixed local proxy port) and
quick authenticated tunnels using the standalone Windows `devtunnel.exe` CLI
(Microsoft or GitHub account, 5 GB/month free, no credit card, no VS Code required).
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

LINE_NAME = "devtunnel"
TLS_TIER = "provider_edge"
DEFAULT_BIND_PORT = 18097
DEVTUNNEL_URL_RE = re.compile(r"https://[a-z0-9][a-z0-9.-]*\.devtunnels\.ms(?::\d+)?", re.IGNORECASE)
TUNNEL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$", re.IGNORECASE)


def find_devtunnel_binary() -> str | None:
    """Locate standalone Microsoft `devtunnel.exe` without mutating host PATH."""
    found = shutil.which("devtunnel")
    if found:
        return found
    local_app = os.environ.get("LOCALAPPDATA") or ""
    if local_app:
        for direct in (
            Path(local_app) / "Microsoft" / "WinGet" / "Links" / "devtunnel.exe",
            Path(local_app) / "Programs" / "devtunnel" / "devtunnel.exe",
            Path(local_app) / "devtunnel" / "devtunnel.exe",
        ):
            if direct.is_file():
                return str(direct)
        winget_dir = Path(local_app) / "Microsoft" / "WinGet" / "Packages"
        if winget_dir.is_dir():
            for cand in winget_dir.glob("Microsoft.devtunnel*/**/devtunnel.exe"):
                if cand.is_file():
                    return str(cand)
    home_bin = Path.home() / ".local" / "bin" / "devtunnel.exe"
    if home_bin.is_file():
        return str(home_bin)
    return None


@dataclass
class DevTunnelConfig:
    tunnel_id: str | None = None
    bind_port: int = DEFAULT_BIND_PORT


class DevTunnelLine:
    """Isolated Microsoft Dev Tunnels runner (single-line stable registered route)."""

    name = LINE_NAME
    tls_tier = TLS_TIER

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int = 0,
        config: DevTunnelConfig | None = None,
        popen_fn: Callable[..., Any] | None = None,
        run_fn: Callable[..., Any] | None = None,
        binary_path: str | None = None,
        on_url_discovered: Callable[[str], None] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or DevTunnelConfig()
        self._popen = popen_fn or subprocess.Popen
        self._run = run_fn or subprocess.run
        self._binary_override = binary_path
        self._on_url = on_url_discovered
        self._lock = threading.RLock()
        self._proc: Any = None
        self._reader: threading.Thread | None = None
        self._stopping = threading.Event()
        self._public_url: str | None = None
        self._last_error: str = ""
        self._telemetry_path = self.state_dir / "state" / "line_devtunnel_telemetry.json"

    def preferred_bind_port(self) -> int:
        with self._lock:
            if self.config.tunnel_id:
                bp = int(self.config.bind_port or DEFAULT_BIND_PORT)
                if 1024 <= bp <= 65535:
                    return bp
            return 0

    def set_local_port(self, port: int) -> None:
        with self._lock:
            self.local_port = int(port)

    def configure(
        self,
        *,
        tunnel_id: str | None = None,
        bind_port: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if tunnel_id is not None:
                tid = str(tunnel_id).strip()
                if not tid:
                    self.config.tunnel_id = None
                else:
                    if not TUNNEL_ID_RE.match(tid):
                        raise ValueError("invalid_devtunnel_id_use_letters_digits_hyphens")
                    self.config.tunnel_id = tid.lower()
            if bind_port is not None:
                bp = int(bind_port)
                if not (1024 <= bp <= 65535):
                    raise ValueError("bind_port_must_be_1024_65535")
                self.config.bind_port = bp
            self._persist()
            return self.status()

    def _probe_user_login(self, exe: str) -> tuple[bool, str]:
        """Read-only `devtunnel user show --json` login probe (zero PII / zero tokens)."""
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = self._run(
                [exe, "user", "show", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                creationflags=creationflags,
            )
            out = (proc.stdout or "").strip()
            if out.startswith("{"):
                data = json.loads(out)
                if isinstance(data, dict):
                    status_s = str(data.get("status") or "").strip().lower()
                    logged = bool(
                        data.get("loggedIn")
                        or data.get("logged_in")
                        or ("logged in" in status_s and "not logged in" not in status_s)
                    )
                    provider = str(
                        data.get("provider")
                        or (data.get("user") or {}).get("provider")
                        or ""
                    ).strip()
                    if not logged and provider and status_s != "not logged in":
                        logged = True
                    return logged, provider
            low = out.lower()
            if "logged in as" in low and "not logged in" not in low:
                prov = "GitHub" if "github" in low else ("Microsoft" if "microsoft" in low else "account")
                return True, prov
        except Exception:
            pass
        return False, ""

    def _ensure_persistent_tunnel(self, exe: str, tunnel_id: str, local_port: int) -> None:
        """Idempotently ensure persistent tunnel ID + HTTP port mapping + anonymous access exist."""
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        show_res = self._run(
            [exe, "show", tunnel_id, "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            creationflags=creationflags,
        )
        if getattr(show_res, "returncode", 1) != 0:
            cr_res = self._run(
                [exe, "create", tunnel_id, "--allow-anonymous"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                creationflags=creationflags,
            )
            if getattr(cr_res, "returncode", 1) != 0:
                err_txt = ((getattr(cr_res, "stderr", "") or "") + " " + (getattr(cr_res, "stdout", "") or "")).lower()
                if "already exists" not in err_txt and "conflict" not in err_txt:
                    if "login" in err_txt or "unauthorized" in err_txt:
                        raise RuntimeError("devtunnel_login_required")
                    raise RuntimeError(f"devtunnel_create_failed:{(getattr(cr_res, 'stderr', '') or '').strip()[:120]}")

        # Ensure our local loopback port is registered on this persistent tunnel (idempotent)
        self._run(
            [exe, "port", "create", tunnel_id, "-p", str(int(local_port)), "--protocol", "http"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            creationflags=creationflags,
        )
        # Ensure anonymous access is enabled on the tunnel (idempotent)
        self._run(
            [exe, "access", "create", tunnel_id, "--anonymous"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            creationflags=creationflags,
        )

    def diagnostics(self) -> dict[str, Any]:
        exe = self._binary_override or find_devtunnel_binary()
        logged_in = False
        provider = ""
        if exe:
            logged_in, provider = self._probe_user_login(exe)
        with self._lock:
            tid = self.config.tunnel_id
            bp = int(self.config.bind_port or DEFAULT_BIND_PORT)
            last_err = self._last_error
        return {
            "binary_installed": bool(exe),
            "binary_path": exe,
            "logged_in": logged_in,
            "provider": provider or None,
            "tunnel_id": tid,
            "bind_port": bp,
            "explicitly_configured": bool(tid),
            "last_error": last_err,
        }

    def start(self) -> dict[str, Any]:
        if self.local_port <= 0:
            raise RuntimeError("devtunnel_requires_local_port")
        exe = self._binary_override or find_devtunnel_binary()
        if not exe:
            raise FileNotFoundError("devtunnel_binary_not_found")
        logged_in, _ = self._probe_user_login(exe)
        if not logged_in:
            with self._lock:
                self._last_error = "devtunnel_login_required"
                self._persist()
            raise RuntimeError("devtunnel_login_required: run 'devtunnel user login' first")

        with self._lock:
            tid = self.config.tunnel_id
        if tid:
            self._ensure_persistent_tunnel(exe, tid, self.local_port)
            argv = [exe, "host", tid]
        else:
            argv = [exe, "host", "-p", str(self.local_port), "--protocol", "http", "--allow-anonymous"]

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        with self._lock:
            self._stopping.clear()
            self._last_error = ""
            self._public_url = None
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
        return self.status()

    def _watch_output(self, proc: Any) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            for line in stream:
                with self._lock:
                    if self._stopping.is_set() or self._proc is not proc:
                        break
                low = line.lower()
                if "not logged in" in low or "login required" in low or "unauthorized" in low:
                    with self._lock:
                        if self._proc is proc:
                            self._last_error = "devtunnel_login_required"
                            self._persist()
                elif "limit" in low or "quota" in low or "maximum number of tunnels" in low:
                    with self._lock:
                        if self._proc is proc:
                            self._last_error = "devtunnel_quota_exceeded"
                            self._persist()
                elif "tunnel not found" in low:
                    with self._lock:
                        if self._proc is proc:
                            self._last_error = "devtunnel_tunnel_not_found"
                            self._persist()

                for raw_u in DEVTUNNEL_URL_RE.findall(line):
                    u_clean = raw_u.rstrip("/.,;)")
                    # Skip Microsoft's companion network inspector URL (`*-inspect.*.devtunnels.ms`)!
                    if "-inspect." in u_clean.lower():
                        continue
                    notify = False
                    with self._lock:
                        if self._proc is not proc:
                            break
                        if self._public_url != u_clean:
                            self._public_url = u_clean
                            notify = True
                            self._persist()
                    if notify and self._on_url is not None:
                        try:
                            self._on_url(u_clean)
                        except Exception:
                            pass
                    break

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
            self._proc = None
            self._reader = None
            self._public_url = None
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
                "running": alive,
                "pid": getattr(self._proc, "pid", None) if alive else None,
                "local_port": self.local_port,
                "tunnel_id": self.config.tunnel_id,
                "bind_port": int(self.config.bind_port or DEFAULT_BIND_PORT),
                "public_url": self._public_url,
                "last_error": self._last_error,
            }

    def _persist(self) -> None:
        try:
            atomic_write_text(
                self._telemetry_path,
                json.dumps(self.status(), ensure_ascii=False, indent=2) + "\n",
            )
        except OSError:
            pass
