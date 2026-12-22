"""AST-isolated OpenZiti `zrok` ingress channel line (Module M25).

Zero imports from sibling line modules (`line_cloudflared`, `line_ssh_backup`,
`line_tailscale_funnel`, `line_devtunnel`, `line_ngrok`, `line_custom_domain`)
or legacy repos. Supports BOTH zrok v1.x (`zrok share reserved ... --override-endpoint`)
and zrok v2.x (`zrok2 share public ... --headless -n <name>`) with 5 GB/day free hosted
bandwidth (no credit card required).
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

LINE_NAME = "zrok"
TLS_TIER = "provider_edge"
ZROK_URL_RE = re.compile(r"https://[a-z0-9][a-z0-9.-]*\.zrok\.io(?::\d+)?", re.IGNORECASE)
SHARE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9:._-]{1,78}[a-z0-9]$", re.IGNORECASE)


def find_zrok_binary() -> str | None:
    """Locate `zrok2` or `zrok` executable on Windows without mutating host PATH."""
    for cmd in ("zrok2", "zrok"):
        found = shutil.which(cmd)
        if found:
            return found
    local_app = os.environ.get("LOCALAPPDATA") or ""
    if local_app:
        for direct in (
            Path(local_app) / "Microsoft" / "WinGet" / "Links" / "zrok2.exe",
            Path(local_app) / "Microsoft" / "WinGet" / "Links" / "zrok.exe",
            Path(local_app) / "zrok" / "zrok2.exe",
            Path(local_app) / "zrok" / "zrok.exe",
            Path(local_app) / "Programs" / "zrok" / "zrok2.exe",
            Path(local_app) / "Programs" / "zrok" / "zrok.exe",
        ):
            if direct.is_file():
                return str(direct)
        winget_dir = Path(local_app) / "Microsoft" / "WinGet" / "Packages"
        if winget_dir.is_dir():
            for pat in ("OpenZiti.zrok*/**/zrok2.exe", "OpenZiti.zrok*/**/zrok.exe"):
                for cand in winget_dir.glob(pat):
                    if cand.is_file():
                        return str(cand)
    for home_cand in (
        Path.home() / ".zrok2" / "zrok2.exe",
        Path.home() / ".zrok" / "zrok.exe",
    ):
        if home_cand.is_file():
            return str(home_cand)
    return None


def _has_zrok_environment_file() -> bool:
    """Boolean-only check for an enabled zrok environment file (NEVER reads/exposes zrok_token)."""
    for env_path in (
        Path.home() / ".zrok2" / "environment.json",
        Path.home() / ".zrok" / "environment.json",
    ):
        try:
            if env_path.is_file() and env_path.stat().st_size > 16:
                return True
        except OSError:
            continue
    return False


@dataclass
class ZrokLineConfig:
    share_name: str | None = None


class ZrokLine:
    """Isolated OpenZiti `zrok` runner supporting v1.x reserved shares & v2.x named shares."""

    name = LINE_NAME
    tls_tier = TLS_TIER

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int = 0,
        config: ZrokLineConfig | None = None,
        popen_fn: Callable[..., Any] | None = None,
        run_fn: Callable[..., Any] | None = None,
        binary_path: str | None = None,
        on_url_discovered: Callable[[str], None] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or ZrokLineConfig()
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
        self._telemetry_path = self.state_dir / "state" / "line_zrok_telemetry.json"

    def set_local_port(self, port: int) -> None:
        with self._lock:
            self.local_port = int(port)

    def configure(self, *, share_name: str | None = None) -> dict[str, Any]:
        with self._lock:
            if share_name is not None:
                sn = str(share_name).strip()
                if not sn:
                    self.config.share_name = None
                else:
                    if not SHARE_NAME_RE.match(sn):
                        raise ValueError("invalid_zrok_share_name")
                    self.config.share_name = sn
            self._persist()
            return self.status()

    def _detect_major_version(self, exe: str) -> int:
        base = Path(exe).name.lower()
        if base.startswith("zrok2"):
            return 2
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = self._run(
                [exe, "version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                creationflags=creationflags,
            )
            out = ((getattr(proc, "stdout", "") or "") + " " + (getattr(proc, "stderr", "") or "")).lower()
            if re.search(r"\bv?2\.\d+", out):
                return 2
        except Exception:
            pass
        return 1

    def _probe_enabled(self, exe: str) -> bool:
        """Read-only check whether zrok environment is enabled (zero token exposure)."""
        if self._binary_override is None and _has_zrok_environment_file():
            return True
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = self._run(
                [exe, "status"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                creationflags=creationflags,
            )
            out = ((getattr(proc, "stdout", "") or "") + " " + (getattr(proc, "stderr", "") or "")).lower()
            if "not enabled" in out or "uninitialized" in out or "unable to load" in out:
                return False
            if getattr(proc, "returncode", 1) == 0 and (
                "account token" in out or "ziti identity" in out or "enabled" in out or "api endpoint" in out
            ):
                return True
        except Exception:
            pass
        return _has_zrok_environment_file() if self._binary_override is None else False

    def diagnostics(self) -> dict[str, Any]:
        exe = self._binary_override or find_zrok_binary()
        enabled = False
        major = 1
        if exe:
            major = self._detect_major_version(exe)
            enabled = self._probe_enabled(exe)
        with self._lock:
            sn = self.config.share_name
            last_err = self._last_error
        return {
            "binary_installed": bool(exe),
            "binary_path": exe,
            "cli_major_version": major if exe else None,
            "enabled": enabled,
            "share_name": sn,
            "explicitly_configured": bool(sn),
            "last_error": last_err,
        }

    def start(self) -> dict[str, Any]:
        if self.local_port <= 0:
            raise RuntimeError("zrok_requires_local_port")
        exe = self._binary_override or find_zrok_binary()
        if not exe:
            raise FileNotFoundError("zrok_binary_not_found")
        if not self._probe_enabled(exe):
            with self._lock:
                self._last_error = "zrok_not_enabled_run_zrok_enable"
                self._persist()
            raise RuntimeError("zrok_not_enabled: run 'zrok enable <token>' first")

        major = self._detect_major_version(exe)
        target = f"http://127.0.0.1:{self.local_port}"
        with self._lock:
            sn = self.config.share_name

        if sn:
            if major >= 2:
                argv = [exe, "share", "public", target, "--headless", "-n", sn]
            else:
                argv = [exe, "share", "reserved", sn, "--override-endpoint", target, "--headless"]
        else:
            argv = [exe, "share", "public", target, "--headless"]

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
                if "not enabled" in low or "no environment" in low or "enable your environment" in low:
                    with self._lock:
                        if self._proc is proc:
                            self._last_error = "zrok_not_enabled_run_zrok_enable"
                            self._persist()
                elif "limit" in low or "bandwidth" in low or "quota" in low or "exceeded" in low:
                    with self._lock:
                        if self._proc is proc:
                            self._last_error = "zrok_daily_quota_exceeded"
                            self._persist()
                elif "not found" in low or "unauthorized" in low or "404" in low:
                    with self._lock:
                        if self._proc is proc:
                            self._last_error = "zrok_share_name_not_found"
                            self._persist()

                m = ZROK_URL_RE.search(line)
                if m:
                    url = m.group(0).rstrip("/.,;)")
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
                "share_name": self.config.share_name,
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
