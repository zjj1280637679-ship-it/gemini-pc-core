"""AST-isolated `ngrok` ingress channel line (Spec 01).

Zero imports from sibling line modules (`line_cloudflared`, `line_ssh_backup`, `line_custom_domain`)
or legacy repos. Passes `NGROK_AUTHTOKEN` strictly via subprocess env (NEVER on argv).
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

LINE_NAME = "ngrok"
TLS_TIER = "provider_edge"
NGROK_URL_RE = re.compile(r"https://[a-z0-9.\-]+\.ngrok(?:-free)?\.(?:app|dev|io)\b", re.IGNORECASE)
DOMAIN_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{1,120}[a-z0-9])$", re.IGNORECASE)
NGROK_ERR_RE = re.compile(r"(ERR_NGROK_\d+)", re.IGNORECASE)


def find_ngrok_binary() -> str | None:
    found = shutil.which("ngrok")
    if found:
        return found
    local_app = os.environ.get("LOCALAPPDATA") or ""
    if local_app:
        for direct in (
            Path(local_app) / "Microsoft" / "WinGet" / "Links" / "ngrok.exe",
            Path(local_app) / "ngrok" / "ngrok.exe",
        ):
            if direct.is_file():
                return str(direct)
        winget_dir = Path(local_app) / "Microsoft" / "WinGet" / "Packages"
        if winget_dir.is_dir():
            for cand in winget_dir.glob("Ngrok.Ngrok*/ngrok.exe"):
                if cand.is_file():
                    return str(cand)
    return None


def _has_system_ngrok_authtoken() -> bool:
    """Boolean-only check for an existing authtoken in standard ngrok.yml (NEVER reads/exposes value)."""
    cands: list[Path] = []
    local_app = os.environ.get("LOCALAPPDATA") or ""
    if local_app:
        cands.append(Path(local_app) / "ngrok" / "ngrok.yml")
    cands.append(Path.home() / ".config" / "ngrok" / "ngrok.yml")
    for p in cands:
        try:
            if not p.is_file():
                continue
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if s.startswith("authtoken:"):
                    val = s.split(":", 1)[1].strip().strip("\"'")
                    if len(val) >= 8:
                        return True
        except OSError:
            continue
    return False


@dataclass
class NgrokLineConfig:
    authtoken: str | None = None
    static_domain: str | None = None
    region: str | None = None


class NgrokLine:
    """Isolated ngrok runner supporting optional env authtoken + static domain."""

    name = LINE_NAME
    tls_tier = TLS_TIER

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int,
        config: NgrokLineConfig | None = None,
        popen_fn: Callable[..., Any] | None = None,
        binary_path: str | None = None,
        on_url_discovered: Callable[[str], None] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or NgrokLineConfig()
        self._popen = popen_fn or subprocess.Popen
        self._binary_override = binary_path
        self._on_url = on_url_discovered
        self._lock = threading.RLock()
        self._proc: Any = None
        self._reader: threading.Thread | None = None
        self._stopping = threading.Event()
        self._public_url: str | None = None
        self._last_error: str = ""
        self._telemetry_path = self.state_dir / "state" / "line_ngrok_telemetry.json"

    def configure(
        self,
        *,
        authtoken: str | None = None,
        clear_token: bool = False,
        static_domain: str | None = None,
        region: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if clear_token:
                self.config.authtoken = None
            elif authtoken is not None and authtoken.strip():
                self.config.authtoken = authtoken.strip()
            if static_domain is not None:
                raw_dom = static_domain.strip()
                if raw_dom.lower().startswith("https://"):
                    raw_dom = raw_dom[8:]
                raw_dom = raw_dom.strip("/")
                if raw_dom:
                    if not DOMAIN_HOST_RE.match(raw_dom) or "." not in raw_dom:
                        raise ValueError("invalid_ngrok_static_domain")
                    self.config.static_domain = raw_dom
                else:
                    self.config.static_domain = None
            if region is not None:
                reg = region.strip().lower()
                if reg and reg not in ("us", "eu", "ap", "au", "sa", "jp", "in"):
                    raise ValueError("invalid_ngrok_region")
                self.config.region = reg or None
            self._persist()
            return self.status()

    def diagnostics(self) -> dict[str, Any]:
        exe = self._binary_override or find_ngrok_binary()
        sys_tok = _has_system_ngrok_authtoken()
        with self._lock:
            explicit_tok = bool((self.config.authtoken or "").strip() or os.environ.get("NGROK_AUTHTOKEN"))
            return {
                "binary_installed": bool(exe),
                "binary_path": exe,
                "winget_available": bool(shutil.which("winget")),
                "static_domain": self.config.static_domain,
                "region": self.config.region,
                "has_authtoken": bool(explicit_tok or sys_tok),
                "has_system_authtoken": sys_tok,
                "explicitly_configured": bool((self.config.authtoken or "").strip() or self.config.static_domain),
            }

    def start(self) -> dict[str, Any]:
        exe = self._binary_override or find_ngrok_binary()
        if not exe:
            with self._lock:
                self._last_error = "ngrok_binary_not_found"
                self._persist()
            raise RuntimeError("ngrok_binary_not_found")
        argv = [exe, "http", f"http://127.0.0.1:{self.local_port}", "--log=stdout", "--log-format=logfmt"]
        env: dict[str, str] | None = None
        with self._lock:
            if self.config.static_domain:
                argv.append(f"--domain={self.config.static_domain}")
            if self.config.region:
                argv.append(f"--region={self.config.region}")
            tok = (self.config.authtoken or "").strip()
            if tok:
                env = dict(os.environ)
                env["NGROK_AUTHTOKEN"] = tok  # NEVER pass authtoken on argv
            self._stopping.clear()
            self._last_error = ""
            self._public_url = None
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self._proc = self._popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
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
                em = NGROK_ERR_RE.search(line)
                if em:
                    with self._lock:
                        if self._proc is not proc:
                            break
                        code = em.group(1).upper()
                        if code == "ERR_NGROK_108":
                            self._last_error = "coexistence_conflict:ERR_NGROK_108_another_ngrok_active"
                        elif code == "ERR_NGROK_4018":
                            self._last_error = "ngrok_authtoken_required"
                        elif code == "ERR_NGROK_105":
                            self._last_error = "ngrok_authtoken_invalid"
                        elif code == "ERR_NGROK_334":
                            self._last_error = "ngrok_static_domain_already_online"
                        else:
                            self._last_error = code
                        self._persist()
                m = NGROK_URL_RE.search(line)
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

    def _persist(self) -> None:
        try:
            atomic_write_text(
                self._telemetry_path,
                json.dumps(
                    {
                        "line": self.name,
                        "tls_tier": self.tls_tier,
                        "static_domain": self.config.static_domain,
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
                "static_domain": self.config.static_domain,
                "region": self.config.region,
                "has_authtoken": bool((self.config.authtoken or "").strip() or os.environ.get("NGROK_AUTHTOKEN")),
                "running": alive,
                "pid": getattr(self._proc, "pid", None) if alive else None,
                "local_port": self.local_port,
                "public_url": self._public_url,
                "last_error": self._last_error,
            }
