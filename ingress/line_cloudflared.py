"""AST-isolated `cloudflared` ingress channel line (Spec 01).

Zero imports from sibling line modules (`line_ssh_backup`, `line_ngrok`) or legacy repos.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from core.config_redact import atomic_write_text

LINE_NAME = "cloudflared"
TLS_TIER = "provider_edge"

QUICK_URL_RE = re.compile(
    r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com\b",
    re.IGNORECASE,
)
RATE_LIMIT_RE = re.compile(r"(?:status\s*429|too many requests|rate\s*limit|provisioning failed)", re.IGNORECASE)


_CLOUDFLARED_VALID_CACHE: dict[tuple[str, int, int], bool] = {}
_CLOUDFLARED_CACHE_LOCK = threading.Lock()


def _is_valid_cloudflared_candidate(path: Path) -> bool:
    """Verify binary exists, >64 KiB, starts with MZ on Windows, and exits 0 on `--version`."""
    cache_key: tuple[str, int, int] | None = None
    try:
        if not path.is_file():
            return False
        st = path.stat()
        if st.st_size <= 65536:
            return False
        cache_key = (str(path), int(st.st_size), int(st.st_mtime_ns))
        with _CLOUDFLARED_CACHE_LOCK:
            cached = _CLOUDFLARED_VALID_CACHE.get(cache_key)
        if cached is not None:
            return cached
        if os.name == "nt":
            with path.open("rb") as fp:
                if fp.read(2) != b"MZ":
                    with _CLOUDFLARED_CACHE_LOCK:
                        _CLOUDFLARED_VALID_CACHE[cache_key] = False
                    return False
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
        proc = subprocess.run(
            [str(path), "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
            creationflags=create_no_window,
        )
        ok = proc.returncode == 0
    except OSError:
        ok = False
    except Exception:
        return False
    if cache_key is not None:
        with _CLOUDFLARED_CACHE_LOCK:
            _CLOUDFLARED_VALID_CACHE[cache_key] = ok
    return ok


def find_cloudflared_binary() -> str | None:
    found = shutil.which("cloudflared")
    if found and _is_valid_cloudflared_candidate(Path(found)):
        return found
    local_app = os.environ.get("LOCALAPPDATA") or ""
    candidates = [
        Path(__file__).resolve().parent.parent.parent / "runtime" / "bin" / "cloudflared.exe",
        Path(r"C:\Program Files (x86)\cloudflared\cloudflared.exe"),
        Path(r"C:\Program Files\cloudflared\cloudflared.exe"),
    ]
    if local_app:
        candidates.insert(0, Path(local_app) / "GeminiPCCore" / "runtime" / "bin" / "cloudflared.exe")
    for cand in candidates:
        if _is_valid_cloudflared_candidate(cand):
            return str(cand)
    return None


@dataclass
class CloudflaredLineConfig:
    mode: str = "quick"  # "quick" | "named"
    named_tunnel_token: str | None = None
    named_public_url: str | None = None
    protocol: str = "http2"
    cooldown_s: float = 300.0


class CloudflaredLine:
    """Isolated cloudflared tunnel runner (`start`, `stop`, `status`)."""

    name = LINE_NAME
    tls_tier = TLS_TIER

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int,
        config: CloudflaredLineConfig | None = None,
        popen_fn: Callable[..., Any] | None = None,
        binary_path: str | None = None,
        clock: Callable[[], float] | None = None,
        on_url_discovered: Callable[[str], None] | None = None,
        auto_reconnect: bool | None = None,
        reconnect_base_s: float = 3.0,
        reconnect_max_s: float = 30.0,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or CloudflaredLineConfig()
        self._popen = popen_fn or subprocess.Popen
        self._binary_override = binary_path
        self._clock = clock or time.monotonic
        self._on_url = on_url_discovered
        self._auto_reconnect = (popen_fn is None) if auto_reconnect is None else bool(auto_reconnect)
        self._reconnect_base_s = max(0.02, float(reconnect_base_s))
        self._reconnect_max_s = max(self._reconnect_base_s, float(reconnect_max_s))
        self._lock = threading.RLock()
        self._proc: Any = None
        self._reader: threading.Thread | None = None
        self._reconnect_thread: threading.Thread | None = None
        self._reconnect_attempts: int = 0
        self._stopping = threading.Event()
        self._public_url: str | None = None
        self._last_error: str = ""
        self._last_exit_code: int | None = None
        self._cooldown_until: float = 0.0
        self._telemetry_path = self.state_dir / "state" / "line_cloudflared_telemetry.json"

    def configure(
        self,
        *,
        mode: str | None = None,
        named_public_url: str | None = None,
        named_tunnel_token: str | None = None,
        clear_token: bool = False,
        protocol: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if mode is not None:
                m = mode.strip().lower()
                if m not in ("quick", "named"):
                    raise ValueError("invalid_cloudflared_mode")
                self.config.mode = m
            if named_public_url is not None:
                u = named_public_url.strip().rstrip("/")
                if u:
                    if not u.lower().startswith("https://") or any(c.isspace() for c in u):
                        raise ValueError("named_public_url_must_be_https")
                    self.config.named_public_url = u
                else:
                    self.config.named_public_url = None
            if clear_token:
                self.config.named_tunnel_token = None
            elif named_tunnel_token is not None and named_tunnel_token.strip():
                self.config.named_tunnel_token = named_tunnel_token.strip()
            if protocol is not None:
                p = protocol.strip().lower()
                if p not in ("http2", "quic"):
                    raise ValueError("invalid_cloudflared_protocol")
                self.config.protocol = p
            self._persist_telemetry()
            return self.status()

    def diagnostics(self) -> dict[str, Any]:
        exe = self._binary_override or find_cloudflared_binary()
        now = self._clock()
        with self._lock:
            rem = max(0, int(self._cooldown_until - now))
            return {
                "binary_installed": bool(exe),
                "binary_path": exe,
                "winget_available": bool(shutil.which("winget")),
                "mode": self.config.mode,
                "protocol": self.config.protocol,
                "named_public_url": self.config.named_public_url,
                "has_named_token": bool((self.config.named_tunnel_token or "").strip()),
                "cooldown_remaining_s": rem,
            }

    def _persist_telemetry(self) -> None:
        snap = {
            "line": self.name,
            "tls_tier": self.tls_tier,
            "mode": self.config.mode,
            "public_url": self._public_url,
            "last_error": self._last_error,
            "last_exit_code": self._last_exit_code,
        }
        try:
            atomic_write_text(self._telemetry_path, json.dumps(snap, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass

    def start(self) -> dict[str, Any]:
        now = self._clock()
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self.status()
            if now < self._cooldown_until:
                rem = int(self._cooldown_until - now) + 1
                self._last_error = f"rate_limit_cooldown:{rem}s"
                self._persist_telemetry()
                raise RuntimeError(self._last_error)

        exe = self._binary_override or find_cloudflared_binary()
        if not exe:
            with self._lock:
                self._last_error = "cloudflared_binary_not_found"
                self._persist_telemetry()
            raise RuntimeError("cloudflared_binary_not_found")

        mode = (self.config.mode or "quick").strip().lower()
        env: dict[str, str] | None = None
        if mode == "named":
            tok = (self.config.named_tunnel_token or "").strip()
            if not tok:
                raise RuntimeError("named_tunnel_token_missing")
            env = dict(os.environ)
            env["TUNNEL_TOKEN"] = tok  # NEVER pass tunnel token on argv
            argv = [exe, "tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:0", "run"]
        else:
            argv = [
                exe,
                "tunnel",
                "--no-autoupdate",
                "--metrics",
                "127.0.0.1:0",
                "--protocol",
                self.config.protocol or "http2",
                "--url",
                f"http://127.0.0.1:{self.local_port}",
            ]

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        with self._lock:
            self._stopping.clear()
            self._last_error = ""
            self._last_exit_code = None
            self._public_url = (
                self.config.named_public_url.rstrip("/")
                if mode == "named" and self.config.named_public_url
                else None
            )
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
            self._persist_telemetry()
            return self.status()

    def _watch_output(self, proc: Any) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            for line in stream:
                with self._lock:
                    if self._stopping.is_set() or self._proc is not proc:
                        break
                if RATE_LIMIT_RE.search(line):
                    with self._lock:
                        if self._proc is not proc:
                            break
                        self._cooldown_until = self._clock() + self.config.cooldown_s
                        self._last_error = "http_429_rate_limited"
                        self._persist_telemetry()
                m = QUICK_URL_RE.search(line)
                if m:
                    url = m.group(0).rstrip("/")
                    notify = False
                    with self._lock:
                        if self._proc is not proc:
                            break
                        if self._public_url != url:
                            self._public_url = url
                            self._reconnect_attempts = 0
                            notify = True
                            self._persist_telemetry()
                    if notify and self._on_url is not None:
                        try:
                            self._on_url(url)
                        except Exception:
                            pass
        rc = proc.wait()
        should_reconnect = False
        backoff_s = self._reconnect_base_s
        with self._lock:
            if self._proc is not proc:
                return
            self._last_exit_code = rc
            if not self._stopping.is_set():
                if (self.config.mode or "quick").strip().lower() == "quick":
                    self._public_url = None
                if rc != 0:
                    self._last_error = f"exited_code_{rc}"
                if self._auto_reconnect and self._clock() >= self._cooldown_until:
                    backoff_s = min(
                        self._reconnect_max_s,
                        self._reconnect_base_s * (2 ** min(self._reconnect_attempts, 4)),
                    )
                    self._reconnect_attempts += 1
                    should_reconnect = True
            self._persist_telemetry()
        if should_reconnect:
            self._schedule_reconnect(backoff_s)

    def _schedule_reconnect(self, delay_s: float) -> None:
        def _worker() -> None:
            if self._stopping.wait(delay_s):
                return
            with self._lock:
                if self._stopping.is_set():
                    return
                if self._proc is not None and self._proc.poll() is None:
                    return
                if self._clock() < self._cooldown_until:
                    return
            try:
                self.start()
            except Exception as exc:
                with self._lock:
                    self._last_error = f"reconnect_failed:{exc}"
                    self._persist_telemetry()

        with self._lock:
            if self._stopping.is_set():
                return
            t = threading.Thread(target=_worker, name="cloudflared-reconnect", daemon=True)
            self._reconnect_thread = t
            t.start()

    def stop(self) -> None:
        self._stopping.set()
        with self._lock:
            proc = self._proc
            reader = self._reader
            reconn = self._reconnect_thread
            self._proc = None
            self._reader = None
            self._reconnect_thread = None
            self._reconnect_attempts = 0
            self._public_url = None
            self._persist_telemetry()
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        for th in (reader, reconn):
            if th is not None and th is not threading.current_thread():
                try:
                    th.join(timeout=1.5)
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
                "mode": self.config.mode,
                "named_public_url": self.config.named_public_url,
                "has_named_token": bool((self.config.named_tunnel_token or "").strip()),
                "running": alive,
                "pid": getattr(self._proc, "pid", None) if alive else None,
                "local_port": self.local_port,
                "public_url": self._public_url,
                "last_error": self._last_error,
                "last_exit_code": self._last_exit_code,
                "auto_reconnect": self._auto_reconnect,
                "reconnect_attempts": self._reconnect_attempts,
            }
