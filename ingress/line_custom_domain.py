"""AST-isolated Custom Domain (`self` TLS) ingress channel line (Spec 01).

Zero imports from sibling line modules (`line_cloudflared`, `line_ssh_backup`, `line_ngrok`)
or legacy repos. Supports user-owned reverse proxies (Caddy / Nginx / Frp / VPS / Cloudflare
Worker) pointing at a stable local loopback listener, with optional gateway token / header
management.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from core.config_redact import atomic_write_text

LINE_NAME = "custom_domain"
TLS_TIER = "self"

HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{2,64}$")
FORBIDDEN_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})


def validate_https_public_url(raw_url: str) -> str:
    """Strictly validate an HTTPS public URL (no http://, no credentials, no whitespace)."""
    text = (raw_url or "").strip()
    if not text:
        raise ValueError("custom_public_url_empty")
    if any(ch.isspace() for ch in text):
        raise ValueError("custom_public_url_contains_whitespace")
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme.lower() != "https":
        raise ValueError("custom_public_url_must_be_https")
    if parsed.username or parsed.password:
        raise ValueError("custom_public_url_embedded_credentials_forbidden")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in FORBIDDEN_HOSTS or "." not in host:
        raise ValueError("custom_public_url_invalid_host")
    if parsed.query or parsed.fragment:
        raise ValueError("custom_public_url_query_or_fragment_forbidden")
    port_part = f":{parsed.port}" if parsed.port and parsed.port != 443 else ""
    path_part = parsed.path.rstrip("/")
    return f"https://{host}{port_part}{path_part}"


@dataclass
class CustomDomainConfig:
    public_url: str | None = None
    bind_port: int = 18096
    auth_mode: str = "none"  # "none" | "header_token"
    header_name: str = "X-Gateway-Token"
    gateway_token: str | None = None
    proxy_note: str = ""


class CustomDomainLine:
    """Isolated custom-domain ingress runner with stable loopback port & optional edge token."""

    name = LINE_NAME
    tls_tier = TLS_TIER

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int = 18096,
        config: CustomDomainConfig | None = None,
        on_url_discovered: Callable[[str], None] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.config = config or CustomDomainConfig()
        self.local_port = int(local_port or self.config.bind_port or 18096)
        self._on_url = on_url_discovered
        self._lock = threading.RLock()
        self._running = False
        self._token_hash: str | None = None
        self._last_error = ""
        self._telemetry_path = self.state_dir / "state" / "line_custom_domain_telemetry.json"
        if self.config.gateway_token:
            self._token_hash = self._hash_token(self.config.gateway_token)

    @staticmethod
    def _hash_token(raw: str) -> str:
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def preferred_bind_port(self) -> int:
        with self._lock:
            p = int(self.config.bind_port or 0)
            return p if 1024 <= p <= 65535 else 18096

    def configure(
        self,
        *,
        public_url: str | None = None,
        bind_port: int | None = None,
        auth_mode: str | None = None,
        header_name: str | None = None,
        gateway_token: str | None = None,
        clear_token: bool = False,
        proxy_note: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if public_url is not None:
                cleaned = public_url.strip()
                self.config.public_url = validate_https_public_url(cleaned) if cleaned else None
            if bind_port is not None:
                bp = int(bind_port)
                if bp < 1024 or bp > 65535:
                    raise ValueError("bind_port_must_be_1024_to_65535")
                self.config.bind_port = bp
            if auth_mode is not None:
                am = auth_mode.strip().lower()
                if am not in ("none", "header_token"):
                    raise ValueError("invalid_auth_mode")
                self.config.auth_mode = am
            if header_name is not None:
                hn = header_name.strip() or "X-Gateway-Token"
                if not HEADER_NAME_RE.match(hn) or hn.lower() in ("host", "authorization", "content-length"):
                    raise ValueError("invalid_custom_header_name")
                self.config.header_name = hn
            if clear_token:
                self.config.gateway_token = None
                self._token_hash = None
            elif gateway_token is not None and gateway_token.strip():
                tok = gateway_token.strip()
                if len(tok) < 12:
                    raise ValueError("gateway_token_too_short_min_12")
                if any(ord(ch) <= 32 or ord(ch) >= 127 for ch in tok):
                    raise ValueError("invalid_gateway_token_chars")
                self.config.gateway_token = tok
                self._token_hash = self._hash_token(tok)
            if proxy_note is not None:
                self.config.proxy_note = proxy_note.strip()[:120]
            self._last_error = ""
            self._persist()
            if self._running and self.config.public_url and self._on_url is not None:
                try:
                    self._on_url(self.config.public_url)
                except Exception:
                    pass
            return self.status()

    def generate_token(self) -> str:
        raw = "cdtk_" + secrets.token_urlsafe(24)
        with self._lock:
            self.config.gateway_token = raw
            self.config.auth_mode = "header_token"
            self._token_hash = self._hash_token(raw)
            self._persist()
        return raw

    def verify_edge_request(self, headers: Any) -> tuple[bool, str, str | None]:
        """Optional edge gateway token gate (header_token mode). Strips header before upstream."""
        with self._lock:
            mode = self.config.auth_mode
            hname = self.config.header_name or "X-Gateway-Token"
            expected_hash = self._token_hash
        if mode != "header_token":
            return True, "no_edge_gate", None
        if not expected_hash:
            return False, "custom_gateway_token_not_configured", hname
        supplied = (headers.get(hname) or "").strip() if headers is not None else ""
        if not supplied:
            return False, f"missing_edge_header:{hname}", hname
        actual_hash = self._hash_token(supplied)
        if not hmac.compare_digest(expected_hash, actual_hash):
            return False, f"invalid_edge_header:{hname}", hname
        return True, "ok", hname

    def start(self) -> dict[str, Any]:
        with self._lock:
            if not self.config.public_url:
                self._last_error = "custom_domain_url_not_configured"
                self._persist()
                raise RuntimeError("custom_domain_url_not_configured")
            if self.config.auth_mode == "header_token" and not self._token_hash:
                self._last_error = "custom_gateway_token_not_configured"
                self._persist()
                raise RuntimeError("custom_gateway_token_not_configured")
            self._running = True
            self._last_error = ""
            self._persist()
            url = self.config.public_url
        if self._on_url is not None and url:
            try:
                self._on_url(url)
            except Exception:
                pass
        return self.status()

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._persist()

    def public_url(self) -> str | None:
        with self._lock:
            return self.config.public_url if self._running else None

    def configured_public_url(self) -> str | None:
        with self._lock:
            return self.config.public_url

    def diagnostics(self) -> dict[str, Any]:
        with self._lock:
            return {
                "configured": bool(self.config.public_url),
                "public_url": self.config.public_url,
                "bind_port": self.preferred_bind_port(),
                "auth_mode": self.config.auth_mode,
                "header_name": self.config.header_name,
                "has_token": bool(self._token_hash),
                "proxy_note": self.config.proxy_note,
            }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "name": self.name,
                "tls_tier": self.tls_tier,
                "running": self._running,
                "pid": None,
                "local_port": self.local_port,
                "bind_port": self.preferred_bind_port(),
                "public_url": self.config.public_url if self._running else None,
                "configured_url": self.config.public_url,
                "auth_mode": self.config.auth_mode,
                "header_name": self.config.header_name,
                "has_token": bool(self._token_hash),
                "proxy_note": self.config.proxy_note,
                "last_error": self._last_error,
            }

    def _persist(self) -> None:
        snap = {
            "line": self.name,
            "tls_tier": self.tls_tier,
            "public_url": self.config.public_url,
            "bind_port": self.preferred_bind_port(),
            "auth_mode": self.config.auth_mode,
            "header_name": self.config.header_name,
            "has_token": bool(self._token_hash),
            "last_error": self._last_error,
        }
        try:
            atomic_write_text(self._telemetry_path, json.dumps(snap, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass
