"""Atomic file persistence & value/schema-based secret redaction (Pitfall E)."""

from __future__ import annotations

import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

# Single Source of Truth for secret token prefixes (imported by M04 proxy_listener & M15 server)
SECRET_TOKEN_PREFIXES: tuple[str, ...] = (
    "gpc",
    "pcb",
    "bpc",
    "thk",
    "wtk",
    "edk",
    "sshtok",
    "cdtk",
    "rhk",
    "bext",
)
# Longer prefixes require >=24 suffix chars to avoid false positives on snake_case identifiers
LONG_SECRET_TOKEN_PREFIXES: tuple[str, ...] = ("core",)
ALL_SECRET_TOKEN_PREFIXES: tuple[str, ...] = SECRET_TOKEN_PREFIXES + LONG_SECRET_TOKEN_PREFIXES

_SHORT_PREFIX_ALT = "|".join(SECRET_TOKEN_PREFIXES)
_LONG_PREFIX_ALT = "|".join(LONG_SECRET_TOKEN_PREFIXES)

# Value-pattern redaction (independent of dict key names!)
SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(rf"(?<![A-Za-z0-9_\-])(?:{_SHORT_PREFIX_ALT})_[A-Za-z0-9_\-]{{16,}}(?![A-Za-z0-9_\-])"),
    re.compile(rf"(?<![A-Za-z0-9_\-])(?:{_LONG_PREFIX_ALT})_[A-Za-z0-9_\-]{{24,}}(?![A-Za-z0-9_\-])"),
    re.compile(r"(?<![A-Za-z0-9_\-])(?:AIza[0-9A-Za-z_\-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{16,})(?![A-Za-z0-9_\-])"),
    re.compile(r"(?i)\bBearer\s+(?!resource_metadata=|realm=|error=|scope=)[A-Za-z0-9._\-+/=]{12,}"),
    re.compile(r"(?i)\bX-Core-Line-Renew\s*:\s*[A-Za-z0-9_\-+/=]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)

SENSITIVE_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "password",
    "passwd",
    "auth_key",
    "api_key",
    "edge_key",
    "private_key",
    "line-renew",
    "line_renew",
    "renew_key",
    "renew_hmac",
    "renew_verify",
)


def atomic_write_text(path: Path | str, content: str, encoding: str = "utf-8") -> None:
    dst = Path(path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent))
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        last_err: OSError | None = None
        for attempt in range(8):
            try:
                os.replace(tmp_name, dst)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.015 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def redact_text_by_value(text: str) -> str:
    out = str(text or "")
    for pat in SECRET_VALUE_PATTERNS:
        out = pat.sub("<REDACTED>", out)
    return out


def redact_object(obj: Any, *, key_hint: str = "") -> Any:
    """Recursively redact secrets by BOTH value patterns and key hints (Pitfall E)."""
    if isinstance(obj, dict):
        return {k: redact_object(v, key_hint=str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_object(v) for v in obj]
    if isinstance(obj, str):
        kl = key_hint.lower()
        if any(s in kl for s in SENSITIVE_KEY_SUBSTRINGS) and obj and not obj.startswith("<"):
            return "<REDACTED>"
        return redact_text_by_value(obj)
    return obj


def scan_text_for_secrets(text: str) -> list[str]:
    hits: list[str] = []
    for pat in SECRET_VALUE_PATTERNS:
        for m in pat.finditer(text or ""):
            hits.append(m.group(0)[:16] + "...")
    return hits
