"""AST-isolated OpenSSH reverse-tunnel backup line (Spec 01 / F6 / F13).

Zero imports from sibling line modules (`line_cloudflared`, `line_ngrok`, etc.) or legacy repos.
Enforces `tls_tier = "untrusted_relay"`:
- Strict `ALLOWED_SSH_PROVIDERS` allowlist with Pareto multi-source auto-routing
  (`a.pinggy.io:443` 60m <-> `localhost.run:22` dual-slot) and manual single-provider override.
- Mandatory pinned `known_hosts` with `StrictHostKeyChecking=yes` on ALL `-R` forwarding tunnels
  (with zero-forwarding single-handshake public-key extraction fallback for Windows OpenSSH 9.5 KEX).
- Dual-slot Make-Before-Break (`slot_count=2`, `stagger_s=2.0`, half-cycle proactive rotation).
- Native CloudEvents v1.0 parser (`notice` / `removed` / `registered`) with regex fallback & alias dedup.
- Independent per-slot ephemeral `sshtok_*` (CSPRNG, SHA-256 hashed, monotonic TTL,
  bounded overlap grace window on rotation/removal, unconditionally revoked on stop).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from core.config_redact import atomic_write_text
from core.decision_kernel import MonotonicWindow

LINE_NAME = "ssh_backup"
TLS_TIER = "untrusted_relay"

AUTO_PROVIDER = "auto"
PARETO_SSH_PROVIDERS: tuple[str, ...] = ("a.pinggy.io", "localhost.run")

# Anti-Gresham stability ranking (higher = longer session lifetime & higher stability)
PROVIDER_STABILITY_RANK: dict[str, int] = {
    "a.pinggy.io": 2,
    "localhost.run": 1,
}

# Per-provider default proactive Make-Before-Break rotation interval (seconds)
# a.pinggy.io: 50m (3000s) leaves 10m margin before its 60m hard limit;
# localhost.run: 0.0 (pure CloudEvents removed/registered event-driven; never self-kills every 10m).
PROVIDER_DEFAULT_PROACTIVE_ROTATE_S: dict[str, float] = {
    "a.pinggy.io": 3000.0,
    "localhost.run": 0.0,
}

# Expected per-session hard lifetime (seconds), or None when dynamic/event-driven
PROVIDER_EXPECTED_LIFETIME_S: dict[str, float | None] = {
    "a.pinggy.io": 3600.0,
    "localhost.run": None,
}

ALLOWED_SSH_PROVIDERS: dict[str, dict[str, Any]] = {
    "localhost.run": {
        "host": "localhost.run",
        "port": 22,
        "user": "nokey",
        "remote_port": 80,
        "extra_args": ["--", "--output", "json"],
        "url_pattern": re.compile(r"https://[a-z0-9](?:[a-z0-9.-]{0,120}[a-z0-9])?\.lhr\.life\b", re.IGNORECASE),
    },
    "a.pinggy.io": {
        "host": "a.pinggy.io",
        "port": 443,
        "user": "qr",
        "remote_port": 0,
        "extra_args": [],
        "url_pattern": re.compile(
            r"https://[a-z0-9](?:[a-z0-9.-]{0,120}[a-z0-9])?\.(?:run\.pinggy-free\.link|free\.pinggy\.net|pinggy\.link)\b",
            re.IGNORECASE,
        ),
    },
}


def find_ssh_binary() -> str | None:
    found = shutil.which("ssh")
    if found:
        return found
    cand = Path(r"C:\Windows\System32\OpenSSH\ssh.exe")
    return str(cand) if cand.is_file() else None


def find_ssh_keyscan_binary() -> str | None:
    found = shutil.which("ssh-keyscan")
    if found:
        return found
    cand = Path(r"C:\Windows\System32\OpenSSH\ssh-keyscan.exe")
    return str(cand) if cand.is_file() else None


def _host_matches_known_hosts_entry(first_field: str, host: str, port: int) -> bool:
    tokens = [tok.strip().lower() for tok in first_field.split(",") if tok.strip()]
    h_low = host.lower()
    bracket = f"[{h_low}]:{int(port)}"
    return h_low in tokens or bracket in tokens


def _host_pinned_in_content(content: str, prov: dict[str, Any]) -> bool:
    host = str(prov.get("host") or "").strip()
    port = int(prov.get("port") or 22)
    if not host or not content:
        return False
    for raw in content.splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split()
        if len(parts) < 3:
            continue
        if _host_matches_known_hosts_entry(parts[0], host, port):
            return True
    return False


_SSH_KEY_BLOB_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")


def _extract_valid_host_key_lines(text: str, host: str, port: int) -> list[str]:
    valid: list[str] = []
    for raw in (text or "").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split()
        if len(parts) < 3:
            continue
        if not _host_matches_known_hosts_entry(parts[0], host, port):
            continue
        if not parts[1].startswith(("ssh-", "ecdsa-", "sk-")):
            continue
        blob = parts[2]
        if not _SSH_KEY_BLOB_RE.match(blob):
            continue
        try:
            pad = "=" * (-len(blob) % 4)
            decoded = base64.b64decode((blob + pad).encode("ascii"), validate=True)
            if not decoded:
                continue
        except Exception:
            continue
        # Only persist canonical `<host> <keytype> <base64_blob>` (strip any trailing comments/garbage)
        valid.append(f"{parts[0]} {parts[1]} {blob}")
    return valid


@dataclass
class SshBackupLineConfig:
    provider: str = AUTO_PROVIDER
    known_hosts_path: Path | None = None
    token_ttl_s: float = 1800.0
    slot_count: int = 2
    stagger_s: float = 2.0
    proactive_rotate_s: float | None = None
    overlap_grace_s: float = 45.0
    pinggy_proactive_rotate_s: float | None = None
    lhr_proactive_rotate_s: float | None = None
    soft_refresh_lead_s: float = 300.0


@dataclass
class _SshSlot:
    slot_index: int
    slot_id: str
    preferred_provider: str = ""
    active_provider: str = ""
    proc: Any = None
    reader: threading.Thread | None = None
    reconnect_thread: threading.Thread | None = None
    reconnect_attempts: int = 0
    consecutive_fail_count: int = 0
    public_url: str | None = None
    token_hash: str | None = None
    raw_token: str | None = None
    token_window: MonotonicWindow | None = None
    last_notice: str = ""
    last_error: str = ""
    last_exit_code: int | None = None
    started_at_mono: float = 0.0
    url_registered_at_mono: float = 0.0
    next_rotate_mono: float = 0.0
    ever_registered: bool = False
    duplicate_collisions: int = 0
    rotation_count: int = 0
    url_from_cloudevents: bool = False


def _normalize_tunnel_url(raw: str) -> str | None:
    val = (raw or "").strip()
    if not val:
        return None
    if val.startswith(("http://", "https://")):
        return val.rstrip("/")
    # Accept hostnames from CloudEvents data.address / subject (e.g. "abc123.lhr.life")
    if re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,200}[a-z0-9])?", val, re.IGNORECASE):
        return f"https://{val}".rstrip("/")
    return None


class SshBackupLine:
    """Isolated Windows OpenSSH backup line with Pareto multi-source routing & dual-slot MBB (`F6` / `F13`)."""

    name = LINE_NAME
    tls_tier = TLS_TIER

    def __init__(
        self,
        *,
        state_dir: Path | str,
        local_port: int,
        config: SshBackupLineConfig | None = None,
        popen_fn: Callable[..., Any] | None = None,
        run_fn: Callable[..., Any] | None = None,
        binary_path: str | None = None,
        clock: Callable[[], float] | None = None,
        on_url_discovered: Callable[[str], None] | None = None,
        auto_reconnect: bool | None = None,
        reconnect_base_s: float = 3.0,
        reconnect_max_s: float = 30.0,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.local_port = int(local_port)
        self.config = config or SshBackupLineConfig()
        self._popen = popen_fn or subprocess.Popen
        self._run = run_fn or subprocess.run
        self._binary_override = binary_path
        self._clock = clock or time.monotonic
        self._on_url = on_url_discovered
        self._auto_reconnect = (popen_fn is None) if auto_reconnect is None else bool(auto_reconnect)
        self._reconnect_base_s = max(0.02, float(reconnect_base_s))
        self._reconnect_max_s = max(self._reconnect_base_s, float(reconnect_max_s))
        self._lock = threading.RLock()
        self._stopping = threading.Event()
        self._slot0_ready_ev = threading.Event()
        self._launch_ctx: tuple[Path, str] | None = None
        self._slots: list[_SshSlot] = []
        self._grace_tokens: list[tuple[str, float]] = []
        self._stagger_threads: list[threading.Thread] = []
        self._rotator_thread: threading.Thread | None = None
        self._line_epoch: int = 0
        self._last_rotated_epoch: int = 0
        self._expired_count: int = 0
        self._rotation_count: int = 0
        self._last_rotation_reason: str = ""
        self._last_notice: str = ""
        self._last_error: str = ""
        self._last_exit_code: int | None = None
        self._telemetry_path = self.state_dir / "state" / "line_ssh_backup_telemetry.json"

    def _effective_slot_count(self) -> int:
        return max(1, min(4, int(self.config.slot_count or 1)))

    def _effective_ttl(self) -> float:
        return min(7200.0, max(120.0, float(self.config.token_ttl_s)))

    def _effective_proactive_rotate_s(self, provider: str) -> float:
        """Return per-provider proactive rotation interval (explicit config -> tuned provider -> tiered default)."""
        if self.config.proactive_rotate_s is not None:
            val = float(self.config.proactive_rotate_s)
            return 0.0 if val <= 0.0 else val
        if provider == "a.pinggy.io" and self.config.pinggy_proactive_rotate_s is not None:
            val = float(self.config.pinggy_proactive_rotate_s)
            return 0.0 if val <= 0.0 else val
        if provider == "localhost.run" and self.config.lhr_proactive_rotate_s is not None:
            val = float(self.config.lhr_proactive_rotate_s)
            return 0.0 if val <= 0.0 else val
        return float(PROVIDER_DEFAULT_PROACTIVE_ROTATE_S.get(provider, 0.0))

    def apply_tuning(self, values: dict[str, Any]) -> None:
        """Hot-apply bounded ssh_backup tuning values and re-anchor active slots' next_rotate_mono."""
        now = self._clock()
        with self._lock:
            if "ssh_backup.slot_count" in values:
                self.config.slot_count = max(1, min(4, int(values["ssh_backup.slot_count"])))
            if "ssh_backup.token_ttl_s" in values:
                self.config.token_ttl_s = max(120.0, min(7200.0, float(values["ssh_backup.token_ttl_s"])))
            if "ssh_backup.overlap_grace_s" in values:
                self.config.overlap_grace_s = max(5.0, min(300.0, float(values["ssh_backup.overlap_grace_s"])))
            if "ssh_backup.pinggy_proactive_rotate_s" in values:
                self.config.pinggy_proactive_rotate_s = float(values["ssh_backup.pinggy_proactive_rotate_s"])
            if "ssh_backup.lhr_proactive_rotate_s" in values:
                self.config.lhr_proactive_rotate_s = float(values["ssh_backup.lhr_proactive_rotate_s"])
            if "ssh_backup.soft_refresh_lead_s" in values:
                self.config.soft_refresh_lead_s = max(30.0, min(900.0, float(values["ssh_backup.soft_refresh_lead_s"])))
            if "ssh_backup.reconnect_base_s" in values:
                self._reconnect_base_s = max(0.02, float(values["ssh_backup.reconnect_base_s"]))
            if "ssh_backup.reconnect_max_s" in values:
                self._reconnect_max_s = max(self._reconnect_base_s, float(values["ssh_backup.reconnect_max_s"]))
            # Re-anchor active slots' next_rotate_mono cleanly without dropping tunnels
            for slot in self._slots:
                if self._slot_alive_locked(slot) and slot.public_url and slot.url_registered_at_mono > 0.0:
                    rot_s = self._effective_proactive_rotate_s(slot.active_provider)
                    if rot_s > 0.0:
                        slot.next_rotate_mono = max(now + 1.0, slot.url_registered_at_mono + rot_s)
                    else:
                        slot.next_rotate_mono = 0.0

    def _effective_slot_ttl(self, provider: str) -> float:
        """Ensure per-slot token TTL always exceeds its proactive rotation interval (prevents 401 blackout)."""
        base_ttl = self._effective_ttl()
        slot_rot_s = self._effective_proactive_rotate_s(provider)
        expected_life = PROVIDER_EXPECTED_LIFETIME_S.get(provider)
        floor_ttl = base_ttl
        if slot_rot_s > 0.0:
            margin = max(600.0, float(self.config.overlap_grace_s))
            floor_ttl = max(floor_ttl, slot_rot_s + margin)
        if expected_life is not None:
            floor_ttl = max(floor_ttl, float(expected_life))
        return min(7200.0, floor_ttl)

    def _ordered_slots_locked(self) -> list[_SshSlot]:
        """Order slots strictly by Anti-Gresham stability rank descending, then slot_index ascending."""
        return sorted(
            self._slots,
            key=lambda s: (-PROVIDER_STABILITY_RANK.get(s.active_provider, 0), s.slot_index),
        )

    def _known_hosts_file(self) -> Path:
        return self.config.known_hosts_path or (self.state_dir / "state" / "ssh_known_hosts")

    def _pinned_providers_from_disk(self) -> list[str]:
        kh = self._known_hosts_file()
        if not kh.is_file():
            return []
        try:
            content = kh.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
        return [p for p in PARETO_SSH_PROVIDERS if _host_pinned_in_content(content, ALLOWED_SSH_PROVIDERS[p])]

    def configure(self, *, provider: str | None = None, token_ttl_s: float | None = None) -> dict[str, Any]:
        with self._lock:
            if provider is not None:
                p = provider.strip()
                if p != AUTO_PROVIDER and p not in ALLOWED_SSH_PROVIDERS:
                    raise ValueError(f"ssh_provider_not_allowlisted:{p}")
                self.config.provider = p
            if token_ttl_s is not None:
                self.config.token_ttl_s = min(7200.0, max(120.0, float(token_ttl_s)))
            self._persist_telemetry()
            return self.status()

    def _extract_host_keys_zero_forward_fallback(self, prov: dict[str, Any]) -> list[str]:
        """Safe zero-forwarding (`no -R/-L/-D`) single handshake to extract host public keys when
        Windows OpenSSH 9.5 ssh-keyscan fails KEX negotiation (e.g. a.pinggy.io:443).
        """
        ssh_exe = self._binary_override or find_ssh_binary()
        if not ssh_exe:
            return []
        host = str(prov["host"])
        port = int(prov["port"])
        target_spec = f"{prov['user']}@{host}" if prov.get("user") else host
        tmp_dir = self._known_hosts_file().parent
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_kh = tmp_dir / f".tmp_kh_{host.replace('.', '_')}_{secrets.token_hex(4)}"
        # Strictly ZERO port forwarding flags (-R / -L / -D forbidden here!)
        argv = [
            ssh_exe,
            "-T",
            "-p",
            str(port),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={tmp_kh}",
            "-o",
            "ConnectTimeout=8",
            target_spec,
        ]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = None
        try:
            proc = self._popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
            deadline = time.monotonic() + 4.0
            valid_lines: list[str] = []
            while time.monotonic() < deadline:
                if tmp_kh.is_file():
                    try:
                        txt = tmp_kh.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        txt = ""
                    valid_lines = _extract_valid_host_key_lines(txt, host, port)
                    if valid_lines:
                        break
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            self._terminate_proc(proc)
            if not valid_lines and tmp_kh.is_file():
                try:
                    valid_lines = _extract_valid_host_key_lines(
                        tmp_kh.read_text(encoding="utf-8", errors="ignore"), host, port
                    )
                except OSError:
                    valid_lines = []
            return valid_lines
        except Exception:
            if proc is not None:
                self._terminate_proc(proc)
            return []
        finally:
            try:
                if tmp_kh.is_file():
                    tmp_kh.unlink()
            except OSError:
                pass

    def _pin_single_provider(self, target_prov: str) -> tuple[bool, int, str]:
        prov = ALLOWED_SSH_PROVIDERS.get(target_prov)
        if prov is None:
            raise ValueError(f"ssh_provider_not_allowlisted:{target_prov}")
        host = str(prov["host"])
        port = int(prov["port"])
        valid_lines: list[str] = []
        last_err = ""

        keyscan = find_ssh_keyscan_binary()
        if keyscan:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = self._run(
                    [keyscan, "-T", "8", "-t", "ed25519,ecdsa,rsa", "-p", str(port), host],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    creationflags=creationflags,
                )
                valid_lines = _extract_valid_host_key_lines(getattr(proc, "stdout", "") or "", host, port)
                if not valid_lines:
                    last_err = (getattr(proc, "stderr", "") or "").strip()[:120] or "keyscan_zero_keys"
            except Exception as exc:
                last_err = f"keyscan_exc:{exc}"
        else:
            last_err = "ssh_keyscan_binary_not_found"

        if not valid_lines:
            # Safe zero-forwarding fallback for Windows OpenSSH 9.5 KEX incompatibilities
            valid_lines = self._extract_host_keys_zero_forward_fallback(prov)

        if not valid_lines:
            return False, 0, f"ssh_keyscan_failed:{host}:{last_err}"

        kh = self._known_hosts_file()
        existing = kh.read_text(encoding="utf-8", errors="ignore").splitlines() if kh.is_file() else []
        merged: list[str] = [
            ln
            for ln in existing
            if ln.strip()
            and not _host_matches_known_hosts_entry(ln.strip().split()[0], host, port)
        ]
        merged.extend(valid_lines)
        atomic_write_text(kh, "\n".join(merged) + "\n")
        return True, len(valid_lines), ""

    def pin_host_key(self, provider: str | None = None, *, force: bool = False) -> dict[str, Any]:
        """Fetch and pin missing SSH host public keys without silently overwriting already-pinned keys.

        Already-pinned trusted host keys are preserved intact unless the user explicitly passes `force=True`
        (prevents silent TOFU re-pinning / MITM key overwrite on upgrades or reconnects).
        """
        target_prov = (provider or self.config.provider or AUTO_PROVIDER).strip()
        if target_prov != AUTO_PROVIDER and target_prov not in ALLOWED_SSH_PROVIDERS:
            raise ValueError(f"ssh_provider_not_allowlisted:{target_prov}")

        targets = list(PARETO_SSH_PROVIDERS) if target_prov == AUTO_PROVIDER else [target_prov]
        already_pinned = set(self._pinned_providers_from_disk())
        pinned_providers: list[str] = []
        skipped_already_pinned: list[str] = []
        failed_providers: dict[str, str] = {}
        total_keys = 0

        for pname in targets:
            if (not force) and pname in already_pinned:
                pinned_providers.append(pname)
                skipped_already_pinned.append(pname)
                continue
            ok, nkeys, err = self._pin_single_provider(pname)
            if ok:
                pinned_providers.append(pname)
                total_keys += nkeys
            else:
                failed_providers[pname] = err

        if not pinned_providers:
            first_err = next(iter(failed_providers.values()), "ssh_keyscan_failed")
            raise RuntimeError(first_err)

        kh = self._known_hosts_file()
        primary_prov = ALLOWED_SSH_PROVIDERS[pinned_providers[0]]
        with self._lock:
            self.config.provider = target_prov
            self._last_error = ""
            self._persist_telemetry()
        return {
            "provider": target_prov,
            "host": primary_prov["host"],
            "port": primary_prov["port"],
            "pinned_providers": pinned_providers,
            "skipped_already_pinned": skipped_already_pinned,
            "failed_providers": failed_providers,
            "known_hosts_path": str(kh),
            "pinned_keys": total_keys,
        }

    def diagnostics(self) -> dict[str, Any]:
        ssh_exe = self._binary_override or find_ssh_binary()
        ks_exe = find_ssh_keyscan_binary()
        kh = self._known_hosts_file()
        pinned_providers = self._pinned_providers_from_disk()
        if self.config.provider == AUTO_PROVIDER:
            pinned = len(pinned_providers) > 0
            all_pareto_pinned = all(p in pinned_providers for p in PARETO_SSH_PROVIDERS)
        else:
            pinned = self.config.provider in pinned_providers
            all_pareto_pinned = pinned
        return {
            "binary_installed": bool(ssh_exe),
            "binary_path": ssh_exe,
            "keyscan_installed": bool(ks_exe),
            "provider": self.config.provider,
            "supported_providers": [AUTO_PROVIDER, *PARETO_SSH_PROVIDERS],
            "known_hosts_pinned": pinned,
            "all_pareto_pinned": all_pareto_pinned,
            "pinned_providers": pinned_providers,
            "known_hosts_path": str(kh),
            "slot_count": self._effective_slot_count(),
        }

    def _validate_provider_and_known_hosts(self) -> tuple[list[str], Path]:
        prov_cfg = (self.config.provider or AUTO_PROVIDER).strip()
        if prov_cfg != AUTO_PROVIDER and prov_cfg not in ALLOWED_SSH_PROVIDERS:
            raise ValueError(f"ssh_provider_not_allowlisted:{prov_cfg}")
        kh = self._known_hosts_file()
        if not kh.is_file():
            raise ValueError("pinned_known_hosts_missing")
        content = kh.read_text(encoding="utf-8", errors="ignore")
        if prov_cfg == AUTO_PROVIDER:
            pinned = [p for p in PARETO_SSH_PROVIDERS if _host_pinned_in_content(content, ALLOWED_SSH_PROVIDERS[p])]
            if not pinned:
                raise ValueError("host_key_not_pinned:pareto_auto")
            return pinned, kh
        prov = ALLOWED_SSH_PROVIDERS[prov_cfg]
        if not _host_pinned_in_content(content, prov):
            raise ValueError(f"host_key_not_pinned:{prov['host']}")
        return [prov_cfg], kh

    def _slot_alive_locked(self, slot: _SshSlot) -> bool:
        return slot.proc is not None and slot.proc.poll() is None

    def _prune_grace_tokens_locked(self, now: float) -> None:
        if self._grace_tokens:
            self._grace_tokens = [(h, exp) for (h, exp) in self._grace_tokens if exp > now]

    def _retire_slot_token_locked(
        self,
        slot: _SshSlot,
        now: float,
        *,
        allow_grace: bool = True,
        min_grace_s: float = 0.0,
    ) -> None:
        grace_s = max(0.0, float(self.config.overlap_grace_s), float(min_grace_s))
        if allow_grace and slot.token_hash and grace_s > 0.0:
            self._prune_grace_tokens_locked(now)
            self._grace_tokens.append((slot.token_hash, now + grace_s))
            if len(self._grace_tokens) > 32:
                self._grace_tokens = self._grace_tokens[-32:]
        slot.token_hash = None
        slot.raw_token = None
        slot.token_window = None

    def _mint_slot_token_locked(self, slot: _SshSlot, now: float) -> str:
        raw_token = "sshtok_" + secrets.token_urlsafe(24)
        slot.raw_token = raw_token
        slot.token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        prov_name = slot.active_provider or slot.preferred_provider or PARETO_SSH_PROVIDERS[0]
        slot.token_window = MonotonicWindow(now, self._effective_slot_ttl(prov_name))
        return raw_token

    def _slot_token_valid_locked(self, slot: _SshSlot, now: float) -> bool:
        return bool(
            slot.raw_token
            and slot.token_window is not None
            and slot.token_window.is_valid(now)
        )

    def _primary_active_slot_locked(self, now: float) -> _SshSlot | None:
        ordered = self._ordered_slots_locked()
        for slot in ordered:
            if self._slot_alive_locked(slot) and slot.public_url and self._slot_token_valid_locked(slot, now):
                return slot
        for slot in ordered:
            if self._slot_alive_locked(slot) and self._slot_token_valid_locked(slot, now):
                return slot
        return None

    def _first_alive_url_locked(self, now: float | None = None) -> str | None:
        ts = self._clock() if now is None else now
        for slot in self._ordered_slots_locked():
            if self._slot_alive_locked(slot) and slot.public_url and self._slot_token_valid_locked(slot, ts):
                return slot.public_url
        return None

    def _has_other_healthy_slot_locked(self, exclude_index: int) -> bool:
        for slot in self._slots:
            if slot.slot_index != exclude_index and self._slot_alive_locked(slot) and slot.public_url:
                return True
        return False

    def current_ephemeral_token(self) -> str | None:
        """Return active in-memory scoped token of the primary active slot ONLY while alive & valid."""
        now = self._clock()
        with self._lock:
            slot = self._primary_active_slot_locked(now)
            if slot is None or not slot.raw_token or slot.token_window is None:
                return None
            if not slot.token_window.is_valid(now):
                slot.raw_token = None
                return None
            return slot.raw_token

    def verify_ephemeral_token(self, raw_token: str) -> bool:
        if not raw_token:
            return False
        th = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = self._clock()
        with self._lock:
            self._prune_grace_tokens_locked(now)
            for slot in self._slots:
                if (
                    slot.token_hash
                    and slot.token_window is not None
                    and slot.token_window.is_valid(now)
                    and hmac.compare_digest(slot.token_hash, th)
                ):
                    return True
            for grace_hash, exp in self._grace_tokens:
                if exp > now and hmac.compare_digest(grace_hash, th):
                    return True
            return False

    def _unique_active_slot_count_locked(self) -> int:
        return len({s.public_url for s in self._slots if self._slot_alive_locked(s) and s.public_url})

    def active_endpoints(self) -> list[dict[str, Any]]:
        """Return all alive slots ordered by Anti-Gresham stability rank with distinct URLs."""
        now = self._clock()
        with self._lock:
            out: list[dict[str, Any]] = []
            seen_urls: set[str] = set()
            for slot in self._ordered_slots_locked():
                if (
                    self._slot_alive_locked(slot)
                    and slot.public_url
                    and slot.public_url not in seen_urls
                    and slot.raw_token
                    and slot.token_window is not None
                    and slot.token_window.is_valid(now)
                ):
                    seen_urls.add(slot.public_url)
                    out.append(
                        {
                            "slot_id": slot.slot_id,
                            "provider": slot.active_provider,
                            "url": slot.public_url,
                            "key": slot.raw_token,
                            "line": self.name,
                            "tls_tier": self.tls_tier,
                        }
                    )
            return out

    def line_epoch(self) -> int:
        with self._lock:
            return self._line_epoch

    def _build_argv(self, exe: str, prov: dict[str, Any], kh: Path) -> list[str]:
        target_spec = f"{prov['user']}@{prov['host']}" if prov.get("user") else str(prov["host"])
        return [
            exe,
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={kh}",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=20",
            "-o",
            "ServerAliveCountMax=3",
            "-p",
            str(prov["port"]),
            "-R",
            f"{prov['remote_port']}:127.0.0.1:{self.local_port}",
            target_spec,
            *(prov.get("extra_args") or []),
        ]

    def _terminate_proc(self, proc: Any) -> None:
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _choose_alternate_pareto_provider(self, current_provider: str) -> str | None:
        if self.config.provider != AUTO_PROVIDER:
            return None
        pinned = self._pinned_providers_from_disk()
        for cand in PARETO_SSH_PROVIDERS:
            if cand != current_provider and cand in pinned:
                return cand
        return None

    def _start_slot_locked(
        self,
        slot: _SshSlot,
        kh: Path,
        exe: str,
        *,
        is_proactive_rotate: bool = False,
    ) -> tuple[str, Any]:
        now = self._clock()
        old_proc = slot.proc
        if old_proc is not None:
            self._retire_slot_token_locked(slot, now, allow_grace=True)
        raw_token = self._mint_slot_token_locked(slot, now)
        slot.public_url = None
        slot.url_registered_at_mono = 0.0
        slot.last_error = ""
        slot.last_exit_code = None
        slot.started_at_mono = now
        slot.url_from_cloudevents = False
        if is_proactive_rotate:
            slot.ever_registered = True
        else:
            slot.ever_registered = False

        prov_name = slot.active_provider or slot.preferred_provider or PARETO_SSH_PROVIDERS[0]
        prov = ALLOWED_SSH_PROVIDERS[prov_name]
        argv = self._build_argv(exe, prov, kh)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = self._popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
        except Exception:
            alt = self._choose_alternate_pareto_provider(prov_name)
            if not alt:
                raise
            slot.active_provider = alt
            prov = ALLOWED_SSH_PROVIDERS[alt]
            argv = self._build_argv(exe, prov, kh)
            proc = self._popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
        slot.proc = proc
        reader = threading.Thread(
            target=self._watch_output,
            args=(slot, proc, prov["url_pattern"], kh, exe),
            name=f"ssh-backup-reader-{slot.slot_id}",
            daemon=True,
        )
        slot.reader = reader
        reader.start()
        return raw_token, old_proc

    def start(self) -> dict[str, Any]:
        pinned_providers, kh = self._validate_provider_and_known_hosts()
        exe = self._binary_override or find_ssh_binary()
        if not exe:
            raise RuntimeError("ssh_binary_not_found")

        slot_count = self._effective_slot_count()
        stagger_s = max(0.0, float(self.config.stagger_s))
        old_procs: list[Any] = []

        with self._lock:
            for existing in self._slots:
                if existing.proc is not None:
                    old_procs.append(existing.proc)
            self._stopping.clear()
            self._slot0_ready_ev.clear()
            self._launch_ctx = (kh, exe)
            self._last_error = ""
            self._last_exit_code = None
            # Reset session-scoped counters on fresh start (preserve monotonic _line_epoch!)
            self._expired_count = 0
            self._rotation_count = 0
            self._last_rotated_epoch = 0
            self._last_rotation_reason = ""
            self._last_notice = ""
            self._stagger_threads = []
            now = self._clock()
            self._slots = []
            for idx in range(slot_count):
                if self.config.provider == AUTO_PROVIDER:
                    pref = PARETO_SSH_PROVIDERS[idx % len(PARETO_SSH_PROVIDERS)]
                    act = pref if pref in pinned_providers else pinned_providers[0]
                else:
                    pref = self.config.provider
                    act = self.config.provider
                s = _SshSlot(
                    slot_index=idx,
                    slot_id=f"slot_{idx}",
                    preferred_provider=pref,
                    active_provider=act,
                )
                self._slots.append(s)

            # Only stagger slot_0 by half-cycle when ALL slots share the SAME provider (homogeneous dual-slot);
            # heterogeneous Pareto slots (e.g. a.pinggy.io + localhost.run) keep full lifetime (e.g. full 50m)!
            same_provider_all = len({s.active_provider for s in self._slots}) == 1
            slot_rot_periods: list[float] = []
            for idx, s in enumerate(self._slots):
                slot_rot_s = self._effective_proactive_rotate_s(s.active_provider)
                if slot_count > 1 and slot_rot_s > 0.0:
                    if same_provider_all:
                        s.next_rotate_mono = now + slot_rot_s * ((idx + 1) / float(slot_count))
                    else:
                        s.next_rotate_mono = now + slot_rot_s
                    slot_rot_periods.append(slot_rot_s)
                else:
                    s.next_rotate_mono = 0.0

            raw_token_0, _ = self._start_slot_locked(self._slots[0], kh, exe)

            for idx in range(1, slot_count):
                slot_i = self._slots[idx]
                delay = stagger_s * idx
                same_provider_as_slot0 = slot_i.active_provider == self._slots[0].active_provider
                wait_slot0_max = min(12.0, max(stagger_s * 4.0, 0.25))

                def _stagger_worker(
                    target_slot: _SshSlot,
                    wait_s: float,
                    wait_for_slot0: bool,
                    slot0_cap: float,
                ) -> None:
                    # Only wait for slot_0 registration when both slots share the SAME provider
                    # (avoids localhost.run same-IP sticky assignment window); heterogeneous
                    # Pareto slots (443 Pinggy + 22 localhost.run) have zero subdomain collision.
                    if wait_for_slot0:
                        deadline = time.monotonic() + slot0_cap
                        while not self._slot0_ready_ev.is_set():
                            if self._stopping.is_set():
                                return
                            rem = deadline - time.monotonic()
                            if rem <= 0.0:
                                break
                            if self._stopping.wait(min(0.02, rem)):
                                return
                    if wait_s > 0.0 and self._stopping.wait(wait_s):
                        return
                    old_p = None
                    with self._lock:
                        if self._stopping.is_set() or target_slot not in self._slots:
                            return
                        if self._slot_alive_locked(target_slot):
                            return
                        try:
                            _, old_p = self._start_slot_locked(target_slot, kh, exe)
                            self._persist_telemetry()
                        except Exception as exc:
                            target_slot.last_error = f"stagger_start_failed:{exc}"
                            self._persist_telemetry()
                    if old_p is not None:
                        self._terminate_proc(old_p)

                th = threading.Thread(
                    target=_stagger_worker,
                    args=(slot_i, delay, same_provider_as_slot0, wait_slot0_max),
                    name=f"ssh-backup-stagger-{slot_i.slot_id}",
                    daemon=True,
                )
                self._stagger_threads.append(th)
                th.start()

            slot_ttls = [self._effective_slot_ttl(s.active_provider) for s in self._slots]
            poll_basis = [*slot_rot_periods, *slot_ttls]
            if poll_basis:
                min_rot_s = min(poll_basis)
                rot = threading.Thread(
                    target=self._proactive_rotate_loop,
                    args=(kh, exe, min_rot_s),
                    name="ssh-backup-proactive-rotator",
                    daemon=True,
                )
                self._rotator_thread = rot
                rot.start()
            else:
                self._rotator_thread = None

            self._persist_telemetry()
            st = self.status()
            st["ephemeral_ssh_token"] = raw_token_0  # returned once; never persisted

        for op in old_procs:
            self._terminate_proc(op)
        return st

    def _maybe_soft_refresh_slot_token_locked(self, slot: _SshSlot, now: float) -> bool:
        """Soft-refresh per-slot ephemeral `sshtok_*` in-place before TTL expiry (zero tunnel drop)."""
        if not self._slot_alive_locked(slot) or not slot.public_url or slot.token_window is None:
            return False
        slot_ttl = self._effective_slot_ttl(slot.active_provider)
        remaining = slot.token_window.remaining_s(now)
        cfg_lead = max(30.0, float(getattr(self.config, "soft_refresh_lead_s", 300.0) or 300.0))
        lead_s = min(slot_ttl * 0.25, max(float(self.config.overlap_grace_s) * 2.0, cfg_lead))
        if remaining > lead_s:
            return False
        self._retire_slot_token_locked(slot, now, allow_grace=True, min_grace_s=max(0.0, remaining))
        self._mint_slot_token_locked(slot, now)
        self._last_rotation_reason = "token_soft_refresh"
        self._line_epoch += 1
        self._last_rotated_epoch = self._line_epoch
        self._persist_telemetry()
        return True

    def _proactive_rotate_loop(
        self,
        kh: Path,
        exe: str,
        min_proactive_s: float,
    ) -> None:
        max_poll = 0.2 if self._clock is not time.monotonic else 1.0
        poll_interval = min(max_poll, max(0.02, min_proactive_s / 10.0))
        while not self._stopping.wait(poll_interval):
            now = self._clock()
            procs_to_close: list[Any] = []
            with self._lock:
                if self._stopping.is_set():
                    return
                for slot in self._slots:
                    slot_rot_s = self._effective_proactive_rotate_s(slot.active_provider)
                    if slot_rot_s <= 0.0:
                        self._maybe_soft_refresh_slot_token_locked(slot, now)
                        continue
                    if slot.next_rotate_mono <= 0.0 or now < slot.next_rotate_mono:
                        self._maybe_soft_refresh_slot_token_locked(slot, now)
                        continue
                    if not self._slot_alive_locked(slot) or not slot.public_url:
                        slot.next_rotate_mono = now + slot_rot_s
                        continue
                    # Make-Before-Break invariant: ONLY rotate when a sibling slot is alive with URL!
                    if not self._has_other_healthy_slot_locked(slot.slot_index):
                        self._maybe_soft_refresh_slot_token_locked(slot, now)
                        slot.next_rotate_mono = now + min(30.0, max(0.05, slot_rot_s / 4.0))
                        continue
                    try:
                        _, old_p = self._start_slot_locked(
                            slot, kh, exe, is_proactive_rotate=True
                        )
                        slot.next_rotate_mono = now + slot_rot_s
                        self._last_rotation_reason = "proactive_mbb"
                        self._line_epoch += 1
                        self._persist_telemetry()
                        if old_p is not None:
                            procs_to_close.append(old_p)
                    except Exception as exc:
                        slot.last_error = f"proactive_rotate_failed:{exc}"
                        slot.next_rotate_mono = now + min(30.0, max(0.05, slot_rot_s / 4.0))
            for p in procs_to_close:
                self._terminate_proc(p)

    def _handle_slot_url_discovered(
        self,
        slot: _SshSlot,
        proc: Any,
        url: str,
        *,
        reason: str,
        from_cloudevents: bool = False,
    ) -> None:
        notify_url: str | None = None
        collision_terminate = False
        collision_retry_delay: float | None = None
        launch_ctx: tuple[Path, str] | None = None
        now = self._clock()
        with self._lock:
            if self._stopping.is_set() or slot.proc is not proc:
                return
            # Pinggy prints two alias URLs back-to-back for the SAME session (*.run.pinggy-free.link
            # and *.free.pinggy.net). For non-CloudEvents lines, once a proc has locked its first URL,
            # ignore subsequent alias lines from the same proc so we never falsely trigger rotation!
            if (not from_cloudevents) and slot.public_url is not None and not slot.url_from_cloudevents:
                return
            prev_primary = self._first_alive_url_locked()
            sibling_urls = {
                s.public_url
                for s in self._slots
                if s is not slot and self._slot_alive_locked(s) and s.public_url
            }
            if url in sibling_urls:
                # Reject duplicate subdomain collision so dual-slot count is NEVER inflated!
                slot.public_url = None
                slot.url_registered_at_mono = 0.0
                slot.duplicate_collisions += 1
                slot.proc = None
                self._retire_slot_token_locked(slot, now, allow_grace=False)
                launch_ctx = self._launch_ctx
                collision_terminate = True
                if slot.duplicate_collisions <= 3:
                    slot.last_error = "duplicate_url_collision"
                    base_step = min(max(0.02, float(self.config.stagger_s)), 2.0)
                    collision_retry_delay = base_step * slot.duplicate_collisions
                else:
                    # Throttle gracefully instead of leaving a zombie process alive with public_url=None
                    slot.last_error = "duplicate_subdomain_throttled"
                    stagger_val = max(0.02, float(self.config.stagger_s))
                    collision_retry_delay = min(30.0, max(15.0, stagger_val * 7.5)) if stagger_val >= 0.5 else stagger_val * 10.0
                self._persist_telemetry()
            elif slot.public_url != url:
                is_rotation = slot.ever_registered
                if is_rotation:
                    # Rotation or post-removed re-registration: retire old token to grace window and mint fresh token
                    self._retire_slot_token_locked(slot, now, allow_grace=True)
                    self._mint_slot_token_locked(slot, now)
                    slot.rotation_count += 1
                    self._rotation_count += 1
                    self._last_rotation_reason = reason
                else:
                    slot.ever_registered = True
                    if not slot.raw_token or slot.token_window is None or not slot.token_window.is_valid(now):
                        self._mint_slot_token_locked(slot, now)
                slot.public_url = url
                slot.url_registered_at_mono = now
                slot.url_from_cloudevents = from_cloudevents
                slot.reconnect_attempts = 0
                slot.consecutive_fail_count = 0
                slot.duplicate_collisions = 0
                slot.last_error = ""
                self._last_error = ""
                # Re-anchor proactive rotation timer to this fresh session (fixes failover & reconnect drift!)
                rot_s = self._effective_proactive_rotate_s(slot.active_provider)
                if rot_s <= 0.0:
                    slot.next_rotate_mono = 0.0
                else:
                    same_provider_all = len({s.active_provider for s in self._slots}) == 1
                    keep_initial_stagger = (
                        (not is_rotation)
                        and same_provider_all
                        and slot.next_rotate_mono > now
                    )
                    if not keep_initial_stagger:
                        slot.next_rotate_mono = now + rot_s
                    if (
                        self._effective_slot_count() > 1
                        and (self._rotator_thread is None or not self._rotator_thread.is_alive())
                        and self._launch_ctx is not None
                    ):
                        rot_th = threading.Thread(
                            target=self._proactive_rotate_loop,
                            args=(self._launch_ctx[0], self._launch_ctx[1], rot_s),
                            name="ssh-backup-proactive-rotator",
                            daemon=True,
                        )
                        self._rotator_thread = rot_th
                        rot_th.start()
                self._line_epoch += 1
                if is_rotation:
                    self._last_rotated_epoch = self._line_epoch
                if slot.slot_index == 0:
                    self._slot0_ready_ev.set()
                # Non-disruptive standby invariant: ONLY notify prober when primary exposed URL actually changes!
                new_primary = self._first_alive_url_locked()
                if new_primary and new_primary != prev_primary:
                    notify_url = new_primary
                self._persist_telemetry()
        if collision_terminate:
            self._terminate_proc(proc)
            if collision_retry_delay is not None and launch_ctx is not None:
                self._schedule_slot_reconnect(slot, collision_retry_delay, launch_ctx[0], launch_ctx[1])
            return
        if notify_url and self._on_url is not None:
            try:
                self._on_url(notify_url)
            except Exception:
                pass

    def _parse_and_handle_line(
        self,
        slot: _SshSlot,
        proc: Any,
        line: str,
        pat: re.Pattern[str],
    ) -> None:
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
            except ValueError:
                obj = None
            if isinstance(obj, dict) and isinstance(obj.get("type"), str):
                ev_type = obj["type"].strip()
                data = obj.get("data")
                if ev_type == "run.localhost.tunnel.notice":
                    msg = ""
                    if isinstance(data, dict):
                        msg = str(data.get("message") or data.get("notice") or data.get("text") or "").strip()
                    elif isinstance(data, str):
                        msg = data.strip()
                    if not msg:
                        msg = str(obj.get("subject") or stripped[:160])
                    with self._lock:
                        if slot.proc is not proc:
                            return
                        slot.last_notice = msg[:240]
                        self._last_notice = msg[:240]
                        self._persist_telemetry()
                    return

                if ev_type == "run.localhost.tunnel.removed":
                    now = self._clock()
                    failover_primary: str | None = None
                    with self._lock:
                        if slot.proc is not proc:
                            return
                        prev_primary = self._first_alive_url_locked()
                        slot.public_url = None
                        slot.url_registered_at_mono = 0.0
                        slot.ever_registered = True
                        slot.url_from_cloudevents = True
                        self._retire_slot_token_locked(slot, now, allow_grace=True)
                        self._expired_count += 1
                        self._line_epoch += 1
                        slot.last_error = "tunnel_removed"
                        new_primary = self._first_alive_url_locked()
                        if not new_primary:
                            self._last_error = "tunnel_removed"
                        elif new_primary != prev_primary:
                            failover_primary = new_primary
                        self._persist_telemetry()
                    if failover_primary and self._on_url is not None:
                        try:
                            self._on_url(failover_primary)
                        except Exception:
                            pass
                    return

                if ev_type == "run.localhost.tunnel.registered":
                    cand = ""
                    if isinstance(data, dict):
                        cand = str(data.get("address") or data.get("url") or "").strip()
                    if not cand:
                        cand = str(obj.get("subject") or "").strip()
                    url = _normalize_tunnel_url(cand)
                    if url:
                        self._handle_slot_url_discovered(
                            slot, proc, url, reason="cloudevents_registered", from_cloudevents=True
                        )
                    return

        # Fallback: plain-text / legacy JSON regex URL extraction
        m = pat.search(line)
        if m:
            url = m.group(0).rstrip("/")
            self._handle_slot_url_discovered(
                slot, proc, url, reason="regex_discovered", from_cloudevents=False
            )

    def _watch_output(
        self,
        slot: _SshSlot,
        proc: Any,
        pat: re.Pattern[str],
        kh: Path,
        exe: str,
    ) -> None:
        stream = getattr(proc, "stdout", None)
        if stream is not None:
            for line in stream:
                with self._lock:
                    if self._stopping.is_set() or slot.proc is not proc:
                        break
                self._parse_and_handle_line(slot, proc, line, pat)
        rc = proc.wait()
        should_reconnect = False
        backoff_s = self._reconnect_base_s
        failover_primary: str | None = None
        now = self._clock()
        with self._lock:
            if slot.proc is not proc:
                return
            prev_primary = self._first_alive_url_locked()
            slot.last_exit_code = rc
            self._last_exit_code = rc
            had_url = bool(slot.public_url)
            # In single-slot mode (legacy O(revoke_on_exit) contract), revoke immediately on process exit;
            # in multi-slot mode, retire into bounded overlap grace window only if a sibling is still alive.
            allow_grace = (not self._stopping.is_set()) and self._has_other_healthy_slot_locked(slot.slot_index)
            self._retire_slot_token_locked(slot, now, allow_grace=allow_grace)
            if not self._stopping.is_set():
                slot.public_url = None
                slot.url_registered_at_mono = 0.0
                if had_url:
                    self._line_epoch += 1
                    slot.consecutive_fail_count = 0
                else:
                    slot.consecutive_fail_count += 1
                err_txt = f"exited_code_{rc}" if rc != 0 else "remote_session_closed"
                # Pareto auto-routing degradation: if active provider fails >= 2 consecutive times
                # without ever obtaining a URL, fail over this slot to the other pinned Pareto provider!
                if self.config.provider == AUTO_PROVIDER and slot.consecutive_fail_count >= 2:
                    alt = self._choose_alternate_pareto_provider(slot.active_provider)
                    if alt:
                        slot.active_provider = alt
                        slot.consecutive_fail_count = 0
                        err_txt = f"auto_routed_to:{alt}"
                slot.last_error = err_txt
                new_primary = self._first_alive_url_locked()
                if not new_primary:
                    self._last_error = err_txt
                elif new_primary != prev_primary:
                    failover_primary = new_primary
                if self._auto_reconnect:
                    backoff_s = min(
                        self._reconnect_max_s,
                        self._reconnect_base_s * (2 ** min(slot.reconnect_attempts, 4)),
                    )
                    slot.reconnect_attempts += 1
                    should_reconnect = True
            self._persist_telemetry()
        if failover_primary and self._on_url is not None:
            try:
                self._on_url(failover_primary)
            except Exception:
                pass
        if should_reconnect:
            self._schedule_slot_reconnect(slot, backoff_s, kh, exe)

    def _schedule_slot_reconnect(
        self,
        slot: _SshSlot,
        delay_s: float,
        kh: Path,
        exe: str,
    ) -> None:
        def _worker() -> None:
            if self._stopping.wait(delay_s):
                return
            old_p = None
            with self._lock:
                if self._stopping.is_set() or slot not in self._slots:
                    return
                if self._slot_alive_locked(slot):
                    return
                try:
                    _, old_p = self._start_slot_locked(slot, kh, exe, is_proactive_rotate=slot.ever_registered)
                    self._persist_telemetry()
                except Exception as exc:
                    slot.last_error = f"reconnect_failed:{exc}"
                    if not self._first_alive_url_locked():
                        self._last_error = slot.last_error
                    self._persist_telemetry()
            if old_p is not None:
                self._terminate_proc(old_p)

        with self._lock:
            if self._stopping.is_set():
                return
            t = threading.Thread(
                target=_worker,
                name=f"ssh-backup-reconnect-{slot.slot_id}",
                daemon=True,
            )
            slot.reconnect_thread = t
            t.start()

    def stop(self) -> None:
        self._stopping.set()
        self._slot0_ready_ev.set()
        procs: list[Any] = []
        threads: list[threading.Thread] = []
        with self._lock:
            for slot in self._slots:
                if slot.proc is not None:
                    procs.append(slot.proc)
                if slot.reader is not None:
                    threads.append(slot.reader)
                if slot.reconnect_thread is not None:
                    threads.append(slot.reconnect_thread)
                slot.proc = None
                slot.reader = None
                slot.reconnect_thread = None
                slot.reconnect_attempts = 0
                slot.consecutive_fail_count = 0
                slot.public_url = None
                slot.url_registered_at_mono = 0.0
                slot.next_rotate_mono = 0.0
                slot.rotation_count = 0
                slot.token_hash = None
                slot.raw_token = None
                slot.token_window = None
            threads.extend(self._stagger_threads)
            if self._rotator_thread is not None:
                threads.append(self._rotator_thread)
            self._stagger_threads = []
            self._rotator_thread = None
            self._grace_tokens.clear()
            self._line_epoch += 1
            self._persist_telemetry()

        for p in procs:
            self._terminate_proc(p)
        cur = threading.current_thread()
        for th in threads:
            if th is not None and th is not cur:
                try:
                    th.join(timeout=1.5)
                except Exception:
                    pass

    def _persist_telemetry(self) -> None:
        snap = {
            "line": self.name,
            "tls_tier": self.tls_tier,
            "provider": self.config.provider,
            "public_url": self._first_alive_url_locked(),
            "line_epoch": self._line_epoch,
            "active_slot_count": self._unique_active_slot_count_locked(),
            "slot_count": self._effective_slot_count(),
            "expired_count": self._expired_count,
            "rotation_count": self._rotation_count,
            "last_rotation_reason": self._last_rotation_reason,
            "last_notice": self._last_notice,
            "last_error": self._last_error,
            "last_exit_code": self._last_exit_code,
        }
        try:
            atomic_write_text(self._telemetry_path, json.dumps(snap, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass

    def public_url(self) -> str | None:
        with self._lock:
            return self._first_alive_url_locked()

    def _slot_lifecycle_metrics_locked(self, slot: _SshSlot, now: float) -> dict[str, Any]:
        alive_ready = (
            self._slot_alive_locked(slot)
            and bool(slot.public_url)
            and self._slot_token_valid_locked(slot, now)
        )
        uptime_s = (
            round(max(0.0, now - slot.url_registered_at_mono), 1)
            if (alive_ready and slot.url_registered_at_mono > 0.0)
            else None
        )
        expected_lifetime_s = PROVIDER_EXPECTED_LIFETIME_S.get(slot.active_provider)
        hard_remaining_s = (
            round(max(0.0, float(expected_lifetime_s) - uptime_s), 1)
            if (expected_lifetime_s is not None and uptime_s is not None)
            else None
        )
        rot_cfg = self._effective_proactive_rotate_s(slot.active_provider)
        next_rotate_in_s = (
            round(max(0.0, slot.next_rotate_mono - now), 1)
            if (alive_ready and rot_cfg > 0.0 and slot.next_rotate_mono > 0.0)
            else None
        )
        if next_rotate_in_s is not None and hard_remaining_s is not None:
            remaining_s: float | None = min(next_rotate_in_s, hard_remaining_s)
        elif hard_remaining_s is not None:
            remaining_s = hard_remaining_s
        elif next_rotate_in_s is not None:
            remaining_s = next_rotate_in_s
        else:
            remaining_s = None
        return {
            "uptime_s": uptime_s,
            "expected_lifetime_s": expected_lifetime_s,
            "hard_remaining_s": hard_remaining_s,
            "next_rotate_in_s": next_rotate_in_s,
            "remaining_s": remaining_s,
            "rotation_count": slot.rotation_count,
        }

    def status(self) -> dict[str, Any]:
        now = self._clock()
        with self._lock:
            alive_slots = [s for s in self._slots if self._slot_alive_locked(s)]
            alive = len(alive_slots) > 0
            primary_url = self._first_alive_url_locked(now)
            primary_pid = getattr(alive_slots[0].proc, "pid", None) if alive_slots else None
            pinned_providers = self._pinned_providers_from_disk()
            pinned = (len(pinned_providers) > 0) if self.config.provider == AUTO_PROVIDER else (self.config.provider in pinned_providers)
            slots_view: list[dict[str, Any]] = []
            for s in self._slots:
                lc = self._slot_lifecycle_metrics_locked(s, now)
                slots_view.append(
                    {
                        "slot_id": s.slot_id,
                        "provider": s.active_provider,
                        "running": self._slot_alive_locked(s),
                        "pid": getattr(s.proc, "pid", None) if self._slot_alive_locked(s) else None,
                        "public_url": s.public_url,
                        "last_notice": s.last_notice,
                        "last_error": s.last_error,
                        "last_exit_code": s.last_exit_code,
                        "reconnect_attempts": s.reconnect_attempts,
                        "duplicate_collisions": s.duplicate_collisions,
                        **lc,
                    }
                )
            primary_slot = next(
                (
                    s
                    for s in self._ordered_slots_locked()
                    if self._slot_alive_locked(s) and s.public_url and self._slot_token_valid_locked(s, now)
                ),
                None,
            )
            p_lc = (
                self._slot_lifecycle_metrics_locked(primary_slot, now)
                if primary_slot is not None
                else {
                    "uptime_s": None,
                    "expected_lifetime_s": None,
                    "hard_remaining_s": None,
                    "next_rotate_in_s": None,
                    "remaining_s": None,
                    "rotation_count": 0,
                }
            )
            active_slot_count = self._unique_active_slot_count_locked()
            total_reconnects = sum(s.reconnect_attempts for s in self._slots)
            return {
                "name": self.name,
                "tls_tier": self.tls_tier,
                "provider": self.config.provider,
                "known_hosts_pinned": pinned,
                "pinned_providers": pinned_providers,
                "running": alive,
                "pid": primary_pid,
                "local_port": self.local_port,
                "public_url": primary_url,
                "last_error": self._last_error,
                "last_exit_code": self._last_exit_code,
                "auto_reconnect": self._auto_reconnect,
                "reconnect_attempts": total_reconnects,
                "slot_count": self._effective_slot_count(),
                "active_slot_count": active_slot_count,
                "line_epoch": self._line_epoch,
                "last_rotated_epoch": self._last_rotated_epoch,
                "expired_count": self._expired_count,
                "rotation_count": self._rotation_count,
                "last_rotation_reason": self._last_rotation_reason,
                "last_notice": self._last_notice,
                "primary_slot_id": primary_slot.slot_id if primary_slot is not None else None,
                "primary_slot_provider": primary_slot.active_provider if primary_slot is not None else None,
                "primary_slot_token_fp": (
                    primary_slot.token_hash[:8]
                    if (primary_slot is not None and primary_slot.token_hash)
                    else ""
                ),
                "primary_slot_rotation_count": int(p_lc["rotation_count"]),
                "primary_uptime_s": p_lc["uptime_s"],
                "primary_expected_lifetime_s": p_lc["expected_lifetime_s"],
                "primary_remaining_s": p_lc["remaining_s"],
                "primary_hard_remaining_s": p_lc["hard_remaining_s"],
                "primary_next_rotate_in_s": p_lc["next_rotate_in_s"],
                "slots": slots_view,
            }
