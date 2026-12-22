"""Spec 02 (P2): Zero-Trust Handshake & Capability Contract Bus.

Implements:
- Live-probe registration (rejects dead or unreachable endpoints).
- Canonical JSON + SHA-256 capability fingerprint pinning (`capabilities_sha256`).
  Any runtime drift triggers Rug Pull defense: CR-1/CR-4 hard deny (never retried in
  Primitive 8!), e_hs += 1, status -> SUSPENDED_REVERIFY, and O(audit_drift).
- Audience-bound minimum-capability tokens (RFC 8707 semantics):
  tau = <sub, aud, scopes, e_hs, [t0, t_exp)_{T_mono}> stored ONLY as SHA-256 hash.
- 4-state health contract (STARTING / READY / DEGRADED / SUSPENDED_REVERIFY) +
  unregistered hidden-entry invariant (`list_entities()` returns [] when empty).
- Immediate revocation on disconnect (O(revoke_token) -> old token 401).
- Zero-secret `ingress.route_changed` event pub/sub for optional plugins (K_plug = ∅ works!).
- LocalTransport abstraction (Phase 1 strict loopback HTTP, Phase 2 Named Pipe slot).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from core.decision_kernel import EpochVector, MonotonicWindow, V5, resolve_deny


class EntityState(str, Enum):
    STARTING = "STARTING"
    READY = "READY"
    DEGRADED = "DEGRADED"
    SUSPENDED_REVERIFY = "SUSPENDED_REVERIFY"


def canonical_capabilities_hash(manifest: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 fingerprint over routes, scopes, tools & trust profile."""
    normalized = {
        "entity_id": str(manifest.get("entity_id") or ""),
        "kind": str(manifest.get("kind") or "station"),
        "routes": sorted(str(r) for r in (manifest.get("routes") or [])),
        "scopes": sorted(str(s) for s in (manifest.get("scopes") or [])),
        "tools_fingerprint": str(manifest.get("tools_fingerprint") or ""),
        "upstream_url": str(manifest.get("upstream_url") or "").rstrip("/"),
    }
    blob = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def hash_secret(raw: str) -> str:
    return hashlib.sha256((raw or "").encode("utf-8")).hexdigest()


def _default_live_probe(url: str, timeout_s: float = 2.0) -> tuple[bool, str]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "invalid_probe_url"
    try:
        req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
        host_low = (parsed.hostname or "").lower()
        if host_low in ("127.0.0.1", "localhost", "::1"):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            cm = opener.open(req, timeout=timeout_s)
        else:
            cm = urllib.request.urlopen(req, timeout=timeout_s)
        with cm as resp:
            if 200 <= resp.status < 300:
                return True, f"http_{resp.status}"
            return False, f"http_{resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"http_{exc.code}"
    except Exception as exc:
        return False, f"probe_error:{type(exc).__name__}"


@dataclass
class ScopedTokenRecord:
    token_id: str
    token_hash: str
    sub: str
    aud: str
    scopes: frozenset[str]
    e_hs: int
    window: MonotonicWindow
    revoked: bool = False


@dataclass
class RegisteredEntity:
    entity_id: str
    kind: str  # "station" | "plugin"
    display_name: str
    upstream_url: str
    health_path: str
    routes: tuple[str, ...]
    scopes: frozenset[str]
    capabilities_sha256: str
    state: EntityState
    e_hs: int
    token_id: str
    registered_at_mono: float
    last_verified_mono: float
    last_reason: str = "verified"
    metadata: dict[str, Any] = field(default_factory=dict)


class LocalTransportDescriptor:
    """Phase 1/Phase 2 transport abstraction (Loopback HTTP now, Named Pipe slot reserved)."""

    def __init__(self, kind: str = "loopback_http", address: str = "127.0.0.1:18095") -> None:
        self.kind = kind
        self.address = address

    def snapshot(self) -> dict[str, Any]:
        return {
            "active_transport": self.kind,
            "address": self.address,
            "phase2_slot": r"\\.\pipe\gemini-pc-core-handshake (CurrentUserOnly ACL)",
        }


class HandshakeBus:
    """Zero-Trust Handshake & Capability Contract Bus (Pillar 2)."""

    def __init__(
        self,
        *,
        epochs: EpochVector,
        probe_fn: Callable[[str], tuple[bool, str]] | None = None,
        clock: Callable[[], float] | None = None,
        transport: LocalTransportDescriptor | None = None,
    ) -> None:
        self.epochs = epochs
        self._probe = probe_fn or _default_live_probe
        self._clock = clock or time.monotonic
        self.transport = transport or LocalTransportDescriptor()
        self._lock = threading.RLock()
        self._entities: dict[str, RegisteredEntity] = {}
        self._tokens: dict[str, ScopedTokenRecord] = {}  # keyed by token_hash
        self._audit_log: list[dict[str, Any]] = []
        self._route_events: list[dict[str, Any]] = []
        self._audit_seq: int = 0
        self._route_event_seq: int = 0
        self._subscribers: list[Callable[[dict[str, Any]], None]] = []

    def _audit_locked(self, event: str, detail: dict[str, Any]) -> None:
        self._audit_seq += 1
        self._audit_log.append(
            {
                "seq": self._audit_seq,
                "ts_mono": round(self._clock(), 3),
                "event": event,
                "epochs": self.epochs.snapshot(),
                "detail": detail,
            }
        )
        if len(self._audit_log) > 200:
            self._audit_log = self._audit_log[-200:]

    def issue_token(
        self,
        *,
        sub: str,
        aud: str,
        scopes: list[str] | set[str],
        ttl_s: float = 86400.0,
        prefix: str = "gpc",
    ) -> tuple[str, dict[str, Any]]:
        """Mint a CSPRNG scoped token; store ONLY SHA-256 hash in memory."""
        raw_token = f"{prefix}_{secrets.token_urlsafe(24)}"
        th = hash_secret(raw_token)
        tid = "tok_" + secrets.token_hex(6)
        now = self._clock()
        with self._lock:
            e_hs = self.epochs.snapshot()["e_hs"]
            if len(self._tokens) > 256:
                stale_hashes = [
                    k
                    for k, v in self._tokens.items()
                    if v.revoked or (not v.window.is_valid(now)) or v.e_hs != e_hs
                ]
                for k in stale_hashes:
                    self._tokens.pop(k, None)
                if len(self._tokens) > 1024:
                    by_exp = sorted(self._tokens.items(), key=lambda kv: kv[1].window.expire_mono)
                    excess = len(self._tokens) - 1024
                    for k, _ in by_exp[:excess]:
                        self._tokens.pop(k, None)
            rec = ScopedTokenRecord(
                token_id=tid,
                token_hash=th,
                sub=sub,
                aud=aud,
                scopes=frozenset(scopes),
                e_hs=e_hs,
                window=MonotonicWindow(now, ttl_s),
            )
            self._tokens[th] = rec
            self._audit_locked("token_issued", {"token_id": tid, "sub": sub, "aud": aud, "scopes": sorted(scopes)})
            return raw_token, {
                "token_id": tid,
                "sub": sub,
                "aud": aud,
                "scopes": sorted(scopes),
                "e_hs": e_hs,
                "ttl_s": ttl_s,
            }

    def verify_token(
        self,
        raw_token: str,
        *,
        expected_aud: str,
        required_scope: str | None = None,
    ) -> tuple[V5, str, ScopedTokenRecord | None]:
        """Verify token against SHA-256, aud (RFC 8707), scope, e_hs, and [t0, t_exp) (B-2).

        Pure read-only lazy expiration: NEVER mutates last_active_at (Frame Invariance).
        """
        if not raw_token:
            return V5.F, "missing_token", None
        th = hash_secret(raw_token)
        now = self._clock()
        with self._lock:
            rec = self._tokens.get(th)
            if rec is None or not hmac.compare_digest(rec.token_hash, th):
                return V5.F, "unknown_token", None
            if rec.revoked:
                return V5.F, "token_revoked", None
            if not rec.window.is_valid(now):
                return V5.F, "token_expired", None
            cur_e_hs = self.epochs.snapshot()["e_hs"]
            if rec.e_hs != cur_e_hs:
                return V5.F, "token_stale_epoch", None
            if rec.aud != expected_aud:
                return V5.F, "audience_mismatch_confused_deputy", None
            if required_scope and required_scope not in rec.scopes:
                return V5.F, f"scope_denied:{required_scope}", None
            return V5.T, "ok", rec

    def register_entity(
        self,
        *,
        entity_id: str,
        kind: str,
        display_name: str,
        upstream_url: str,
        health_path: str = "/health",
        routes: list[str] | None = None,
        scopes: list[str] | None = None,
        tools_fingerprint: str = "",
        ttl_s: float = 86400.0,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[bool, str, dict[str, Any]]:
        """Formally register a station or plugin ONLY after live probing succeeds."""
        eid = (entity_id or "").strip()
        up = (upstream_url or "").strip().rstrip("/")
        if not eid or not up:
            return False, "missing_entity_id_or_upstream", {}

        # Live probe gate: refuse dead/fake endpoints!
        probe_url = up + ("/" + health_path.lstrip("/") if health_path else "")
        ok, probe_reason = self._probe(probe_url)
        if not ok:
            with self._lock:
                self._audit_locked("register_rejected_probe_failed", {"entity_id": eid, "reason": probe_reason})
            return False, f"live_probe_failed:{probe_reason}", {}

        manifest = {
            "entity_id": eid,
            "kind": kind,
            "routes": list(routes or []),
            "scopes": list(scopes or []),
            "tools_fingerprint": tools_fingerprint,
            "upstream_url": up,
        }
        cap_hash = canonical_capabilities_hash(manifest)
        raw_token, tok_meta = self.issue_token(
            sub=eid,
            aud=eid,
            scopes=list(scopes or ["mcp"]),
            ttl_s=ttl_s,
            prefix="gpc",
        )
        now = self._clock()
        with self._lock:
            e_hs = self.epochs.snapshot()["e_hs"]
            ent = RegisteredEntity(
                entity_id=eid,
                kind=kind,
                display_name=display_name or eid,
                upstream_url=up,
                health_path=health_path,
                routes=tuple(sorted(routes or [])),
                scopes=frozenset(scopes or ["mcp"]),
                capabilities_sha256=cap_hash,
                state=EntityState.READY,
                e_hs=e_hs,
                token_id=tok_meta["token_id"],
                registered_at_mono=now,
                last_verified_mono=now,
                last_reason=f"probe_ok:{probe_reason}",
                metadata=dict(metadata or {}),
            )
            self._entities[eid] = ent
            self._audit_locked(
                "entity_registered",
                {"entity_id": eid, "kind": kind, "capabilities_sha256": cap_hash[:16]},
            )
            return True, "registered", {
                "entity": self._serialize_entity(ent),
                "access_token": raw_token,  # returned ONCE at registration; never stored in plaintext
                "token_meta": tok_meta,
            }

    def verify_capabilities(self, entity_id: str, live_manifest: dict[str, Any]) -> tuple[V5, str]:
        """Detect Rug Pull: any capability hash drift triggers CR-1/CR-4 deny + e_hs+1 + SUSPENDED_REVERIFY."""
        live_hash = canonical_capabilities_hash(live_manifest)
        with self._lock:
            ent = self._entities.get(entity_id)
            if ent is None:
                return V5.NA, "entity_not_registered"
            if hmac.compare_digest(ent.capabilities_sha256, live_hash):
                ent.last_verified_mono = self._clock()
                if ent.state is EntityState.READY:
                    return V5.T, "capabilities_pinned_ok"
                return V5.F, f"entity_state:{ent.state.value}"

            # Rug Pull detected! Conflict (T_old_lease ⊕_5 F_drift = TOP) resolved strictly to F (CR-4)
            verdict = resolve_deny(V5.TOP)
            new_e = self.epochs.bump_hs()
            ent.state = EntityState.SUSPENDED_REVERIFY
            ent.last_reason = "capability_hash_drift_rug_pull"
            for tok in self._tokens.values():
                if tok.sub == entity_id or tok.aud == entity_id:
                    tok.revoked = True
            self._audit_locked(
                "rug_pull_detected_suspended",
                {
                    "entity_id": entity_id,
                    "pinned_sha256": ent.capabilities_sha256[:16],
                    "live_sha256": live_hash[:16],
                    "new_e_hs": new_e,
                },
            )
            return verdict, "capability_hash_drift_rug_pull"

    def reapprove_capabilities(self, entity_id: str, new_manifest: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        """Explicit human re-approval after capability drift review."""
        new_hash = canonical_capabilities_hash(new_manifest)
        with self._lock:
            ent = self._entities.get(entity_id)
            if ent is None:
                return False, "entity_not_found", {}
            ent.capabilities_sha256 = new_hash
            ent.routes = tuple(sorted(new_manifest.get("routes") or ent.routes))
            ent.state = EntityState.READY
            ent.e_hs = self.epochs.snapshot()["e_hs"]
            ent.last_verified_mono = self._clock()
            ent.last_reason = "human_reapproved"
            self._audit_locked("capabilities_reapproved", {"entity_id": entity_id, "new_sha256": new_hash[:16]})
            return True, "reapproved", self._serialize_entity(ent)

    def disconnect_entity(self, entity_id: str) -> bool:
        """O(revoke_token): unregister entity and immediately revoke all bound tokens."""
        with self._lock:
            ent = self._entities.pop(entity_id, None)
            if ent is None:
                return False
            self.epochs.bump_hs()
            for tok in self._tokens.values():
                if tok.sub == entity_id or tok.aud == entity_id:
                    tok.revoked = True
            self._audit_locked("entity_disconnected_revoked", {"entity_id": entity_id})
            return True

    def get_ready_entity(self, entity_id: str) -> RegisteredEntity | None:
        with self._lock:
            ent = self._entities.get(entity_id)
            if ent is not None and ent.state is EntityState.READY:
                return ent
            return None

    def list_entities(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._serialize_entity(e) for e in self._entities.values()]

    def subscribe_route_events(self, cb: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._subscribers.append(cb)

    def emit_route_changed(
        self,
        *,
        e_route: int,
        line_name: str,
        public_url: str | None,
        tls_tier: str,
        ready_verified: bool,
        latency_ms: float | None = None,
    ) -> dict[str, Any]:
        """Emit zero-secret `ingress.route_changed` event for optional plugins."""
        with self._lock:
            self._route_event_seq += 1
            ev = {
                "event": "ingress.route_changed",
                "seq": self._route_event_seq,
                "e_route": int(e_route),
                "line_name": line_name,
                "public_url": public_url,
                "tls_tier": tls_tier,
                "ready_verified": bool(ready_verified),
                "latency_ms": latency_ms,
                "ts_mono": round(self._clock(), 3),
            }
            self._route_events.append(ev)
            if len(self._route_events) > 100:
                self._route_events = self._route_events[-100:]
            subs = list(self._subscribers)
        for cb in subs:
            try:
                cb(ev)
            except Exception:
                pass
        return ev

    def recent_route_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._route_events[-20:])

    def audit_tail(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._audit_log[-30:])

    def _serialize_entity(self, ent: RegisteredEntity) -> dict[str, Any]:
        return {
            "entity_id": ent.entity_id,
            "kind": ent.kind,
            "display_name": ent.display_name,
            "upstream_url": ent.upstream_url,
            "routes": list(ent.routes),
            "scopes": sorted(ent.scopes),
            "capabilities_sha256": ent.capabilities_sha256,
            "state": ent.state.value,
            "e_hs": ent.e_hs,
            "last_reason": ent.last_reason,
            "metadata": dict(ent.metadata),
        }
