"""Formal Decision Kernel implementing DECISION_TOPOLOGY_THEORY.md axioms.

Provides:
- V5 extended bilattice {NA, SUSP, F, T, TOP} + exact operators (and5, or5, agg5, override5, gate).
- Deontic dual-channel evaluator (v_act, v_omit) -> I / O / F / DILEMMA / CONFLICT / SUSP / NOOP.
- Time & boundary axioms: T_mono [start, exp) fail-closed boundary (B-1/B-2) + S^1 directed arc (T-1).
- Primitive 7' Schmitt hysteresis + minimum dwell tau_d.
- 2D monotonic Epoch fiber vector (e_route, e_hs) for CR-2 phase-change invalidation.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable


class V5(str, Enum):
    NA = "NA"        # Not applicable / un-triggered identity element
    SUSP = "SUSP"    # Epistemic gap / bounded suspension (⊥_μ)
    F = "F"          # Evidence for deny
    T = "T"          # Evidence for allow
    TOP = "TOP"      # Over-determined conflict (⊤)


class Deontic(str, Enum):
    NOOP = "NOOP"                  # Outer gate NA -> transparent silence
    INDIFFERENT = "INDIFFERENT"    # I(α): P(α) ∧ P(¬α) — optional / advisory
    OBLIGATED = "OBLIGATED"        # O(α): P(α) ∧ F(¬α) — mandatory (finally/watchdog)
    FORBIDDEN = "FORBIDDEN"        # F(α): F(α) ∧ P(¬α) — hard deny
    DILEMMA = "DILEMMA"            # F(α) ∧ F(¬α) — deontic deadlock -> escalate
    CONFLICT = "CONFLICT"          # Single-channel ⊤ -> synchronous resolve + O(audit)
    SUSPENDED = "SUSPENDED"        # ⊥_μ -> bounded wait/poll/watch (ω_n ≡ ω_0)


_B4_COORDS: dict[V5, tuple[int, int]] = {
    V5.F: (0, 1),
    V5.SUSP: (0, 0),
    V5.T: (1, 0),
    V5.TOP: (1, 1),
}
_COORDS_B4: dict[tuple[int, int], V5] = {v: k for k, v in _B4_COORDS.items()}

# Single source of truth for trust lattice ordering & Pinggy relay host suffixes
TLS_TIER_RANK: dict[str, int] = {
    "self": 3,
    "provider_edge": 2,
    "untrusted_relay": 1,
}
PINGGY_HOST_SUFFIXES: tuple[str, ...] = (
    ".pinggy-free.link",
    ".free.pinggy.net",
    ".pinggy.link",
)
NGROK_HOST_SUFFIXES: tuple[str, ...] = (
    ".ngrok-free.app",
    ".ngrok-free.dev",
    ".ngrok.app",
    ".ngrok.io",
)
DEVTUNNEL_HOST_SUFFIXES: tuple[str, ...] = (
    ".devtunnels.ms",
)
ZROK_HOST_SUFFIXES: tuple[str, ...] = (
    ".zrok.io",
)


def is_trust_strictly_higher(src_tier: str, dst_tier: str) -> bool:
    """Return True iff `src_tier` strictly dominates `dst_tier` in the trust lattice."""
    s_rank = TLS_TIER_RANK.get((src_tier or "").strip(), 0)
    d_rank = TLS_TIER_RANK.get((dst_tier or "").strip(), 0)
    return s_rank > d_rank > 0


def neg_t(x: V5) -> V5:
    if x is V5.T:
        return V5.F
    if x is V5.F:
        return V5.T
    return x


def and5(x: V5, y: V5) -> V5:
    """Safety conjunction ∧_5: NA is identity, F is absorbing zero."""
    if x is V5.NA:
        return y
    if y is V5.NA:
        return x
    p1, n1 = _B4_COORDS[x]
    p2, n2 = _B4_COORDS[y]
    return _COORDS_B4[(min(p1, p2), max(n1, n2))]


def or5(x: V5, y: V5) -> V5:
    """Optimistic disjunction ∨_5: NA is identity, T is absorbing zero."""
    if x is V5.NA:
        return y
    if y is V5.NA:
        return x
    p1, n1 = _B4_COORDS[x]
    p2, n2 = _B4_COORDS[y]
    return _COORDS_B4[(max(p1, p2), min(n1, n2))]


def agg5(x: V5, y: V5) -> V5:
    """Unbiased peer evidence aggregation ⊕_5: NA < {T, F} < TOP < SUSP."""
    if x is V5.NA:
        return y
    if y is V5.NA:
        return x
    if x is V5.SUSP or y is V5.SUSP:
        return V5.SUSP
    if x is V5.TOP or y is V5.TOP:
        return V5.TOP
    if x is y:
        return x
    return V5.TOP


def override5(high: V5, low: V5) -> V5:
    """Priority override ▷_5 (non-commutative): passes through ONLY on NA."""
    return low if high is V5.NA else high


def gate(g: V5, evaluate_inner: Callable[[], V5]) -> V5:
    """Conditional gating functor Γ_G: lazy NA on F/NA, propagates SUSP/TOP."""
    if g is V5.T:
        return evaluate_inner()
    if g in (V5.F, V5.NA):
        return V5.NA
    return g  # SUSP or TOP propagated faithfully


def resolve_deny(x: V5) -> V5:
    """CR-4 deny-overrides conflict resolution homomorphism ρ_F(TOP) = F."""
    return V5.F if x is V5.TOP else x


def evaluate_deontic(v_act: V5, v_omit: V5 = V5.T) -> Deontic:
    """Stage 2 orthogonal deontic interpreter over (v(α), v(¬α)) ∈ V5 × V5."""
    if v_act is V5.NA and v_omit in (V5.NA, V5.T):
        return Deontic.NOOP
    if v_act is V5.TOP or v_omit is V5.TOP:
        return Deontic.CONFLICT
    if v_act is V5.F and v_omit is V5.F:
        return Deontic.DILEMMA
    if v_act is V5.SUSP or v_omit is V5.SUSP:
        return Deontic.SUSPENDED
    if v_act is V5.T and v_omit is V5.T:
        return Deontic.INDIFFERENT
    if v_act is V5.T and v_omit is V5.F:
        return Deontic.OBLIGATED
    if v_act is V5.F and v_omit is V5.T:
        return Deontic.FORBIDDEN
    return Deontic.NOOP


# ---------------------------------------------------------------------------
# Time & Boundary Axioms (T-1, T-2, B-1, B-2)
# ---------------------------------------------------------------------------

def cyclic_arc_contains(t: float, start: float, end: float, period: float) -> bool:
    """Axiom T-1: Directed half-open arc [start, end) on S^1_P (handles midnight wrap)."""
    if period <= 0:
        raise ValueError("period must be > 0")
    span = (end - start) % period
    if span == 0:
        return False
    return ((t - start) % period) < span


@dataclass(frozen=True)
class MonotonicWindow:
    """Axioms T-2, B-1, B-2: Left-closed right-open monotonic window [start, exp).

    At the exact boundary now == expire_mono, returns False (Fail-Closed Boundary).
    """

    start_mono: float
    ttl_s: float

    @property
    def expire_mono(self) -> float:
        return self.start_mono + max(0.0, float(self.ttl_s))

    def is_valid(self, now_mono: float) -> bool:
        if self.ttl_s <= 0:
            return False
        return self.start_mono <= now_mono < self.expire_mono

    def remaining_s(self, now_mono: float) -> float:
        return max(0.0, self.expire_mono - now_mono)


# ---------------------------------------------------------------------------
# Primitive 7': Schmitt Trigger Hysteresis + Minimum Dwell (tau_d)
# ---------------------------------------------------------------------------

class ChannelHealthState(str, Enum):
    STOPPED = "STOPPED"
    STARTING_UNVERIFIED = "STARTING_UNVERIFIED"
    READY_VERIFIED = "READY_VERIFIED"
    DEGRADED = "DEGRADED"


class HysteresisProberState:
    """Primitive 7' anti-Zeno state tracker bound strictly to T_mono.

    - STOPPED -> STARTING_UNVERIFIED on start() (V5.SUSP, never V5.NA or V5.T)
    - STARTING_UNVERIFIED -> READY_VERIFIED after k_ok consecutive successes
    - READY_VERIFIED -> DEGRADED after k_fail consecutive failures AND dwell >= min_dwell_s
    - DEGRADED -> READY_VERIFIED after k_ok consecutive successes AND dwell >= min_dwell_s
    """

    def __init__(
        self,
        *,
        k_ok: int = 1,
        k_fail: int = 2,
        min_dwell_s: float = 3.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.k_ok = max(1, int(k_ok))
        self.k_fail = max(1, int(k_fail))
        self.min_dwell_s = max(0.0, float(min_dwell_s))
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self.state: ChannelHealthState = ChannelHealthState.STOPPED
        self.last_transition_mono: float = self._clock()
        self.consecutive_ok: int = 0
        self.consecutive_fail: int = 0
        self.last_latency_ms: float | None = None
        self.last_reason: str = "stopped"
        self.route_epoch: int = 0

    def mark_starting(self, route_epoch: int) -> ChannelHealthState:
        with self._lock:
            self.route_epoch = int(route_epoch)
            self.state = ChannelHealthState.STARTING_UNVERIFIED
            self.last_transition_mono = self._clock()
            self.consecutive_ok = 0
            self.consecutive_fail = 0
            self.last_latency_ms = None
            self.last_reason = "probing_unverified"
            return self.state

    def mark_stopped(self, route_epoch: int, reason: str = "stopped") -> ChannelHealthState:
        with self._lock:
            self.route_epoch = int(route_epoch)
            self.state = ChannelHealthState.STOPPED
            self.last_transition_mono = self._clock()
            self.consecutive_ok = 0
            self.consecutive_fail = 0
            self.last_latency_ms = None
            self.last_reason = reason
            return self.state

    def record_probe(
        self,
        *,
        probe_epoch: int,
        ok: bool,
        latency_ms: float | None = None,
        reason: str = "",
    ) -> tuple[ChannelHealthState, bool]:
        """Apply a probe result. Stale-epoch probes are ignored (CR-2).

        Returns `(current_state, transitioned)`.
        """
        with self._lock:
            if int(probe_epoch) != self.route_epoch:
                return self.state, False
            if self.state is ChannelHealthState.STOPPED:
                return self.state, False
            now = self._clock()
            dwell = now - self.last_transition_mono
            transitioned = False
            if ok:
                self.consecutive_ok += 1
                self.consecutive_fail = 0
                self.last_latency_ms = latency_ms
                if self.state is ChannelHealthState.STARTING_UNVERIFIED:
                    if self.consecutive_ok >= self.k_ok:
                        self.state = ChannelHealthState.READY_VERIFIED
                        self.last_transition_mono = now
                        self.last_reason = "ready_verified"
                        transitioned = True
                elif self.state is ChannelHealthState.DEGRADED:
                    if self.consecutive_ok >= self.k_ok and dwell >= self.min_dwell_s:
                        self.state = ChannelHealthState.READY_VERIFIED
                        self.last_transition_mono = now
                        self.last_reason = "recovered_verified"
                        transitioned = True
            else:
                self.consecutive_fail += 1
                self.consecutive_ok = 0
                self.last_reason = reason or "probe_failed"
                if self.state is ChannelHealthState.READY_VERIFIED:
                    if self.consecutive_fail >= self.k_fail and dwell >= self.min_dwell_s:
                        self.state = ChannelHealthState.DEGRADED
                        self.last_transition_mono = now
                        transitioned = True
            return self.state, transitioned

    def as_v5(self) -> V5:
        with self._lock:
            if self.state is ChannelHealthState.STOPPED:
                return V5.NA
            if self.state is ChannelHealthState.STARTING_UNVERIFIED:
                return V5.SUSP
            if self.state is ChannelHealthState.READY_VERIFIED:
                return V5.T
            return V5.F

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "state": self.state.value,
                "v5": self.as_v5().value,
                "ready_verified": self.state is ChannelHealthState.READY_VERIFIED,
                "route_epoch": self.route_epoch,
                "consecutive_ok": self.consecutive_ok,
                "consecutive_fail": self.consecutive_fail,
                "last_latency_ms": self.last_latency_ms,
                "last_reason": self.last_reason,
            }


# ---------------------------------------------------------------------------
# 2D Monotonic Epoch Fiber Vector (CR-2: Route × Handshake)
# ---------------------------------------------------------------------------

class EpochVector:
    """Orthogonal 2D monotonic epoch vector e = (e_route, e_hs)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._e_route = 1
        self._e_hs = 1

    def bump_route(self) -> int:
        with self._lock:
            self._e_route += 1
            return self._e_route

    def bump_hs(self) -> int:
        with self._lock:
            self._e_hs += 1
            return self._e_hs

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "e_route": self._e_route,
                "e_hs": self._e_hs,
            }
