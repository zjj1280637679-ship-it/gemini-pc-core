"""Formal unit tests for core/decision_kernel.py (DECISION_TOPOLOGY_THEORY axioms)."""

from __future__ import annotations

import itertools
import unittest

from core.decision_kernel import (
    ChannelHealthState,
    Deontic,
    EpochVector,
    HysteresisProberState,
    MonotonicWindow,
    V5,
    agg5,
    and5,
    cyclic_arc_contains,
    evaluate_deontic,
    gate,
    neg_t,
    or5,
    override5,
    resolve_deny,
)


class TestDecisionKernel(unittest.TestCase):
    def test_v5_all_four_operators_associative_exhaustive_125(self) -> None:
        vals = list(V5)
        for op in (and5, or5, agg5, override5):
            for a, b, c in itertools.product(vals, repeat=3):
                self.assertEqual(op(op(a, b), c), op(a, op(b, c)), f"non-associative for {op.__name__}({a},{b},{c})")
            for a in vals:
                self.assertEqual(op(V5.NA, a), a)
                self.assertEqual(op(a, V5.NA), a)
                self.assertEqual(op(a, a), a)

    def test_ce04_and_ce06_v5_safety_invariants(self) -> None:
        # CE-04: override5 NEVER skips SUSP (only passes through on NA)
        self.assertIs(override5(V5.SUSP, V5.T), V5.SUSP)
        self.assertIs(override5(V5.NA, V5.T), V5.T)
        # Strict F absorbs SUSP in safety conjunction and5
        self.assertIs(and5(V5.F, V5.SUSP), V5.F)
        # Peer conflict exposes TOP, and CR-4 resolves deny-overrides
        self.assertIs(agg5(V5.T, V5.F), V5.TOP)
        self.assertIs(resolve_deny(V5.TOP), V5.F)
        # Gate functor Γ_G lazy NA on F/NA, propagates SUSP/TOP
        called = []
        self.assertIs(gate(V5.F, lambda: (called.append(1) or V5.T)), V5.NA)
        self.assertEqual(called, [])
        self.assertIs(gate(V5.SUSP, lambda: V5.T), V5.SUSP)
        self.assertIs(neg_t(V5.T), V5.F)

    def test_deontic_dual_channel_ce09(self) -> None:
        self.assertIs(evaluate_deontic(V5.T, V5.T), Deontic.INDIFFERENT)
        self.assertIs(evaluate_deontic(V5.T, V5.F), Deontic.OBLIGATED)
        self.assertIs(evaluate_deontic(V5.F, V5.T), Deontic.FORBIDDEN)
        self.assertIs(evaluate_deontic(V5.F, V5.F), Deontic.DILEMMA)
        self.assertIs(evaluate_deontic(V5.TOP, V5.T), Deontic.CONFLICT)
        self.assertIs(evaluate_deontic(V5.SUSP, V5.T), Deontic.SUSPENDED)
        self.assertIs(evaluate_deontic(V5.NA, V5.T), Deontic.NOOP)

    def test_time_and_boundary_axioms_t1_b1_b2(self) -> None:
        # Axiom T-1: midnight-wrapping arc [23, 7) on S^1_24
        self.assertTrue(cyclic_arc_contains(23.0, 23.0, 7.0, 24.0))
        self.assertTrue(cyclic_arc_contains(2.5, 23.0, 7.0, 24.0))
        self.assertFalse(cyclic_arc_contains(7.0, 23.0, 7.0, 24.0))  # right-open!
        self.assertFalse(cyclic_arc_contains(12.0, 23.0, 7.0, 24.0))

        # Axiom B-1/B-2: fail-closed at exact expire_mono
        w = MonotonicWindow(100.0, 10.0)
        self.assertTrue(w.is_valid(100.0))
        self.assertTrue(w.is_valid(109.999))
        self.assertFalse(w.is_valid(110.0))  # exact boundary -> denied!

    def test_primitive_7_prime_hysteresis_and_stale_epoch_ce08_ce10(self) -> None:
        now = [100.0]
        h = HysteresisProberState(k_ok=1, k_fail=2, min_dwell_s=5.0, clock=lambda: now[0])
        self.assertIs(h.as_v5(), V5.NA)
        h.mark_starting(route_epoch=2)
        self.assertIs(h.as_v5(), V5.SUSP)

        # Stale epoch probe ignored (CR-2)
        st, tr = h.record_probe(probe_epoch=1, ok=True, latency_ms=10.0)
        self.assertIs(st, ChannelHealthState.STARTING_UNVERIFIED)
        self.assertFalse(tr)

        # Valid epoch promotes to READY_VERIFIED
        st, tr = h.record_probe(probe_epoch=2, ok=True, latency_ms=42.0)
        self.assertIs(st, ChannelHealthState.READY_VERIFIED)
        self.assertTrue(tr)

        # Single transient failure does NOT flip state (anti-Zeno)
        now[0] += 1.0
        st, tr = h.record_probe(probe_epoch=2, ok=False, reason="blip")
        self.assertIs(st, ChannelHealthState.READY_VERIFIED)
        self.assertFalse(tr)

        # Second failure BEFORE min_dwell_s still holds; AFTER min_dwell_s flips to DEGRADED
        now[0] += 1.0
        st, tr = h.record_probe(probe_epoch=2, ok=False, reason="blip2")
        self.assertIs(st, ChannelHealthState.READY_VERIFIED)
        now[0] += 5.0
        st, tr = h.record_probe(probe_epoch=2, ok=False, reason="down")
        self.assertIs(st, ChannelHealthState.DEGRADED)
        self.assertTrue(tr)

    def test_epoch_vector_2d_monotonic_without_ctrl_axis(self) -> None:
        ep = EpochVector()
        s0 = ep.snapshot()
        self.assertEqual(set(s0.keys()), {"e_route", "e_hs"})
        self.assertEqual(s0, {"e_route": 1, "e_hs": 1})
        self.assertFalse(hasattr(ep, "bump_ctrl"))

        # Route bumps independently of handshake epoch
        self.assertEqual(ep.bump_route(), 2)
        self.assertEqual(ep.bump_route(), 3)
        self.assertEqual(ep.snapshot(), {"e_route": 3, "e_hs": 1})

        # Handshake bumps independently of route epoch
        self.assertEqual(ep.bump_hs(), 2)
        self.assertEqual(ep.snapshot(), {"e_route": 3, "e_hs": 2})


if __name__ == "__main__":
    unittest.main()
