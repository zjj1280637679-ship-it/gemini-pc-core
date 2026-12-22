"""Automated regression gate wrapping the v2.0 Dual-Coordinate Anti-Early-Stop Harness.

Verifies:
1. Coordinate System 1 (Ontology) x Coordinate System 2 (Entropy E1-E4) zero drift,
   zero broken AST anchors, zero leaked developer/AstrBot paths in installer scripts.
2. Forward Fully-Serialized 4-Stage Pipeline (P01-P13): 13/13 green.
3. Multi-Round Decoupled Parallel Execution + Race Invariants (R1-R5 x 2 rounds in CI): 100% green.
4. Strict Bidirectional Equivalence (Serial Effect == Parallel Effect, 0 backpropagation faults).
5. Anti-Early-Stop Honesty Proof: when Tier 2/3 live runs are NOT executed (`include_live=False`),
   `terminal_expectation_v5` MUST honestly stay `SUSP` (never falsely claiming `T` early!).
"""

from __future__ import annotations

import unittest

from verify.dual_coord_bidir_harness import run_bidirectional_verification


class TestDualCoordinateBidirectional(unittest.TestCase):
    def test_dual_coord_serial_parallel_and_anti_early_stop_honesty(self) -> None:
        rep = run_bidirectional_verification(write_report=False, race_rounds=2, include_live=False)
        self.assertEqual(
            rep["backpropagation_faults"],
            [],
            f"Backpropagation faults detected: {rep['backpropagation_faults']}",
        )
        self.assertEqual(rep["sandbox_bidir_v5"], "T")
        self.assertTrue(rep["coord_audit"]["passed"], f"Coord audit failed: {rep['coord_audit']}")
        self.assertTrue(rep["forward_serial"]["passed"], f"Forward serial failed: {rep['forward_serial']}")
        self.assertTrue(rep["decoupled_parallel"]["passed"], f"Decoupled parallel failed: {rep['decoupled_parallel']}")
        self.assertEqual(rep["bidirectional_mismatches"], [])
        # Anti-Early-Stop proof: Tier 1 sandbox alone MUST NEVER fake terminal_expectation_v5 == "T"!
        self.assertEqual(
            rep["terminal_expectation_v5"],
            "SUSP",
            "Anti-Early-Stop guard broken: Tier 1 sandbox must not claim terminal V5.T without Tier 2/3!",
        )
        self.assertGreaterEqual(len(rep["terminal_expectation_ledger"]["early_stop_gaps"]), 1)


if __name__ == "__main__":
    unittest.main()
