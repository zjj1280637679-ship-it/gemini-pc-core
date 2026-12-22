"""First-class CLI for the Dual-Coordinate Bidirectional & Anti-Early-Stop Verifier (`python -m verify` / `gpc-verify`).

Runs:
1. Coordinate System 1 (Ontology) x Coordinate System 2 (Entropy E1-E4) consistency audit
2. Forward Fully-Serialized 4-Stage Pipeline (Stage 1 Main -> Stage 2 Lifecycle -> Stage 3 Watchdog -> Stage 4 Virtual User)
3. Multi-Round Decoupled Parallel Runtime & Concurrency Race Invariants (R1-R5)
4. Bidirectional Serial <-> Parallel Equivalence & Backpropagation Diff
5. Optional Tier 2 Live Public HTTPS Sustained Dwell Watchdog (`--include-live`)
6. V5 Three-Tier Anti-Early-Stop Terminal Expectation Ledger (`F8` Law)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.decision_kernel import V5
from verify.dual_coord_bidir_harness import run_bidirectional_verification


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


class _Style:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def amber(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)


def _format_table(headers: list[str], rows: list[list[str]]) -> list[str]:
    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def _row(cells: list[str]) -> str:
        return "|" + "|".join(f" {cells[i]:<{widths[i]}} " for i in range(len(widths))) + "|"

    out = [sep, _row(headers), sep]
    for r in rows:
        out.append(_row(r))
    out.append(sep)
    return out


def _color_v5(val: str, st: _Style) -> str:
    if val == "T":
        return st.green("T")
    if val == "SUSP":
        return st.amber("SUSP")
    if val == "F":
        return st.red("F")
    return st.dim(val)


def _render_report(rep: dict[str, Any], st: _Style, *, wrote_report: bool) -> str:
    s = rep["summary"]
    coord = rep["coord_audit"]
    serial = rep["forward_serial"]
    par = rep["decoupled_parallel"]
    live = rep.get("live_public_tier2")
    ledger = rep["terminal_expectation_ledger"]

    stage_counts: dict[str, list[int]] = {}
    for p in (serial.get("probes") or {}).values():
        stg = str(p.get("stage") or "unknown")
        pair = stage_counts.setdefault(stg, [0, 0])
        pair[1] += 1
        if p.get("passed"):
            pair[0] += 1
    stage_summary = ", ".join(f"{k}:{v[0]}/{v[1]}" for k, v in stage_counts.items())

    live_status = rep["live_public_tier2_v5"]
    if live is None:
        live_detail = "not executed (pass --include-live for Tier 2 dwell)"
    else:
        n_samples = len(live.get("samples") or [])
        live_detail = f"samples={n_samples}, reason={live.get('reason', '-')}"

    pipeline_rows = [
        [
            "1. Dual-Coord Audit",
            "PASS" if coord["passed"] else "FAIL",
            f"faults={s['coord_faults_count']}, broken_ast={coord['broken_anchors_count']}",
            f"{coord['elapsed_ms']}ms",
        ],
        [
            "2. Forward 4-Stage Serial",
            "PASS" if serial["passed"] else "FAIL",
            f"{s['serial_passed_count']}/{s['serial_total_count']} ({stage_summary})",
            f"{serial['elapsed_ms']}ms",
        ],
        [
            "3. Decoupled Parallel",
            "PASS" if par["passed"] else "FAIL",
            f"{s['parallel_invariants_passed_count']}/{s['parallel_invariants_total_count']} x {s['parallel_race_rounds']} rounds",
            f"{par['elapsed_ms']}ms",
        ],
        [
            "4. Bidir Serial<->Parallel",
            "PASS" if s["bidirectional_equivalence_mismatches"] == 0 else "FAIL",
            f"mismatches={s['bidirectional_equivalence_mismatches']}, backprop_faults={s['total_backprop_faults']}",
            "-",
        ],
        [
            "5. Tier 2 Live Public Dwell",
            live_status,
            live_detail,
            f"{live.get('elapsed_ms', 0.0)}ms" if isinstance(live, dict) and "elapsed_ms" in live else "-",
        ],
    ]

    ledger_rows: list[list[str]] = []
    for sl in ledger.get("slides") or []:
        ledger_rows.append(
            [
                str(sl["slide_id"]),
                str(sl["required_tier"]),
                str(sl["reached_tier"]),
                str(sl["v5"]),
                str(sl["reason"]),
            ]
        )

    lines: list[str] = []
    lines.append(
        st.bold(f"Gemini PC Core v{rep['version']} :: Dual-Coordinate Bidirectional & Anti-Early-Stop Verifier")
    )
    lines.append(st.dim(f"Schema: {rep['schema']} | Elapsed: {rep['elapsed_ms']}ms"))
    lines.append("")
    lines.append(st.cyan("[Pipeline Summary :: 2-Coord x 4-Stage Serial <-> Decoupled Parallel]"))
    lines.extend(_format_table(["Phase", "Status", "Metrics", "Elapsed"], pipeline_rows))
    lines.append("")
    lines.append(st.cyan("[V5 Three-Tier Anti-Early-Stop Ledger (F8 Law)]"))
    lines.extend(_format_table(["Slide", "Required Tier", "Reached Tier", "V5", "Reason"], ledger_rows))
    lines.append("")

    sb_v5 = rep["sandbox_bidir_v5"]
    t2_v5 = rep["live_public_tier2_v5"]
    term_v5 = rep["terminal_expectation_v5"]
    gaps = ledger.get("early_stop_gaps") or []

    lines.append(f"  sandbox_bidir_v5        : {_color_v5(sb_v5, st)}")
    lines.append(f"  live_public_tier2_v5    : {_color_v5(t2_v5, st)}")
    lines.append(
        f"  terminal_expectation_v5 : {_color_v5(term_v5, st)} "
        f"{st.dim(f'(anti-early-stop gaps: {len(gaps)})')}"
    )

    if gaps:
        lines.append("")
        lines.append(st.amber("[Honest Early-Stop Gaps (Refusing Fake-Green)]"))
        for g in gaps:
            lines.append(
                f"  - {g['slide_id']}: reached {g['reached_tier']} < required {g['required_tier']} ({g['reason']})"
            )

    faults = rep.get("backpropagation_faults") or []
    if faults:
        lines.append("")
        lines.append(st.red(f"[Backpropagation Faults ({len(faults)})]"))
        for f in faults:
            lines.append(
                f"  - [{f.get('probe_id', '?')}] ({f.get('direction', '?')}) "
                f"{f.get('coord1_ref', '')} | {f.get('coord2_ref', '')} :: {f.get('detail', f)}"
            )

    if wrote_report:
        lines.append("")
        lines.append(st.dim("Report written: library/verification_report.json"))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m verify",
        description="Dual-Coordinate Serial-Parallel Bidirectional & Anti-Early-Stop Verifier for Gemini PC Core.",
    )
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON summary instead of ASCII table")
    ap.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    ap.add_argument("--no-write", action="store_true", help="Do not overwrite library/verification_report.json")
    ap.add_argument(
        "--include-live",
        action="store_true",
        help="Also run Tier 2 live public HTTPS sustained dwell watchdog against the local running daemon",
    )
    ap.add_argument(
        "--race-rounds",
        type=int,
        default=3,
        help="Number of consecutive concurrency stress rounds (anti-first-green, default 3)",
    )
    ap.add_argument(
        "--dwell-samples",
        type=int,
        default=3,
        help="Number of sustained live public dwell samples when --include-live is set (default 3)",
    )
    ap.add_argument(
        "--dwell-interval-s",
        type=float,
        default=3.0,
        help="Seconds between sustained live dwell samples when --include-live is set (default 3.0)",
    )
    ap.add_argument(
        "--strict-terminal",
        action="store_true",
        help="Exit non-zero if terminal_expectation_v5 != T (fails even on honest SUSP)",
    )
    args = ap.parse_args(argv)

    write_report = not args.no_write
    rep = run_bidirectional_verification(
        write_report=write_report,
        race_rounds=max(1, args.race_rounds),
        include_live=args.include_live,
        dwell_samples=max(1, args.dwell_samples),
        dwell_interval_s=max(0.0, args.dwell_interval_s),
    )

    if args.json:
        print(
            json.dumps(
                {
                    "schema": rep["schema"],
                    "version": rep["version"],
                    "elapsed_ms": rep["elapsed_ms"],
                    "overall_passed": rep["overall_passed"],
                    "sandbox_bidir_v5": rep["sandbox_bidir_v5"],
                    "live_public_tier2_v5": rep["live_public_tier2_v5"],
                    "terminal_expectation_v5": rep["terminal_expectation_v5"],
                    "summary": rep["summary"],
                    "early_stop_gaps": rep["terminal_expectation_ledger"]["early_stop_gaps"],
                    "backpropagation_faults": rep["backpropagation_faults"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        st = _Style(_use_color(args.no_color))
        print(_render_report(rep, st, wrote_report=write_report))

    if args.strict_terminal:
        return 0 if rep["terminal_expectation_v5"] == V5.T.value else 1
    return 0 if rep["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
