"""First-class CLI for the Dual-Coordinate Distilled Code Library (`python -m library` / `gpc-distill`).

Refreshes `library/library.json` and prints a concise terminal summary of:
- Coordinate System 1 (Ontology) token budgets
- Coordinate System 2 (Entropy E1-E4) token budgets & verified AST anchors
- Code graph & integrity gates (AST 0 broken anchors, 0 broken public Markdown links, zero-dep pyproject)
- Live truth-meter & latest bidirectional verification ledger snapshot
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

from library.distill_index import build_library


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


def _badge_v5(val: str | None, st: _Style) -> str:
    v = str(val or "NA")
    if v == "T":
        return st.green("T")
    if v == "SUSP":
        return st.amber("SUSP")
    if v == "F":
        return st.red("F")
    return st.dim(v)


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


def _render_summary(res: dict[str, Any], st: _Style) -> str:
    cb = res["context_budget"]
    integ = res["integrity"]
    ent = res["entropy_quadrants"]
    live = res["live_truth_meter"]
    bidir = res.get("bidirectional_verification")
    pkg = res.get("packaging") or {}

    coord1_rows = [
        ["L0 Core PPT", "library/LIBRARY_PPT.md", str(cb["coord1_L0_ppt_tokens_est"])],
        ["Dependencies (8-state/6-axis)", "library/DEPENDENCIES.md", str(cb["coord1_dependencies_tokens_est"])],
        ["Strategies & Metrics", "library/STRATEGIES_AND_METRICS.md", str(cb["coord1_strategies_metrics_tokens_est"])],
        ["Slide Guardrail Cards (S1-S5)", "library/cards/S*.md", str(cb["coord1_cards_total_tokens_est"])],
        ["Open Questions", "library/OPEN_QUESTIONS.md", str(cb["coord1_open_questions_tokens_est"])],
    ]
    c1_total = (
        cb["coord1_L0_ppt_tokens_est"]
        + cb["coord1_dependencies_tokens_est"]
        + cb["coord1_strategies_metrics_tokens_est"]
        + cb["coord1_cards_total_tokens_est"]
        + cb["coord1_open_questions_tokens_est"]
    )
    coord1_rows.append(["TOTAL (Coord-1 Ontology)", "5 pillars / 5 slides", str(c1_total)])

    coord2_rows: list[list[str]] = []
    c2_total_tok = 0
    c2_total_anc = 0
    for key in ("E1_pitch_ppt", "E2_formal_equations", "E3_pseudocode_notes", "E4_production_code_map"):
        q = ent.get(key) or {}
        tok = int(q.get("tokens_est") or 0)
        anc = int(q.get("verified_anchors") or 0)
        c2_total_tok += tok
        c2_total_anc += anc
        coord2_rows.append(
            [
                key,
                f"{q.get('entropy', '-')} x {q.get('abstraction', '-')}",
                str(tok),
                str(anc),
            ]
        )
    coord2_rows.append(["TOTAL (Coord-2 Entropy)", "E1..E4", str(c2_total_tok), str(c2_total_anc)])

    lines: list[str] = []
    lines.append(st.bold(f"Gemini PC Core v{res['version']} :: Dual-Coordinate Distilled Code Library"))
    lines.append(
        st.dim(
            f"Schema: {res['schema']} | Codebase: {cb['L3_source_files_count']} files, "
            f"{cb['L3_total_code_lines']} lines, {len(res['code_graph']['edges'])} import edges"
        )
    )
    lines.append("")
    lines.append(st.cyan("[Coordinate System 1 :: Ontology Token Budget]"))
    lines.extend(_format_table(["Artifact", "Path", "Tokens (est)"], coord1_rows))
    lines.append("")
    lines.append(st.cyan("[Coordinate System 2 :: Entropy E1-E4 & Verified AST Anchors]"))
    lines.extend(_format_table(["Quadrant", "Axis", "Tokens (est)", "AST Anchors"], coord2_rows))
    lines.append("")
    lines.append(st.cyan("[Integrity & Reality Truth-Meter]"))

    ast_ok = integ["broken_anchors_count"] == 0
    md_ok = integ["broken_markdown_links_count"] == 0
    leak_ok = integ.get("leaked_paths_count", 0) == 0
    ver_ok = bool(integ["pyproject_version_matches"])
    dep_ok = bool(integ["pyproject_zero_dependencies"])

    lines.append(
        f"  AST broken anchors        : "
        f"{st.green('0 (PASS)') if ast_ok else st.red(str(integ['broken_anchors_count']) + ' (FAIL)')}"
    )
    lines.append(
        f"  Public Markdown links     : "
        f"{st.green('0 broken (PASS)') if md_ok else st.red(str(integ['broken_markdown_links_count']) + ' broken (FAIL)')}"
    )
    lines.append(
        f"  Host/cross-repo path leaks: "
        f"{st.green('0 leaked (PASS)') if leak_ok else st.red(str(integ.get('leaked_paths_count', 0)) + ' leaked (FAIL)')}"
    )
    lines.append(
        f"  pyproject.toml            : "
        f"version={pkg.get('version')} ({st.green('aligned') if ver_ok else st.red('DRIFT')}), "
        f"dependencies=[] ({st.green('zero-dep') if dep_ok else st.red('NON-ZERO')})"
    )

    if live.get("reachable"):
        h = live.get("health") or {}
        stages = h.get("stages") or {}
        epochs = h.get("epochs") or {}
        live_str = st.green(
            f"REACHABLE (HTTP {live.get('status')}, "
            f"ingress={stages.get('ingress', '-')}, "
            f"handshake={stages.get('handshake', '-')}, "
            f"station={stages.get('station', '-')}, "
            f"e_route={epochs.get('e_route', '-')})"
        )
    else:
        live_str = st.amber(f"OFFLINE ({live.get('error', 'unreachable')})")
    lines.append(f"  Live truth-meter (/health): {live_str}")

    if bidir:
        gaps = len(bidir.get("early_stop_gaps") or [])
        lines.append(
            "  Last bidir verification   : "
            f"sandbox={_badge_v5(bidir.get('sandbox_bidir_v5'), st)} | "
            f"tier2={_badge_v5(bidir.get('live_public_tier2_v5'), st)} | "
            f"terminal={_badge_v5(bidir.get('terminal_expectation_v5'), st)} | "
            f"early_stop_gaps={gaps}"
        )
    else:
        lines.append(f"  Last bidir verification   : {st.dim('none (run: python -m verify)')}")

    if integ["broken_anchors"]:
        lines.append("")
        lines.append(st.red("[Broken AST Anchors]"))
        for item in integ["broken_anchors"]:
            lines.append(f"  - {item}")

    if integ["broken_markdown_links"]:
        lines.append("")
        lines.append(st.red("[Broken Public Markdown Links]"))
        for item in integ["broken_markdown_links"]:
            lines.append(f"  - {item}")

    if integ.get("leaked_paths"):
        lines.append("")
        lines.append(st.red("[Host / Cross-Repo Path Leaks]"))
        for item in integ["leaked_paths"]:
            lines.append(f"  - {item}")

    lines.append("")
    lines.append(st.dim("Index refreshed: library/library.json"))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m library",
        description="Refresh the Dual-Coordinate Distilled Code Library (`library/library.json`) and audit AST/link integrity.",
    )
    ap.add_argument("--json", action="store_true", help="Output concise machine-readable JSON summary")
    ap.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    ap.add_argument(
        "--control-url",
        default="http://127.0.0.1:18095",
        help="Loopback control plane URL for read-only live truth-meter probe (default http://127.0.0.1:18095)",
    )
    args = ap.parse_args(argv)

    res = build_library(control_url=args.control_url)
    integ = res["integrity"]
    ok = (
        integ["broken_anchors_count"] == 0
        and integ["broken_markdown_links_count"] == 0
        and integ.get("leaked_paths_count", 0) == 0
        and bool(integ["pyproject_version_matches"])
        and bool(integ["pyproject_zero_dependencies"])
    )

    if args.json:
        summary = {
            "schema": res["schema"],
            "version": res["version"],
            "context_budget": res["context_budget"],
            "coord2_verified_anchors": {k: v.get("verified_anchors", 0) for k, v in res["entropy_quadrants"].items()},
            "integrity": integ,
            "packaging": res.get("packaging"),
            "live_truth_meter_reachable": res["live_truth_meter"]["reachable"],
            "bidirectional_verification": res.get("bidirectional_verification"),
            "graph_modules": len(res["code_graph"]["modules"]),
            "graph_edges": len(res["code_graph"]["edges"]),
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        st = _Style(_use_color(args.no_color))
        print(_render_summary(res, st))

    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
