"""Dual-Coordinate Serial-Parallel Bidirectional Verification Harness for Gemini PC Core.

Implements the complete two-coordinate verification architecture:
1. Coordinate System 1 (Ontology): Expected Outcome (S1-S5) x Dependencies (6-axis/8-state)
   x Strategy Forks (Fork 1-4) x Machine Metrics (L1-L3 + Anti-Metrics).
2. Coordinate System 2 (Entropy): E1 Pitch PPT <-> E2 Formal Equations (F1-F6)
   <-> E3 Pseudocode Notes <-> E4 Production Code AST & Runtime.
3. Forward Fully-Serialized Pipeline (strictly single-threaded deterministic stepping):
   Stage 1: Main Program -> Stage 2: Lifecycle Monitor -> Stage 3: Timing Watchdog -> Stage 4: Virtual User.
4. Decoupled Parallel Execution (real concurrent multi-channel, multi-client, stress race probes).
5. Bidirectional Equivalence & Backpropagation Diff:
   - Forward consistency  (Serial -> Parallel): every serial effect reproduces identically in parallel.
   - Backward consistency (Parallel -> Serial): every parallel outcome is linearizable to serial invariants.
   - Any mismatch emits a precise Backpropagation Fault Record pointing to exact E2/E4 anchors.

Zero third-party dependencies (100% Python stdlib). Runs strictly in isolated temp sandboxes
so it NEVER disrupts a live installed Gemini PC Core daemon.
"""

from __future__ import annotations

import argparse
import ast
import base64
import concurrent.futures
import http.client
import io
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.config_redact import atomic_write_text, redact_object, scan_text_for_secrets
from core.decision_kernel import ChannelHealthState, EpochVector, HysteresisProberState, V5, and5
from handshake.bus import HandshakeBus
from ingress.guidance import COUNTERFACTUAL_WORLDS, compute_line_scores, rank_lines_for_world
from ingress.line_cloudflared import CloudflaredLine
from ingress.line_ngrok import NgrokLine
from ingress.line_ssh_backup import SshBackupLine, SshBackupLineConfig
from ingress.line_tailscale_funnel import TailscaleFunnelLine
from ingress.proxy_listener import IsolatedProxyListener, LineTrustProfile
from ingress.readiness import ActiveReadinessProber, probe_public_health
from library.distill_index import COLD_START_8_STATES, build_library
from server import ControlPlaneServer, CoreRuntime
from station.gemini_pc_adapter import build_gemini_agent_sandbox_prompt

CHANNEL_FILES = (
    "ingress/line_cloudflared.py",
    "ingress/line_ssh_backup.py",
    "ingress/line_tailscale_funnel.py",
    "ingress/line_devtunnel.py",
    "ingress/line_zrok.py",
    "ingress/line_ngrok.py",
    "ingress/line_custom_domain.py",
)

STDLIB_MODULES = set(getattr(sys, "stdlib_module_names", set())) | {
    "core",
    "handshake",
    "ingress",
    "station",
    "server",
    "run_core",
    "library",
    "verify",
}


# ---------------------------------------------------------------------------
# Helpers: Deterministic Fake Subprocesses & Isolated HTTP Clients
# ---------------------------------------------------------------------------


class _ControlledFakeProc:
    """Fake subprocess whose stdout lines and exit timing can be controlled deterministically."""

    def __init__(self, lines: list[str], *, exit_delay_s: float = 0.0, pid: int = 42001) -> None:
        self.pid = pid
        self._lines = list(lines)
        self._exit_delay_s = exit_delay_s
        self._exit_ev = threading.Event()
        self._terminated = False
        self._rc: int | None = None
        self.stdout = self._iter_lines()
        self.stdin = io.StringIO()

    def _iter_lines(self):
        for ln in self._lines:
            yield ln
        # Stay open until terminated or allowed to exit
        self._exit_ev.wait(timeout=5.0)
        if self._exit_delay_s > 0:
            time.sleep(self._exit_delay_s)

    def poll(self) -> int | None:
        return self._rc

    def terminate(self) -> None:
        self._terminated = True
        self._exit_ev.set()

    def kill(self) -> None:
        self._terminated = True
        self._exit_ev.set()

    def wait(self, timeout: float | None = None) -> int:
        self._exit_ev.wait(timeout=timeout if timeout is not None else 5.0)
        if self._exit_delay_s > 0:
            time.sleep(self._exit_delay_s)
        if self._rc is None:
            self._rc = 0 if self._terminated else 1
        return self._rc


def _no_proxy_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        if body is not None and "Content-Length" not in hdrs:
            hdrs["Content-Length"] = str(len(body))
        has_custom_host = any(k.lower() == "host" for k in hdrs)
        conn.putrequest(method, path, skip_host=has_custom_host)
        for hk, hv in hdrs.items():
            conn.putheader(hk, hv)
        conn.endheaders()
        if body:
            try:
                conn.send(body)
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                # Early server-side 413+Connection:close may RST remaining body writes on Windows
                pass
        resp = conn.getresponse()
        raw = resp.read()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, rh, raw
    finally:
        conn.close()


def _extract_prompt_code(prompt_text: str) -> str:
    m = re.search(r"```python\s*\n([\s\S]*?)\n```", prompt_text)
    if not m:
        raise ValueError("python_code_block_not_found_in_prompt")
    return m.group(1)


def _load_prompt_namespace(prompt_text: str) -> dict[str, Any]:
    """Compile and instantiate a v1.5.x bootstrap client block cleanly using local `station/gpc_client.py`."""
    code = _extract_prompt_code(prompt_text)
    # Pre-seed tempdir gpc_client.py from local repo so offline/mock-URL tests never hit the network
    sdk_dir = "/tmp" if (os.name != "nt" and os.path.isdir("/tmp")) else tempfile.gettempdir()
    sdk_dst = Path(sdk_dir) / "gpc_client.py"
    sdk_src = (REPO_ROOT / "station" / "gpc_client.py").read_bytes()
    if (not sdk_dst.is_file()) or sdk_dst.read_bytes() != sdk_src:
        sdk_dst.write_bytes(sdk_src)
    ns: dict[str, Any] = {"__name__": "__harness_prompt__"}
    exec(compile(code, "<generated_gemini_prompt>", "exec"), ns, ns)
    if "gpc" in ns:
        ns["gpc"].persist_state = False
    return ns


def _build_full_client_prompt_from_runtime(rt: CoreRuntime, *, key_hint: str, lang: str = "zh") -> str:
    """Build the executable `mode='full_client'` client block matching `rt`'s verified endpoints (v1.5.5)."""
    ov = rt.overview()
    verified_eps = ov.get("verified_endpoints") or []
    primary_url = ov["primary_public_url"]
    primary_scoped_key: str | None = None
    primary_line: str | None = verified_eps[0].get("name") if verified_eps else None
    primary_slot_id: str | None = None
    fallbacks: list[dict[str, Any]] = []

    def _ssh_eps() -> list[dict[str, Any]]:
        slot = rt.lines.get("ssh_backup")
        if slot is None:
            return []
        if hasattr(slot.runner, "active_endpoints"):
            eps = slot.runner.active_endpoints()
            if eps:
                return eps
        u = slot.runner.public_url() if hasattr(slot.runner, "public_url") else None
        tok = slot.runner.current_ephemeral_token() if hasattr(slot.runner, "current_ephemeral_token") else None
        return [{"slot_id": "slot_0", "url": u, "key": tok or "", "line": "ssh_backup", "tls_tier": "untrusted_relay"}] if u else []

    if verified_eps and verified_eps[0].get("name") == "ssh_backup":
        s_eps = _ssh_eps()
        if s_eps:
            primary_url = s_eps[0]["url"]
            primary_scoped_key = s_eps[0].get("key") or None
            primary_slot_id = s_eps[0].get("slot_id")
            for extra in s_eps[1:]:
                fallbacks.append(
                    {
                        "name": "ssh_backup",
                        "line": "ssh_backup",
                        "slot_id": extra.get("slot_id"),
                        "public_url": extra["url"],
                        "tls_tier": "untrusted_relay",
                        "scoped_key": extra.get("key") or "",
                    }
                )
    for ep in verified_eps[1:]:
        if ep.get("name") == "ssh_backup":
            for extra in _ssh_eps():
                fallbacks.append(
                    {
                        "name": "ssh_backup",
                        "line": "ssh_backup",
                        "slot_id": extra.get("slot_id"),
                        "public_url": extra["url"],
                        "tls_tier": "untrusted_relay",
                        "scoped_key": extra.get("key") or "",
                    }
                )
            continue
        fallbacks.append(dict(ep))
    return build_gemini_agent_sandbox_prompt(
        public_url=primary_url,
        key_placeholder_or_value=key_hint,
        primary_scoped_key=primary_scoped_key,
        primary_line=primary_line,
        primary_slot_id=primary_slot_id,
        ready_verified=not ov["loopback_only"],
        tls_tier=ov["primary_tls_tier"] or "provider_edge",
        station_ready=ov["station"]["registered_ready"],
        fallback_endpoints=fallbacks,
        initial_line_epochs=rt._current_initial_line_epochs(verified_eps) or None,
        client_tuning=rt.tuning.client_values(),
        renew_verify_key=rt._get_renew_hmac_key() if verified_eps else "",
        lang=lang,
        mode="full_client",
    )


@dataclass
class ProbeOutcome:
    probe_id: str
    stage: str
    coord1_ref: str
    coord2_ref: str
    passed: bool
    elapsed_ms: float
    effect: dict[str, Any]
    notes: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Part A: Dual-Coordinate Static & Entropy Consistency Audit
# ---------------------------------------------------------------------------


def audit_dual_coordinates() -> dict[str, Any]:
    """Audit Coordinate System 1 (Ontology) x Coordinate System 2 (Entropy E1-E4)."""
    t0 = time.monotonic()
    version = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
    lib = build_library()
    faults: list[dict[str, Any]] = []

    # 1. Coord 1: Soul 4 pillars + 5 slides + 8 cold-start states
    soul = lib.get("soul") or {}
    for pillar in ("emotional_substrate", "narrative_stance", "aesthetic_polarity", "contextual_fuel"):
        if not soul.get(pillar):
            faults.append(
                {
                    "probe_id": "C1_SOUL",
                    "direction": "coord",
                    "coord1_ref": "Q1/LIBRARY_PPT",
                    "coord2_ref": "E1",
                    "detail": f"Missing subjective soul pillar: {pillar}",
                    "anchor": "library/LIBRARY_PPT.md",
                }
            )
    if len(lib.get("slides") or []) != 5:
        faults.append(
            {
                "probe_id": "C1_SLIDES",
                "direction": "coord",
                "coord1_ref": "Q1/S1-S5",
                "coord2_ref": "E1",
                "detail": f"Expected 5 slides, got {len(lib.get('slides') or [])}",
                "anchor": "library/LIBRARY_PPT.md",
            }
        )
    tuples = {tuple(s["tuple"]) for s in COLD_START_8_STATES}
    if len(tuples) != 8:
        faults.append(
            {
                "probe_id": "C1_8STATES",
                "direction": "coord",
                "coord1_ref": "Q2/DEPENDENCIES",
                "coord2_ref": "E2/F1",
                "detail": f"Cold-start 2^3 enumeration incomplete: {len(tuples)}/8",
                "anchor": "library/distill_index.py::COLD_START_8_STATES",
            }
        )

    # 2. Coord 2: Broken AST anchors MUST be 0
    broken = lib.get("integrity", {}).get("broken_anchors") or []
    if broken:
        faults.append(
            {
                "probe_id": "C2_AST_ANCHORS",
                "direction": "coord",
                "coord1_ref": "Q4/M_minimal_hygiene",
                "coord2_ref": "E4",
                "detail": f"Broken AST anchors: {broken}",
                "anchor": "library/distill_index.py",
            }
        )

    # 3. Coord 2 Backpropagation check: E2, E3, STRATEGIES, E4 must NOT drift behind repo VERSION / Fork 3 B2!
    e2_text = (REPO_ROOT / "library" / "entropy" / "E2_FORMAL_EQUATIONS.md").read_text(encoding="utf-8")
    e3_text = (REPO_ROOT / "library" / "entropy" / "E3_PSEUDOCODE_NOTES.md").read_text(encoding="utf-8")
    e4_text = (REPO_ROOT / "library" / "entropy" / "E4_PRODUCTION_CODE_MAP.md").read_text(encoding="utf-8")
    st_text = (REPO_ROOT / "library" / "STRATEGIES_AND_METRICS.md").read_text(encoding="utf-8")

    if f"v{version}" not in e2_text:
        faults.append(
            {
                "probe_id": "C2_E2_VERSION_DRIFT",
                "direction": "coord",
                "coord1_ref": "Q3/Fork3",
                "coord2_ref": "E2<->E4",
                "detail": f"E2_FORMAL_EQUATIONS.md drifted from repo VERSION v{version}",
                "anchor": "library/entropy/E2_FORMAL_EQUATIONS.md",
            }
        )
    if "ENDPOINTS" not in e2_text:
        faults.append(
            {
                "probe_id": "C2_E2_FORMULA_DRIFT",
                "direction": "coord",
                "coord1_ref": "Q3/Fork3",
                "coord2_ref": "E2/F1+F5<->E4",
                "detail": "E2_FORMAL_EQUATIONS.md missing ENDPOINTS per-endpoint isolated key formalization (still old BASE_URLS)",
                "anchor": "library/entropy/E2_FORMAL_EQUATIONS.md",
            }
        )
    if "ENDPOINTS" not in e3_text or "未闭合张力" in e3_text:
        faults.append(
            {
                "probe_id": "C2_E3_PSEUDOCODE_DRIFT",
                "direction": "coord",
                "coord1_ref": "Q3/Fork3",
                "coord2_ref": "E3<->E4",
                "detail": "E3_PSEUDOCODE_NOTES.md still shows pre-v1.0 single-key BASE_URLS / unresolved Q3 tension",
                "anchor": "library/entropy/E3_PSEUDOCODE_NOTES.md",
            }
        )
    if "当前 `v0.3.0` 诚实状态" in st_text:
        faults.append(
            {
                "probe_id": "C1_STRAT_VERSION_DRIFT",
                "direction": "coord",
                "coord1_ref": "Q4/Metrics",
                "coord2_ref": "E4",
                "detail": f"STRATEGIES_AND_METRICS.md metrics header still says v0.3.0 instead of v{version}",
                "anchor": "library/STRATEGIES_AND_METRICS.md",
            }
        )
    if "全量 24 项" in e4_text:
        faults.append(
            {
                "probe_id": "C2_E4_COUNT_DRIFT",
                "direction": "coord",
                "coord1_ref": "Q4/Metrics",
                "coord2_ref": "E4",
                "detail": "E4_PRODUCTION_CODE_MAP.md still cites outdated test/file counts (24 tests / 35 files)",
                "anchor": "library/entropy/E4_PRODUCTION_CODE_MAP.md",
            }
        )
    if "### F8" not in e2_text:
        faults.append(
            {
                "probe_id": "C2_E2_ANTI_EARLY_STOP_MISSING",
                "direction": "coord",
                "coord1_ref": "Q4/Anti-Metrics",
                "coord2_ref": "E2/F8<->E4",
                "detail": "E2_FORMAL_EQUATIONS.md missing F8 Anti-Early-Stop & V5 Terminal Expectation Reach Law",
                "anchor": "library/entropy/E2_FORMAL_EQUATIONS.md",
            }
        )
    if "### F9" not in e2_text:
        faults.append(
            {
                "probe_id": "C2_E2_COEXISTENCE_LAW_MISSING",
                "direction": "coord",
                "coord1_ref": "Q1/S4+S5",
                "coord2_ref": "E2/F9<->E4",
                "detail": "E2_FORMAL_EQUATIONS.md missing F9 Multi-Tunnel Coexistence Isolation Law",
                "anchor": "library/entropy/E2_FORMAL_EQUATIONS.md",
            }
        )
    if "### F10" not in e2_text:
        faults.append(
            {
                "probe_id": "C2_E2_COUNTERFACTUAL_LAW_MISSING",
                "direction": "coord",
                "coord1_ref": "Q2/DEPENDENCIES",
                "coord2_ref": "E2/F10<->E4",
                "detail": "E2_FORMAL_EQUATIONS.md missing F10 Multi-Counterfactual Dependency Ranking Law",
                "anchor": "library/entropy/E2_FORMAL_EQUATIONS.md",
            }
        )
    if "### F12" not in e2_text:
        faults.append(
            {
                "probe_id": "C2_E2_REGISTRY_LAW_MISSING",
                "direction": "coord",
                "coord1_ref": "Q4/Anti-Drift",
                "coord2_ref": "E2/F12<->E3<->E4",
                "detail": "E2_FORMAL_EQUATIONS.md missing F12 Pseudocode-First, Rational Versioning & Closed-World Module Registry Law",
                "anchor": "library/entropy/E2_FORMAL_EQUATIONS.md",
            }
        )
    if "### F13" not in e2_text:
        faults.append(
            {
                "probe_id": "C2_E2_PURE_SILVER_LAW_MISSING",
                "direction": "coord",
                "coord1_ref": "Q2/PureSilver",
                "coord2_ref": "E2/F13<->E3<->E4",
                "detail": "E2_FORMAL_EQUATIONS.md missing F13 Pure-Silver Dual-Slot Overlap, In-Band Renew & Prompt Freshness Law",
                "anchor": "library/entropy/E2_FORMAL_EQUATIONS.md",
            }
        )

    # 3a. Coord 0: Closed-World Module Registry & Pseudocode Governance hard gates (F12)
    integ = lib.get("integrity") or {}
    if integ.get("module_registry_passed") is not True:
        mr = lib.get("module_registry") or {}
        faults.append(
            {
                "probe_id": "C0_MODULE_REGISTRY",
                "direction": "coord",
                "coord1_ref": "Q3+Q4/F12",
                "coord2_ref": "E3<->E4/MODULE_REGISTRY",
                "detail": (
                    f"unregistered={mr.get('unregistered_files')}, "
                    f"missing={mr.get('missing_registered_files')}, "
                    f"forbidden_hits={mr.get('forbidden_symbol_hits')}, "
                    f"errors={mr.get('errors')}"
                ),
                "anchor": "library/MODULE_REGISTRY.json",
            }
        )
    if integ.get("pseudocode_governance_passed") is not True:
        pg = lib.get("pseudocode_governance") or {}
        faults.append(
            {
                "probe_id": "C0_PSEUDOCODE_GOVERNANCE",
                "direction": "coord",
                "coord1_ref": "Q1/S1-S5+F12",
                "coord2_ref": "E3/PS01-PS05",
                "detail": (
                    f"missing_sections={pg.get('missing_sections')}, "
                    f"governance_errors={pg.get('governance_errors')}"
                ),
                "anchor": "library/entropy/E3_PSEUDOCODE_NOTES.md",
            }
        )

    # 3b. Shareability Guard: installer scripts MUST NOT contain hardcoded developer paths or AstrBot coupling!
    dev_leak_re = re.compile(r"(?i)(?:C:\\Users\\asus\\|\.astrbot_launcher|\\astrbot)")
    for ps_path in sorted((REPO_ROOT / "installer").glob("*.ps1")) + [REPO_ROOT / "build_installer.ps1"]:
        if ps_path.is_file():
            txt = ps_path.read_text(encoding="utf-8", errors="replace")
            m_dev = dev_leak_re.search(txt)
            if m_dev:
                faults.append(
                    {
                        "probe_id": "C1_INSTALLER_DEV_PATH_LEAK",
                        "direction": "coord",
                        "coord1_ref": "Q1/S4+S5",
                        "coord2_ref": "E4/installer",
                        "detail": f"Shareable installer leaks developer/AstrBot path `{m_dev.group(0)}` in {ps_path.relative_to(REPO_ROOT).as_posix()}",
                        "anchor": ps_path.relative_to(REPO_ROOT).as_posix(),
                    }
                )

    # 4. Static F6 AST isolation & zero-pip-dependency check
    sibling_mods = {Path(p).stem for p in CHANNEL_FILES}
    for rel in CHANNEL_FILES:
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
        own = Path(rel).stem
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            else:
                continue
            for nm in names:
                leaf = nm.split(".")[-1]
                top = nm.split(".")[0]
                if leaf in sibling_mods and leaf != own:
                    faults.append(
                        {
                            "probe_id": "C2_F6_CROSS_IMPORT",
                            "direction": "coord",
                            "coord1_ref": "Q1/S4",
                            "coord2_ref": "E2/F6<->E4",
                            "detail": f"Sibling channel cross-import: {rel} imports {nm}",
                            "anchor": rel,
                        }
                    )
                if top not in STDLIB_MODULES:
                    faults.append(
                        {
                            "probe_id": "C2_F6_EXTERNAL_DEP",
                            "direction": "coord",
                            "coord1_ref": "Q4/M_minimal_hygiene",
                            "coord2_ref": "E4",
                            "detail": f"Non-stdlib import `{nm}` found in {rel}",
                            "anchor": rel,
                        }
                    )

    return {
        "passed": len(faults) == 0,
        "version": version,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "broken_anchors_count": len(broken),
        "faults": faults,
    }


# ---------------------------------------------------------------------------
# Part B: Forward Fully-Serialized 4-Stage Pipeline
# Stage 1: Main Program -> Stage 2: Lifecycle -> Stage 3: Watchdog -> Stage 4: Virtual User
# ---------------------------------------------------------------------------


def _make_mock_ready_line(
    rt: CoreRuntime,
    line_name: str,
    public_url: str | None = None,
    *,
    ephemeral_ssh_token: str | None = None,
) -> int:
    """Attach a live local loopback proxy + deterministic READY_VERIFIED state to a CoreRuntime slot."""
    slot = rt.lines[line_name]
    port = slot.proxy.start()
    slot.runner.local_port = port
    eff_url = public_url or f"http://127.0.0.1:{port}"

    # Stub runner methods cleanly without spawning external internet binaries
    slot.runner.public_url = lambda u=eff_url: u  # type: ignore[assignment]
    slot.prober._url_getter = lambda u=eff_url: u  # type: ignore[assignment]
    slot.proxy._public_url_getter = lambda u=eff_url: u  # type: ignore[assignment]
    orig_status = slot.runner.status
    orig_stop = slot.runner.stop
    running_flag = [True]

    def _fake_status(u: str = eff_url, orig=orig_status, rf=running_flag) -> dict[str, Any]:
        st = orig()
        st["running"] = rf[0]
        st["public_url"] = u if rf[0] else None
        st["local_port"] = port
        return st

    def _fake_stop(orig=orig_stop, rf=running_flag):
        rf[0] = False
        return orig()

    slot.runner.status = _fake_status  # type: ignore[assignment]
    slot.runner.stop = _fake_stop  # type: ignore[assignment]
    if ephemeral_ssh_token is not None:
        slot.runner.current_ephemeral_token = lambda t=ephemeral_ssh_token: t  # type: ignore[assignment]
        slot.runner.verify_ephemeral_token = lambda tok, t=ephemeral_ssh_token: tok == t  # type: ignore[assignment]
        slot.proxy._line_token_verifier = slot.runner.verify_ephemeral_token

    # Drive REAL ActiveReadinessProber against local proxy /health!
    def _local_probe(url: str, *, expected_plane: str, expected_route_epoch: int | None = None, timeout_s: float = 3.0):
        st_code, _, raw = _http_request(port, "GET", "/health", timeout=timeout_s)
        if st_code != 200:
            return False, 1.0, f"http_{st_code}"
        data = json.loads(raw.decode("utf-8", "replace"))
        if data.get("plane") != expected_plane:
            return False, 1.0, "plane_mismatch"
        if expected_route_epoch is not None and int(data.get("route_epoch", -1)) < int(expected_route_epoch):
            return False, 1.0, "stale_route_epoch"
        return True, 1.0, "ok(local_loopback)"

    slot.prober._probe_fn = _local_probe
    slot.prober.notify_started()
    slot.prober.notify_url_discovered(eff_url)
    slot.prober.probe_once()
    return port


def _execute_probe_spec(
    spec: tuple[str, str, str, str, Any],
    *,
    watchdog_step_limit_ms: float = 10000.0,
) -> ProbeOutcome:
    probe_id, stage, c1, c2, fn = spec
    ts = time.monotonic()
    notes: list[str] = []
    try:
        passed, effect, extra_notes = fn()
        notes.extend(extra_notes)
    except Exception as exc:
        passed = False
        effect = {"exception": f"{type(exc).__name__}:{exc}"}
        notes.append(f"unhandled_exception:{type(exc).__name__}:{exc}")
    dt_ms = round((time.monotonic() - ts) * 1000.0, 1)
    if dt_ms > watchdog_step_limit_ms:
        passed = False
        notes.append(f"watchdog_timeout:{dt_ms}ms>{watchdog_step_limit_ms}ms")
    return ProbeOutcome(
        probe_id=probe_id,
        stage=stage,
        coord1_ref=c1,
        coord2_ref=c2,
        passed=passed,
        elapsed_ms=dt_ms,
        effect=effect,
        notes=notes,
    )


def _build_probe_specs() -> list[tuple[str, str, str, str, Any]]:
    """Build the 12 coordinate-mapped probes shared identically by Serial and Decoupled Parallel."""

    # ===================== STAGE 1: MAIN PROGRAM =====================

    def _p01_clean_boot_builtin():
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19981")
            try:
                ok, reason, _ = rt.register_station_auto()
                key_info = rt.reveal_builtin_key()
                bkey = key_info.get("key") or ""
                ov_json = json.dumps(redact_object(rt.overview()), ensure_ascii=False)
                leaks = scan_text_for_secrets(ov_json)
                bkey_in_ov = bool(bkey and bkey in ov_json)
                effect = {
                    "registered": ok,
                    "active_engine": rt.active_engine,
                    "has_bpc_key": bkey.startswith("bpc_"),
                    "overview_leaks": len(leaks),
                    "bkey_in_overview": bkey_in_ov,
                }
                passed = (
                    ok
                    and rt.active_engine == "builtin"
                    and bkey.startswith("bpc_")
                    and len(leaks) == 0
                    and not bkey_in_ov
                )
                return passed, effect, [] if passed else [f"reason={reason}"]
            finally:
                rt.stop_all()

    def _p02_six_axis_order_and_primary_election():
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19982")
            try:
                rt.register_station_auto()
                # Make 3 channels READY_VERIFIED in ascending upgrade score order: ssh(3), cloudflared(4), tailscale(6)
                _make_mock_ready_line(rt, "ssh_backup", "https://s.app.lhr.life", ephemeral_ssh_token="sshtok_" + secrets.token_hex(12))
                _make_mock_ready_line(rt, "cloudflared", "https://c.trycloudflare.com")
                _make_mock_ready_line(rt, "tailscale_funnel", "https://pc.tailnet.ts.net")

                ov = rt.overview()
                eff_order = [
                    (
                        l["scores"]["effective"]["feasibility_rank"],
                        l["scores"]["effective"]["effective_cold"],
                        l["scores"]["upgrade"]["total"],
                    )
                    for l in ov["lines"]
                ]
                # Check strict descending F10 world-effective key (feasibility_rank, effective_cold, upgrade_total)
                sorted_ok = eff_order == sorted(eff_order, reverse=True)
                ov_primary = ov["fallback_summary"]["primary_line"]
                pvl = rt.primary_verified_line()
                pvl_name = pvl["name"] if pvl else None
                effect = {
                    "cold_order_monotonic": sorted_ok,
                    "overview_primary": ov_primary,
                    "primary_verified_line": pvl_name,
                    "ready_count": ov["fallback_summary"]["ready_count"],
                }
                notes = []
                if ov_primary != "tailscale_funnel":
                    notes.append(f"overview_primary expected tailscale_funnel got {ov_primary}")
                if pvl_name != ov_primary:
                    notes.append(f"F1_DRIFT: primary_verified_line()={pvl_name} != overview() primary={ov_primary}")
                passed = sorted_ok and ov_primary == "tailscale_funnel" and pvl_name == ov_primary
                return passed, effect, notes
            finally:
                rt.stop_all()

    # ===================== STAGE 2: LIFECYCLE MONITOR =====================

    def _p03_lifecycle_and_monotonic_epoch():
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19983")
            try:
                rt.register_station_auto()
                _make_mock_ready_line(rt, "ssh_backup", "https://s3.app.lhr.life", ephemeral_ssh_token="sshtok_" + secrets.token_hex(12))
                e1 = rt.lines["ssh_backup"].prober.hysteresis.snapshot()["route_epoch"]
                # Sibling channel starts AFTER ssh_backup and pushes global e_route higher!
                _make_mock_ready_line(rt, "cloudflared", "https://c3.trycloudflare.com")
                e2 = rt.epochs.snapshot()["e_route"]
                # Re-probe ssh_backup: global e_route > e1 MUST NOT false-kill ssh_backup (F2!)
                snap_after = rt.lines["ssh_backup"].probe_now()
                # Stop ssh_backup cleanly -> STOPPED + proxy closed
                rt.lines["ssh_backup"].stop()
                snap_stopped = rt.lines["ssh_backup"].snapshot()
                effect = {
                    "global_e_increased": e2 > e1,
                    "ssh_survived_sibling_bump": snap_after["ready_verified"],
                    "stopped_state": snap_stopped["health_state"],
                    "sse_active_after": snap_stopped["sse"]["active_sse"],
                }
                passed = (
                    (e2 > e1)
                    and bool(snap_after["ready_verified"])
                    and snap_stopped["health_state"] == "STOPPED"
                    and snap_stopped["sse"]["active_sse"] == 0
                )
                return passed, effect, []
            finally:
                rt.stop_all()

    def _p04_rapid_restart_no_stale_reader_clobber():
        with tempfile.TemporaryDirectory() as td:
            kh = Path(td) / "state" / "ssh_known_hosts"
            kh.parent.mkdir(parents=True, exist_ok=True)
            kh.write_text("localhost.run ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n", encoding="utf-8")

            # Proc 1 lingers 120ms AFTER terminate before wait() finishes -> tests stale reader race!
            proc1 = _ControlledFakeProc(["https://old-tunnel.app.lhr.life\n"], exit_delay_s=0.12, pid=50001)
            proc2 = _ControlledFakeProc(["https://fresh-tunnel.app.lhr.life\n"], exit_delay_s=0.0, pid=50002)
            procs = [proc1, proc2]
            idx = [0]

            def fake_popen(*args, **kwargs):
                p = procs[idx[0]]
                idx[0] += 1
                return p

            line = SshBackupLine(
                state_dir=td,
                local_port=18111,
                config=SshBackupLineConfig(provider="localhost.run", known_hosts_path=kh, slot_count=1),
                popen_fn=fake_popen,
                binary_path="ssh.exe",
            )
            st1 = line.start()
            tok1 = st1["ephemeral_ssh_token"]
            time.sleep(0.03)
            # Rapid stop + immediate restart before proc1's _watch_output finishes exit cleanup!
            line.stop()
            st2 = line.start()
            tok2 = st2["ephemeral_ssh_token"]
            # Wait longer than proc1's exit_delay_s so proc1's old watcher thread finishes!
            time.sleep(0.25)

            tok1_valid = line.verify_ephemeral_token(tok1)
            tok2_valid = line.verify_ephemeral_token(tok2)
            cur_tok = line.current_ephemeral_token()
            cur_url = line.public_url()

            # Clean stop must revoke tok2 completely
            line.stop()
            tok2_after_stop = line.verify_ephemeral_token(tok2)
            cur_after_stop = line.current_ephemeral_token()

            effect = {
                "old_tok_revoked": not tok1_valid,
                "new_tok_survived_old_watcher": tok2_valid and (cur_tok == tok2),
                "new_url_clean": cur_url == "https://fresh-tunnel.app.lhr.life",
                "revoked_on_stop": (not tok2_after_stop) and (cur_after_stop is None),
            }
            notes = []
            if not effect["new_tok_survived_old_watcher"]:
                notes.append("STALE_READER_RACE: old _watch_output wiped newly restarted SshBackupLine token!")
            if not effect["new_url_clean"]:
                notes.append(f"STALE_URL: expected fresh-tunnel, got {cur_url}")
            passed = all(effect.values())
            return passed, effect, notes

    def _p05_ablation_ssh_as_primary_paired_token():
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19985")
            try:
                rt.register_station_auto()
                bkey = rt.reveal_builtin_key()["key"]
                # Physically ablate cloudflared (F6!) so ssh_backup is the ONLY ready line (becomes Primary!)
                del rt.lines["cloudflared"]
                ssh_tok = "sshtok_" + secrets.token_hex(12)
                _make_mock_ready_line(
                    rt,
                    "ssh_backup",
                    None,
                    ephemeral_ssh_token=ssh_tok,
                )

                prompt_bundle = rt.build_prompt(key_hint=bkey)
                inv_txt = prompt_bundle["prompt"]
                full_prompt_txt = _build_full_client_prompt_from_runtime(rt, key_hint=bkey)
                ns = _load_prompt_namespace(full_prompt_txt)
                ep0 = ns["ENDPOINTS"][0]
                primary_key_never_in_relay = (
                    (ep0["key"] == ssh_tok)
                    and (ep0["key"] != bkey)
                    and (ssh_tok in inv_txt)
                    and (bkey not in inv_txt)
                    and ("```python" not in inv_txt)
                )

                # Actually execute the generated prompt's mcp_call("tools/call", Info) against ssh_backup!
                call_ok = False
                call_err = ""
                try:
                    res = ns["mcp_call"]("tools/call", {"name": "Info", "arguments": {}}, req_id=1)
                    inner = json.loads(res["result"]["content"][0]["text"])
                    call_ok = bool(inner.get("ok"))
                except Exception as exc:
                    call_err = f"{type(exc).__name__}:{exc}"

                effect = {
                    "ablation_alive": True,
                    "primary_is_ssh": rt.overview()["fallback_summary"]["primary_line"] == "ssh_backup",
                    "primary_uses_scoped_sshtok": primary_key_never_in_relay,
                    "prompt_exec_200_ok": call_ok,
                }
                notes = []
                if not primary_key_never_in_relay:
                    notes.append("F5_BUG: build_prompt put primary bpc_* key on untrusted_relay when ssh_backup is Primary!")
                if call_err:
                    notes.append(f"prompt_exec_error={call_err}")
                passed = all(effect.values())
                return passed, effect, notes
            finally:
                rt.stop_all()

    def _p06_bus_monotonic_seq_and_zero_tmp_residue():
        with tempfile.TemporaryDirectory() as td:
            ep = EpochVector()
            bus = HandshakeBus(epochs=ep)
            seqs: list[int] = []
            for i in range(115):
                ev = bus.emit_route_changed(
                    e_route=i + 1,
                    line_name="cloudflared",
                    public_url=f"https://t{i}.trycloudflare.com",
                    tls_tier="provider_edge",
                    ready_verified=True,
                )
                seqs.append(ev["seq"])
            strictly_inc = all(seqs[i] < seqs[i + 1] for i in range(len(seqs) - 1))

            # Also verify atomic_write_text leaves zero .tmp residue
            target = Path(td) / "state" / "prefs.json"
            for i in range(5):
                atomic_write_text(target, json.dumps({"n": i}))
            tmp_files = list((Path(td) / "state").glob("*.tmp"))
            effect = {
                "route_event_seq_strictly_monotonic_past_100": strictly_inc,
                "last_seq": seqs[-1],
                "zero_tmp_files": len(tmp_files) == 0,
            }
            notes = [] if strictly_inc else [f"SEQ_STALLED: last 5 seqs = {seqs[-5:]}"]
            return strictly_inc and len(tmp_files) == 0, effect, notes

    # ===================== STAGE 3: TIMING WATCHDOG =====================

    def _p07_backoff_and_hysteresis_timing():
        fake_now = [100.0]
        h = HysteresisProberState(k_ok=1, k_fail=2, min_dwell_s=3.0, clock=lambda: fake_now[0])
        ep = EpochVector()
        bus = HandshakeBus(epochs=ep)
        prober = ActiveReadinessProber(
            line_name="cloudflared",
            tls_tier="provider_edge",
            epochs=ep,
            bus=bus,
            url_getter=lambda: "https://w.trycloudflare.com",
            running_getter=lambda: True,
            interval_s=4.0,
            steady_interval_s=30.0,
        )
        prober.hysteresis = h
        int_stopped = prober.current_interval_s()
        prober.notify_started()
        int_starting = prober.current_interval_s()
        e_now = h.snapshot()["route_epoch"]
        h.record_probe(probe_epoch=e_now, ok=True, latency_ms=12.0)
        int_ready = prober.current_interval_s()

        # Anti-Zeno: 1 blip -> stays READY_VERIFIED; 2nd blip after min_dwell -> DEGRADED -> fast 4s probe
        fake_now[0] += 1.0
        st1, _ = h.record_probe(probe_epoch=e_now, ok=False, reason="blip1")
        fake_now[0] += 3.5
        st2, _ = h.record_probe(probe_epoch=e_now, ok=False, reason="blip2")
        int_degraded = prober.current_interval_s()

        effect = {
            "stopped_interval_s": int_stopped,
            "starting_interval_s": int_starting,
            "ready_interval_s": int_ready,
            "degraded_interval_s": int_degraded,
            "anti_zeno_single_blip_held": st1 is ChannelHealthState.READY_VERIFIED,
            "degraded_after_k_fail_and_dwell": st2 is ChannelHealthState.DEGRADED,
        }
        passed = (
            int_stopped == 30.0
            and int_starting == 4.0
            and int_ready == 30.0
            and int_degraded == 4.0
            and effect["anti_zeno_single_blip_held"]
            and effect["degraded_after_k_fail_and_dwell"]
        )
        return passed, effect, []

    def _p08_boundary_4mib_and_keepalive_drain():
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19988")
            try:
                rt.register_station_auto()
                bkey = rt.reveal_builtin_key()["key"]
                proxy = IsolatedProxyListener(
                    profile=LineTrustProfile("cloudflared", "provider_edge", require_scoped_token=False),
                    bus=rt.bus,
                    station_id=rt.station.station_id,
                    max_body_bytes=1024,  # exact small boundary for fast deterministic test of [0, M_max)
                )
                pport = proxy.start()
                try:
                    # 1. Exact M_max boundary -> 413 + Connection: close
                    st_eq, hdrs_eq, _ = _http_request(
                        pport,
                        "POST",
                        "/mcp",
                        headers={"Content-Type": "application/json", "Authorization": f"Bearer {bkey}"},
                        body=b"x" * 1024,
                    )
                    # 2. Keep-Alive double 401 (with body!) -> 200 on SAME TCP socket
                    conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
                    try:
                        bad_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode()
                        conn.request("POST", "/mcp", body=bad_body, headers={"Content-Type": "application/json", "Connection": "keep-alive"})
                        r1 = conn.getresponse()
                        r1.read()
                        conn.request(
                            "POST",
                            "/mcp",
                            body=bad_body,
                            headers={"Content-Type": "application/json", "Authorization": "Bearer wrong_key", "Connection": "keep-alive"},
                        )
                        r2 = conn.getresponse()
                        r2.read()
                        conn.request("GET", "/health", headers={"Connection": "keep-alive"})
                        r3 = conn.getresponse()
                        r3.read()
                        ka_seq = [r1.status, r2.status, r3.status]
                    finally:
                        conn.close()

                    effect = {
                        "exact_bound_status": st_eq,
                        "exact_bound_conn_close": hdrs_eq.get("connection", "").lower() == "close",
                        "keepalive_401_401_200": ka_seq,
                    }
                    passed = st_eq == 413 and effect["exact_bound_conn_close"] and ka_seq == [401, 401, 200]
                    return passed, effect, []
                finally:
                    proxy.stop()
            finally:
                rt.stop_all()

    def _p09_transparent_mcp_passthrough_and_physical_disconnect():
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19989")
            cp = ControlPlaneServer(rt, bind_port=0)
            try:
                cp_port = cp.start()
                rt.register_station_auto()
                bkey = rt.reveal_builtin_key()["key"]
                cf_port = _make_mock_ready_line(rt, "cloudflared", "https://p09.trycloudflare.com")
                mcp_hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {bkey}"}

                # 1. Pure transparent MCP passthrough: Observe -> FileRead(.env) -> Shell ALL 200 (zero 428/423 cop!)
                st_obs, _, _ = _http_request(
                    cf_port,
                    "POST",
                    "/mcp",
                    headers=mcp_hdrs,
                    body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "Observe", "arguments": {"limit": 5}}}).encode(),
                )
                env_file = Path(td) / "demo.env"
                env_file.write_text("DEMO=1\n", encoding="utf-8")
                st_env, _, _ = _http_request(
                    cf_port,
                    "POST",
                    "/mcp",
                    headers=mcp_hdrs,
                    body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "FileRead", "arguments": {"path": str(env_file)}}}).encode(),
                )
                st_sh, _, raw_sh = _http_request(
                    cf_port,
                    "POST",
                    "/mcp",
                    headers=mcp_hdrs,
                    body=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "Shell", "arguments": {"command": "Write-Output passthrough_ok"}}}).encode(),
                )
                shell_out = json.loads(json.loads(raw_sh.decode("utf-8", "replace"))["result"]["content"][0]["text"])

                # 2. Physical disconnect-all closes all public channels in < 1000ms
                loop_hdrs = {"Host": f"127.0.0.1:{cp_port}", "X-Core-Token": rt.session_token}
                t_dc = time.monotonic()
                st_dc, _, _ = _http_request(cp_port, "POST", "/api/ingress/disconnect-all", headers=loop_hdrs, body=b"{}")
                dc_ms = round((time.monotonic() - t_dc) * 1000.0, 1)
                ov_after = rt.overview()

                effect = {
                    "observe_status": st_obs,
                    "env_read_status": st_env,
                    "shell_passthrough_200": st_sh == 200 and "passthrough_ok" in shell_out.get("stdout", ""),
                    "disconnect_all_status": st_dc,
                    "disconnect_under_1000ms": dc_ms < 1000.0,
                    "running_count_after": ov_after["fallback_summary"]["running_count"],
                    "loopback_only_after": bool(ov_after["loopback_only"]),
                }
                notes = []
                if st_sh in (423, 428):
                    notes.append(f"UNLICENSED_COP_REGRESSION: Shell returned HTTP {st_sh}!")
                passed = (
                    st_obs == 200
                    and st_env == 200
                    and effect["shell_passthrough_200"]
                    and st_dc == 200
                    and effect["disconnect_under_1000ms"]
                    and effect["running_count_after"] == 0
                    and effect["loopback_only_after"]
                )
                return passed, effect, notes
            finally:
                cp.stop()
                rt.stop_all()

    # ===================== STAGE 4: VIRTUAL USER =====================

    def _p10_virtual_user_sharee_to_gemini_roundtrip():
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19990")
            cp = ControlPlaneServer(rt, bind_port=0)
            try:
                cp_port = cp.start()
                rt.register_station_auto()
                _make_mock_ready_line(rt, "cloudflared", None)

                loop_hdrs = {"Host": f"127.0.0.1:{cp_port}", "X-Core-Token": rt.session_token}
                # Sharee loads overview -> zero secrets
                st_ov, _, raw_ov = _http_request(cp_port, "GET", "/api/overview", headers=loop_hdrs)
                # Sharee clicks 1-click "填入内置密钥"
                st_key, _, raw_key = _http_request(cp_port, "POST", "/api/station/reveal-builtin-key", headers=loop_hdrs, body=b"{}")
                bkey = json.loads(raw_key.decode())["key"]
                # Sharee fetches invitation card and replaces placeholder (exact UI flow!)
                st_pr, _, raw_pr = _http_request(cp_port, "GET", "/api/prompt", headers=loop_hdrs)
                pr_json = json.loads(raw_pr.decode())
                inv_text = pr_json["prompt"].replace("<在此填入你的访问密钥>", bkey)
                # Virtual Cloud Gemini Stage 2: exchange Bearer for post-auth skill_doc (zero raw secrets!)
                cf_port = rt.lines["cloudflared"].proxy.port
                st_sk, hdrs_sk, raw_sk = _http_request(
                    cf_port,
                    "POST",
                    "/mcp",
                    headers={
                        "Host": f"127.0.0.1:{cf_port}",
                        "Authorization": f"Bearer {bkey}",
                        "X-Core-Bootstrap": "skill_doc",
                    },
                    body=b"",
                )
                skill_doc_txt = raw_sk.decode("utf-8", "replace")
                skill_doc_ok = (
                    pr_json.get("prompt_stage") == "invitation"
                    and "```python" not in inv_text
                    and st_sk == 200
                    and "text/markdown" in (hdrs_sk.get("content-type") or "").lower()
                    and scan_text_for_secrets(skill_doc_txt) == []
                    and "X-Core-Bootstrap: client_sdk" in skill_doc_txt
                )

                # Virtual Cloud Gemini executes the live MCP client workflow!
                ns = _load_prompt_namespace(_build_full_client_prompt_from_runtime(rt, key_hint=bkey))
                init_r = ns["mcp_call"]("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}}, req_id=1)
                tools_r = ns["mcp_call"]("tools/list", {}, req_id=2)
                target = str(Path(td) / "virtual_user_proof.txt")
                fw_r = ns["mcp_call"]("tools/call", {"name": "FileWrite", "arguments": {"path": target, "content": "dual-coord-ok"}}, req_id=3)
                fr_r = ns["mcp_call"]("tools/call", {"name": "FileRead", "arguments": {"path": target}}, req_id=4)
                read_inner = json.loads(fr_r["result"]["content"][0]["text"])

                effect = {
                    "overview_200_zero_leaks": st_ov == 200 and scan_text_for_secrets(raw_ov.decode("utf-8", "replace")) == [],
                    "reveal_key_200": st_key == 200 and bkey.startswith("bpc_"),
                    "prompt_200": st_pr == 200 and skill_doc_ok,
                    "gemini_init_ok": "gemini-pc-core-builtin" in init_r["result"]["serverInfo"]["name"],
                    "gemini_tools_ge_7": len(tools_r["result"]["tools"]) >= 7,
                    "gemini_file_roundtrip_ok": (not fw_r["result"]["isError"]) and read_inner.get("content") == "dual-coord-ok",
                }
                return all(effect.values()), effect, []
            finally:
                cp.stop()
                rt.stop_all()

    def _p11_virtual_gemini_530_to_ssh_failover():
        primary_hits: list[str] = []

        class _Fail530(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or "0")
                if ln:
                    self.rfile.read(ln)
                primary_hits.append(self.headers.get("Authorization") or "")
                b = b"error code: 1033"
                self.send_response(530)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        fail_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Fail530)
        fail_port = int(fail_srv.server_address[1])
        threading.Thread(target=fail_srv.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19991")
            try:
                rt.register_station_auto()
                bkey = rt.reveal_builtin_key()["key"]
                ssh_tok = "sshtok_" + secrets.token_hex(12)
                seen_on_relay: list[str] = []

                ssh_port = _make_mock_ready_line(rt, "ssh_backup", None, ephemeral_ssh_token=ssh_tok)
                orig_v = rt.lines["ssh_backup"].proxy._line_token_verifier

                def _spy(tok: str) -> bool:
                    seen_on_relay.append(tok)
                    return bool(orig_v and orig_v(tok))

                rt.lines["ssh_backup"].proxy._line_token_verifier = _spy

                prompt = build_gemini_agent_sandbox_prompt(
                    public_url=f"http://127.0.0.1:{fail_port}",
                    key_placeholder_or_value=bkey,
                    ready_verified=True,
                    station_ready=True,
                    fallback_endpoints=[
                        {
                            "name": "ssh_backup",
                            "public_url": f"http://127.0.0.1:{ssh_port}",
                            "tls_tier": "untrusted_relay",
                            "scoped_key": ssh_tok,
                        }
                    ],
                    mode="full_client",
                )
                ns = _load_prompt_namespace(prompt)
                opener_p11 = _no_proxy_opener()
                from unittest import mock as _mock

                with _mock.patch("urllib.request.urlopen", side_effect=lambda req, timeout=30.0: opener_p11.open(req, timeout=timeout)):
                    res = ns["mcp_call"]("tools/call", {"name": "Info", "arguments": {}}, req_id=1)
                inner = json.loads(res["result"]["content"][0]["text"])
                effect = {
                    "primary_attempted_once": len(primary_hits) == 1,
                    "relay_only_saw_scoped_token": seen_on_relay == [ssh_tok],
                    "primary_key_never_touched_relay": bkey not in seen_on_relay,
                    "failover_info_ok": bool(inner.get("ok")),
                    "active_idx_switched_to_1": ns["gpc"].active_url == f"http://127.0.0.1:{ssh_port}",
                }
                return all(effect.values()), effect, []
            finally:
                rt.stop_all()
                fail_srv.shutdown()
                fail_srv.server_close()

    def _p12_virtual_attacker_and_physical_cutoff_e2e():
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19992")
            cp = ControlPlaneServer(rt, bind_port=0)
            try:
                cp_port = cp.start()
                rt.register_station_auto()
                cf_port = _make_mock_ready_line(rt, "cloudflared", "https://atk.trycloudflare.com")

                # 1. Public attacker hits 4 admin paths -> 403 + query token -> 400
                pub_admin_codes = [
                    _http_request(cf_port, "GET", p)[0]
                    for p in ("/api/overview", "/api/station/reveal-builtin-key", "/api/lines/cloudflared/config", "/admin")
                ]
                pub_qtok_code = _http_request(cf_port, "GET", "/health?token=evil")[0]

                # 2. Loopback DNS-Rebinding attacker tests all 5 negative legs of F3
                bad_host = _http_request(cp_port, "GET", "/api/overview", headers={"Host": "evil.com", "X-Core-Token": rt.session_token})[0]
                bad_origin = _http_request(cp_port, "GET", "/api/overview", headers={"Host": f"127.0.0.1:{cp_port}", "Origin": "https://evil.com", "X-Core-Token": rt.session_token})[0]
                bad_xff = _http_request(cp_port, "GET", "/api/overview", headers={"Host": f"127.0.0.1:{cp_port}", "X-Forwarded-For": "8.8.8.8", "X-Core-Token": rt.session_token})[0]
                no_tok = _http_request(cp_port, "GET", "/api/overview", headers={"Host": f"127.0.0.1:{cp_port}"})[0]
                q_tok = _http_request(cp_port, "GET", f"/api/overview?token={rt.session_token}", headers={"Host": f"127.0.0.1:{cp_port}", "X-Core-Token": rt.session_token})[0]

                # 3. Removed legacy endpoints MUST return 404; physical disconnect-all returns 200 and closes proxy listener!
                loop_hdrs = {"Host": f"127.0.0.1:{cp_port}", "X-Core-Token": rt.session_token}
                st_ks_404, _, _ = _http_request(cp_port, "POST", "/api/control/kill-switch", headers=loop_hdrs, body=json.dumps({"active": True}).encode())
                st_ro2_404, _, _ = _http_request(cp_port, "POST", "/api/control/rule-of-two", headers=loop_hdrs, body=json.dumps({"mode": "enforce"}).encode())
                st_dc, _, _ = _http_request(cp_port, "POST", "/api/ingress/disconnect-all", headers=loop_hdrs, body=b"{}")

                proxy_closed = False
                try:
                    _http_request(cf_port, "GET", "/health", timeout=1.0)
                except OSError:
                    proxy_closed = True

                effect = {
                    "public_admin_all_403": all(c == 403 for c in pub_admin_codes),
                    "public_query_token_400": pub_qtok_code == 400,
                    "loopback_5_attacks_denied": all(c in (400, 401, 403) for c in (bad_host, bad_origin, bad_xff, no_tok, q_tok)),
                    "legacy_kill_switch_404": st_ks_404 == 404,
                    "legacy_rule_of_two_404": st_ro2_404 == 404,
                    "disconnect_all_200_and_proxy_closed": st_dc == 200 and proxy_closed,
                }
                return all(effect.values()), effect, []
            finally:
                cp.stop()
                rt.stop_all()

    def _p13_external_engine_ssh_key_sync_parity():
        """Catch the live-tier gap: external engine (`PC Bridge :18765`) + `ssh_backup` failover parity."""
        ext_key = "ext_" + secrets.token_hex(12)

        class _MockExternalMcp(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/health":
                    b = json.dumps({"ok": True, "version": "3.3.1-mock-ext"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or "0")
                if ln:
                    self.rfile.read(ln)
                auth = (self.headers.get("Authorization") or "").strip()
                if auth != f"Bearer {ext_key}":
                    b = json.dumps({"detail": "Missing or invalid Bearer token"}).encode()
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
                    return
                b = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"content": [{"type": "text", "text": json.dumps({"ok": True, "engine": "external-mock"})}]},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        ext_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockExternalMcp)
        ext_port = int(ext_srv.server_address[1])
        threading.Thread(target=ext_srv.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url=f"http://127.0.0.1:{ext_port}")
            cp = ControlPlaneServer(rt, bind_port=0)
            try:
                cp_port = cp.start()
                # Explicitly opt into external engine mode (default is self-sovereign `builtin` per F9!)
                ok_reg, _, _ = rt.set_station_mode("external", external_upstream_url=f"http://127.0.0.1:{ext_port}")
                ssh_tok = "sshtok_" + secrets.token_hex(12)
                seen_on_relay: list[str] = []
                ssh_port = _make_mock_ready_line(rt, "ssh_backup", None, ephemeral_ssh_token=ssh_tok)
                orig_v = rt.lines["ssh_backup"].proxy._line_token_verifier

                def _spy(tok: str) -> bool:
                    seen_on_relay.append(tok)
                    return bool(orig_v and orig_v(tok))

                rt.lines["ssh_backup"].proxy._line_token_verifier = _spy
                loop_hdrs = {"Host": f"127.0.0.1:{cp_port}", "X-Core-Token": rt.session_token}

                # 1. BEFORE key sync: build_prompt MUST honestly report ssh_failover_armed == False,
                #    and ssh_backup MUST NOT fake-green (upstream returns 401)
                pr_before = json.loads(_http_request(cp_port, "GET", "/api/prompt", headers=loop_hdrs)[2].decode())
                unarmed_honest = (pr_before.get("ssh_failover_armed") is False)
                st_before, _, _ = _http_request(
                    ssh_port,
                    "POST",
                    "/mcp",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {ssh_tok}"},
                    body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "Info", "arguments": {}}}).encode(),
                )

                # 2. AFTER ui/app.js loopback key sync (`POST /api/station/set-upstream-bearer`):
                #    ssh_failover_armed == True AND ssh_backup swaps sshtok_* -> ext_key returning 200 OK!
                st_sync, _, _ = _http_request(
                    cp_port,
                    "POST",
                    "/api/station/set-upstream-bearer",
                    headers=loop_hdrs,
                    body=json.dumps({"bearer": ext_key}).encode(),
                )
                pr_after = json.loads(_http_request(cp_port, "GET", "/api/prompt", headers=loop_hdrs)[2].decode())
                st_after, _, raw_after = _http_request(
                    ssh_port,
                    "POST",
                    "/mcp",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {ssh_tok}"},
                    body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "Info", "arguments": {}}}).encode(),
                )
                inner_ok = st_after == 200 and json.loads(json.loads(raw_after.decode())["result"]["content"][0]["text"]).get("ok") is True

                effect = {
                    "external_registered": ok_reg and rt.active_engine == "external",
                    "unarmed_honest_before_sync": unarmed_honest and st_before == 401,
                    "loopback_key_sync_200": st_sync == 200 and pr_after.get("ssh_failover_armed") is True,
                    "ssh_swap_after_sync_200": inner_ok,
                    "ext_key_never_touched_relay": ext_key not in seen_on_relay,
                }
                return all(effect.values()), effect, []
            finally:
                cp.stop()
                rt.stop_all()
                ext_srv.shutdown()
                ext_srv.server_close()

    def _p14_multi_tunnel_coexistence_zero_clobber():
        """F9 Coexistence Race Probe: verify zero hijack/crash/overwrite alongside foreign tunnel apps."""
        # 1. Start a foreign server mimicking an already-running external bridge on a busy port
        class _ForeignApp(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                b = json.dumps({"ok": True, "version": "foreign-app-9.9"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        foreign_bridge = ThreadingHTTPServer(("127.0.0.1", 0), _ForeignApp)
        foreign_bridge_port = int(foreign_bridge.server_address[1])
        threading.Thread(target=foreign_bridge.serve_forever, daemon=True).start()

        # 2. Occupy a socket simulating another tunnel squatting on ControlPlane port & CustomDomain port
        squat_cp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        squat_cp.bind(("127.0.0.1", 0))
        squat_cp.listen(1)
        busy_cp_port = int(squat_cp.getsockname()[1])

        squat_cd = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        squat_cd.bind(("127.0.0.1", 0))
        squat_cd.listen(1)
        busy_cd_port = int(squat_cd.getsockname()[1])

        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=busy_cp_port, upstream_url=f"http://127.0.0.1:{foreign_bridge_port}")
            cp = ControlPlaneServer(rt, bind_port=busy_cp_port)
            try:
                # Race 1: Default mode MUST stay self-sovereign `builtin` (immune to foreign bridge!)
                ok_reg, _, _ = rt.register_station_auto()
                immune_to_foreign_bridge = ok_reg and (rt.active_engine == "builtin")

                # Race 2: ControlPlaneServer MUST auto-shift off occupied port instead of crashing
                bound_cp_port = cp.start()
                st_h, _, raw_h = _http_request(bound_cp_port, "GET", "/health", headers={"Host": f"127.0.0.1:{bound_cp_port}"})
                h_data = json.loads(raw_h.decode("utf-8", "replace"))
                cp_shifted_cleanly = (bound_cp_port != busy_cp_port) and (st_h == 200) and (h_data.get("role") == "control_plane")

                # Race 3: cloudflared MUST pass `--metrics 127.0.0.1:0` to avoid :20241 collision
                cf_argvs: list[list[str]] = []

                def _fake_cf_popen(argv, **kwargs):
                    cf_argvs.append(list(argv))
                    return _ControlledFakeProc(["https://coexist.trycloudflare.com\n"], pid=51001)

                cf_line = CloudflaredLine(state_dir=td, local_port=18120, popen_fn=_fake_cf_popen, binary_path="cloudflared.exe")
                cf_line.start()
                cf_line.stop()
                cf_metrics_isolated = bool(cf_argvs) and ("--metrics" in cf_argvs[0]) and ("127.0.0.1:0" in cf_argvs[0])

                # Race 4: Tailscale Funnel MUST NOT overwrite foreign :443, auto-shifts to :8443!
                ts_argvs: list[list[str]] = []

                def _fake_ts_run(argv, **kwargs):
                    cmd_s = " ".join(argv)
                    if "funnel status" in cmd_s:
                        out = json.dumps({"Web": {"pc.tailnet.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9999"}}}}})
                        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")
                    out = json.dumps({"BackendState": "Running", "Self": {"DNSName": "pc.tailnet.ts.net."}})
                    return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

                def _fake_ts_popen(argv, **kwargs):
                    ts_argvs.append(list(argv))
                    return _ControlledFakeProc(["Available on the internet: https://pc.tailnet.ts.net:8443\n"], pid=51002)

                ts_line = TailscaleFunnelLine(state_dir=td, local_port=18121, run_fn=_fake_ts_run, popen_fn=_fake_ts_popen, binary_path="tailscale.exe")
                ts_st = ts_line.start()
                ts_line.stop()
                ts_avoided_443 = (
                    bool(ts_argvs)
                    and ("--https=8443" in ts_argvs[0])
                    and (ts_st.get("https_port") == 8443)
                    and (ts_st.get("port_conflict_avoided") == 443)
                )

                # Race 5: custom_domain strict_bind_port MUST raise when fixed port is occupied by foreign app
                cd_strict_rejected = False
                cd_proxy = IsolatedProxyListener(
                    profile=LineTrustProfile("custom_domain", "self", require_scoped_token=False),
                    bus=rt.bus,
                    bind_port=busy_cd_port,
                    strict_bind_port=True,
                )
                try:
                    cd_proxy.start()
                except RuntimeError as exc:
                    cd_strict_rejected = "preferred_bind_port_in_use" in str(exc)
                finally:
                    cd_proxy.stop()

                # Race 6: ngrok ERR_NGROK_108 classified clearly as coexistence conflict
                ng_line = NgrokLine(
                    state_dir=td,
                    local_port=18122,
                    popen_fn=lambda argv, **kw: _ControlledFakeProc(["t=0 lvl=eror msg=\"ERR_NGROK_108\"\n"], pid=51003),
                    binary_path="ngrok.exe",
                )
                ng_line.start()
                time.sleep(0.08)
                ng_err = ng_line.status().get("last_error", "")
                ng_line.stop()
                ng_conflict_labeled = ng_err == "coexistence_conflict:ERR_NGROK_108_another_ngrok_active"

                effect = {
                    "immune_to_foreign_bridge": immune_to_foreign_bridge,
                    "control_plane_auto_shifted": cp_shifted_cleanly,
                    "cloudflared_metrics_ephemeral": cf_metrics_isolated,
                    "tailscale_avoided_foreign_443": ts_avoided_443,
                    "custom_domain_strict_port_failclosed": cd_strict_rejected,
                    "ngrok_108_conflict_classified": ng_conflict_labeled,
                }
                return all(effect.values()), effect, []
            finally:
                cp.stop()
                rt.stop_all()
                squat_cp.close()
                squat_cd.close()
                foreign_bridge.shutdown()
                foreign_bridge.server_close()

    def _p15_counterfactual_world_dependency_ranking():
        """F10 Counterfactual Matrix: verify ranking adapts across ALL 7 worlds (W0-W6), not 1 dev PC!"""
        world_tops: dict[str, str] = {}
        world_matches: dict[str, bool] = {}
        for w in COUNTERFACTUAL_WORLDS:
            ranked = rank_lines_for_world(w["diags"], policy=w.get("policy"))
            top_name = ranked[0]["name"] if ranked else ""
            world_tops[w["id"]] = top_name
            world_matches[w["id"]] = (top_name == w["expected_top"])

        # Also prove LIVE CoreRuntime.overview() dynamically adapts (W1 -> W3) rather than hardcoding W0!
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0)
            try:
                # Counterfactual W1 on live CoreRuntime: cloudflared missing binary, ssh ready -> ssh_backup #1
                rt.lines["cloudflared"].runner.diagnostics = lambda: {"mode": "quick", "binary_installed": False, "cooldown_remaining_s": 0}  # type: ignore[assignment]
                rt.lines["ssh_backup"].runner.diagnostics = lambda: {"binary_installed": True, "provider": "localhost.run"}  # type: ignore[assignment]
                rt.lines["tailscale_funnel"].runner.diagnostics = lambda: {"binary_installed": False, "logged_in": False}  # type: ignore[assignment]
                rt.lines["devtunnel"].runner.diagnostics = lambda: {"binary_installed": False, "logged_in": False}  # type: ignore[assignment]
                rt.lines["zrok"].runner.diagnostics = lambda: {"binary_installed": False, "enabled": False}  # type: ignore[assignment]
                rt.lines["ngrok"].runner.diagnostics = lambda: {"binary_installed": False, "has_authtoken": False}  # type: ignore[assignment]
                rt.lines["custom_domain"].runner.diagnostics = lambda: {"configured": False}  # type: ignore[assignment]
                live_w1_top = rt.overview()["lines"][0]["name"]

                # Counterfactual W3 on live CoreRuntime: Tailscale already signed in -> tailscale_funnel #1 (12/12!)
                rt.lines["cloudflared"].runner.diagnostics = lambda: {"mode": "quick", "binary_installed": True, "cooldown_remaining_s": 0}  # type: ignore[assignment]
                rt.lines["tailscale_funnel"].runner.diagnostics = lambda: {"binary_installed": True, "logged_in": True, "dns_name": "pc.tailnet.ts.net"}  # type: ignore[assignment]
                live_w3_top = rt.overview()["lines"][0]["name"]
            finally:
                rt.stop_all()

        effect = {
            "all_7_worlds_matched": all(world_matches.values()),
            "distinct_top_winners_ge_4": len(set(world_tops.values())) >= 4,
            "live_overview_w1_top_ssh": live_w1_top == "ssh_backup",
            "live_overview_w3_top_tailscale": live_w3_top == "tailscale_funnel",
        }
        notes = [f"world_mismatch:{wid}={world_tops[wid]}" for wid, ok in world_matches.items() if not ok]
        return all(effect.values()), effect, notes

    def _p16_self_healing_reconnect_registry_and_3step_ui():
        """F11 + F12 + Cloud Gemini Backprop: ssh_backup auto-reconnect, edge-403 failover, clean 3-step UI contract."""
        # 1. Unexpected SSH disconnect clears dead URL & auto-reconnects with fresh URL + fresh token
        spawn_count = [0]
        discovered_urls: list[str] = []

        class _FlakySshProc:
            def __init__(self, idx: int) -> None:
                self.pid = 7700 + idx
                self._idx = idx
                self._done = threading.Event()
                self.stdout = self._gen()

            def _gen(self):
                yield f'{{"address":"flaky-{self._idx}.app.lhr.life","status":"ok"}}\n'
                yield f'https://flaky-{self._idx}.app.lhr.life tunneled with tls termination\n'
                if self._idx == 1:
                    time.sleep(0.05)
                    self._done.set()
                    return
                self._done.wait(timeout=3.0)

            def poll(self):
                return 255 if (self._idx == 1 and self._done.is_set()) else (0 if self._done.is_set() else None)

            def wait(self, timeout=None):
                self._done.wait(timeout=timeout or 3.0)
                return 255 if self._idx == 1 else 0

            def terminate(self):
                self._done.set()

            def kill(self):
                self._done.set()

        def _flaky_popen(argv, **kwargs):
            spawn_count[0] += 1
            return _FlakySshProc(spawn_count[0])

        with tempfile.TemporaryDirectory() as td:
            kh = Path(td) / "known_hosts"
            kh.write_text("localhost.run ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey\n", encoding="utf-8")
            line = SshBackupLine(
                state_dir=td,
                local_port=18199,
                config=SshBackupLineConfig(provider="localhost.run", known_hosts_path=kh, slot_count=1),
                popen_fn=_flaky_popen,
                binary_path="ssh.exe",
                on_url_discovered=lambda u: discovered_urls.append(u),
                auto_reconnect=True,
                reconnect_base_s=0.05,
                reconnect_max_s=0.2,
            )
            try:
                st1 = line.start()
                tok1 = st1.get("ephemeral_ssh_token") or ""
                deadline = time.monotonic() + 2.5
                while time.monotonic() < deadline and (spawn_count[0] < 2 or line.public_url() != "https://flaky-2.app.lhr.life"):
                    time.sleep(0.03)
                reconnected_ok = (spawn_count[0] >= 2) and (line.public_url() == "https://flaky-2.app.lhr.life")
                tok2 = line.current_ephemeral_token() or ""
                token_rotated = bool(tok1 and tok2 and tok1 != tok2 and not line.verify_ephemeral_token(tok1) and line.verify_ephemeral_token(tok2))
            finally:
                line.stop()

        # 2. Strict 3-step UI contract (legacy btn-kill / approvals-card removed) + Explicit Consent
        html_txt = (REPO_ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        inst_txt = (REPO_ROOT / "installer" / "install.ps1").read_text(encoding="utf-8")
        run_txt = (REPO_ROOT / "run_core.py").read_text(encoding="utf-8")
        ui_3step_ok = (
            all(
                needle in html_txt
                for needle in (
                    'id="step-card-1"',
                    'id="step-card-2"',
                    'id="step-card-3"',
                    'id="btn-step-connect"',
                    'id="btn-step-disconnect"',
                    'id="btn-copy-prompt"',
                    'id="adv-panel" class="adv-panel hidden"',
                )
            )
            and 'id="btn-kill"' not in html_txt
            and 'id="approvals-card"' not in html_txt
        )
        no_unsolicited_autoconnect = (
            "[string]$StartLine = 'none'" in inst_txt
            and 'parser.add_argument("--start-line", default="none"' in run_txt
        )

        # 3. Default invitation stays risk-free & references skill_doc bootstrap; SDK keeps WAF 403 failover & no legacy UA
        pr = build_gemini_agent_sandbox_prompt(
            public_url="https://example.trycloudflare.com",
            ready_verified=True,
            station_ready=True,
        )
        sdk_txt = (REPO_ROOT / "station" / "gpc_client.py").read_text(encoding="utf-8")
        prompt_hardened_ok = (
            ("CLIENT_SHA256" in pr)
            and ("X-Core-Bootstrap: skill_doc" in pr)
            and ("```python" not in pr)
            and ("is_edge_waf_403" in sdk_txt)
            and ("GeminiPCCore-MCP/1.0" not in pr)
            and ("GeminiPCCore-MCP/1.0" not in sdk_txt)
        )

        effect = {
            "ssh_auto_reconnected_fresh_url": reconnected_ok,
            "ssh_token_rotated_on_reconnect": token_rotated,
            "ui_strict_3step_contract": ui_3step_ok,
            "no_unsolicited_autoconnect": no_unsolicited_autoconnect,
            "prompt_edge403_without_custom_ua": prompt_hardened_ok,
        }
        notes = [k for k, v in effect.items() if not v]
        return all(effect.values()), effect, notes

    def _p17_pure_silver_dual_slot_leapfrog_inband_renew_and_ui_freshness():
        """F6 + F13: 100% pure-silver dual-slot CloudEvents leapfrog, in-band renew, zero primary leak & UI 4-state."""
        import queue

        class _EventDrivenSshProc:
            def __init__(self, pid: int, q: queue.Queue[str | None]) -> None:
                self.pid = pid
                self._q = q
                self._rc: int | None = None
                self.stdout = self._iter_lines()
                self.stdin = io.StringIO()

            def _iter_lines(self):
                while True:
                    item = self._q.get()
                    if item is None:
                        break
                    yield item

            def poll(self) -> int | None:
                return self._rc

            def terminate(self) -> None:
                self._rc = 0
                self._q.put(None)

            def kill(self) -> None:
                self._rc = 0
                self._q.put(None)

            def wait(self, timeout: float | None = None) -> int:
                if self._rc is None:
                    self._rc = 0
                self._q.put(None)
                return self._rc

        def _ce_line(ev_type: str, host: str, msg: str = "") -> str:
            payload: dict[str, Any] = {
                "specversion": "1.0",
                "type": ev_type,
                "subject": host,
                "data": {"address": host, "message": msg} if msg else {"address": host},
            }
            return json.dumps(payload) + "\n"

        def _decode_renew(hdr_val: str) -> dict[str, Any]:
            pad = "=" * ((4 - len(hdr_val) % 4) % 4)
            return json.loads(base64.urlsafe_b64decode((hdr_val + pad).encode("ascii")).decode("utf-8"))

        with tempfile.TemporaryDirectory() as td:
            kh = Path(td) / "state" / "ssh_known_hosts"
            kh.parent.mkdir(parents=True, exist_ok=True)
            kh.write_text("localhost.run ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n", encoding="utf-8")

            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19997")
            try:
                rt.register_station_auto()
                bkey = rt.reveal_builtin_key()["key"]
                # Physically ablate cloudflared -> 100% pure-silver element!
                del rt.lines["cloudflared"]
                ssh_slot = rt.lines["ssh_backup"]
                ssh_port = ssh_slot.proxy.start()

                q0: queue.Queue[str | None] = queue.Queue()
                q1: queue.Queue[str | None] = queue.Queue()
                queues = [q0, q1]
                spawn_idx = [0]

                def _fake_popen(*args, **kwargs):
                    i = spawn_idx[0]
                    spawn_idx[0] += 1
                    q = queues[i] if i < len(queues) else queue.Queue()
                    return _EventDrivenSshProc(88000 + i, q)

                old_on_url = ssh_slot.runner._on_url
                silver_runner = SshBackupLine(
                    state_dir=td,
                    local_port=ssh_port,
                    config=SshBackupLineConfig(
                        provider="localhost.run",
                        known_hosts_path=kh,
                        slot_count=2,
                        stagger_s=0.03,
                        proactive_rotate_s=600.0,
                        overlap_grace_s=0.35,
                    ),
                    popen_fn=_fake_popen,
                    binary_path="ssh.exe",
                    on_url_discovered=old_on_url,
                    auto_reconnect=False,
                )
                # Swap slot runner & wire proxy token verifier + renew_payload_getter cleanly
                ssh_slot.runner = silver_runner
                ssh_slot.proxy._line_token_verifier = silver_runner.verify_ephemeral_token
                ssh_slot.proxy._public_url_getter = silver_runner.public_url
                ssh_slot.proxy._renew_payload_getter = lambda r=silver_runner: {
                    "v": 1,
                    "line": "ssh_backup",
                    "tls_tier": "untrusted_relay",
                    "line_epoch": r.line_epoch(),
                    "endpoints": r.active_endpoints(),
                }
                ssh_slot.prober._url_getter = silver_runner.public_url
                ssh_slot.prober._running_getter = lambda r=silver_runner: bool(r.status().get("running"))
                ssh_slot.prober._probe_fn = lambda url, *, expected_plane, expected_route_epoch=None, timeout_s=3.0: (
                    True,
                    1.0,
                    "ok(local_silver)",
                )

                silver_runner.start()
                q0.put(_ce_line("run.localhost.tunnel.registered", "s0-v1.app.lhr.life"))
                q1.put(_ce_line("run.localhost.tunnel.registered", "s1-v1.app.lhr.life"))

                deadline = time.monotonic() + 2.5
                while time.monotonic() < deadline and len(silver_runner.active_endpoints()) < 2:
                    time.sleep(0.02)

                eps_v1 = {ep["url"]: ep["key"] for ep in silver_runner.active_endpoints()}
                tok_s0_v1 = eps_v1.get("https://s0-v1.app.lhr.life", "")
                tok_s1_v1 = eps_v1.get("https://s1-v1.app.lhr.life", "")

                ssh_slot.prober.notify_started()
                ssh_slot.prober.notify_url_discovered("https://s0-v1.app.lhr.life")
                ssh_slot.prober.probe_once()

                sig_v1 = rt.overview().get("prompt_freshness", {}).get("endpoints_signature", "")
                prompt_bundle = rt.build_prompt(key_hint=bkey)
                assert "```python" not in prompt_bundle["prompt"]
                ns = _load_prompt_namespace(_build_full_client_prompt_from_runtime(rt, key_hint=bkey))

                # Virtual edge router mapping fake *.app.lhr.life origins to either 502 or local real ssh_port
                live_origins: dict[str, bool] = {
                    "https://s0-v1.app.lhr.life": True,
                    "https://s1-v1.app.lhr.life": True,
                    "https://s0-v2.app.lhr.life": False,
                    "https://s1-v2.app.lhr.life": False,
                }
                seen_renew_headers: list[str] = []
                seen_auth_values: list[str] = []
                local_opener = _no_proxy_opener()

                class _VirtualEdgeReq:
                    Request = urllib.request.Request

                    @staticmethod
                    def urlopen(req: Any, timeout: float = 30.0) -> Any:
                        full_url = req.full_url
                        origin = "/".join(full_url.split("/")[:3])
                        auth = req.get_header("Authorization") or ""
                        seen_auth_values.append(auth)
                        if not live_origins.get(origin, False):
                            raise urllib.error.HTTPError(
                                full_url,
                                502,
                                "Bad Gateway",
                                {},
                                io.BytesIO(b"<h1>No tunnel here</h1>"),
                            )
                        path = "/" + "/".join(full_url.split("/")[3:])
                        local_req = urllib.request.Request(
                            f"http://127.0.0.1:{ssh_port}{path}",
                            data=req.data,
                            headers=dict(req.header_items()),
                            method=req.get_method(),
                        )
                        resp = local_opener.open(local_req, timeout=timeout)
                        rh = resp.headers.get("X-Core-Line-Renew")
                        if rh:
                            seen_renew_headers.append(rh)
                        return resp

                from unittest import mock as _mock

                # Wave 1: slot_0 removed -> 63ms -> slot_0 registered s0-v2
                live_origins["https://s0-v1.app.lhr.life"] = False
                q0.put(_ce_line("run.localhost.tunnel.removed", "s0-v1.app.lhr.life"))
                time.sleep(0.063)
                live_origins["https://s0-v2.app.lhr.life"] = True
                q0.put(_ce_line("run.localhost.tunnel.registered", "s0-v2.app.lhr.life"))
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not any(
                    ep["url"] == "https://s0-v2.app.lhr.life" for ep in silver_runner.active_endpoints()
                ):
                    time.sleep(0.02)

                with _mock.patch("urllib.request.urlopen", side_effect=_VirtualEdgeReq.urlopen):
                    res1 = ns["mcp_call"]("tools/call", {"name": "Info", "arguments": {}}, req_id=1)
                ok1 = bool(json.loads(res1["result"]["content"][0]["text"]).get("ok"))
                learned_s0_v2 = any(ep.get("url") == "https://s0-v2.app.lhr.life" for ep in ns["gpc"].endpoints)

                # Wave 2: slot_1 removed -> 63ms -> slot_1 registered s1-v2; MUST leapfrog back to s0-v2!
                live_origins["https://s1-v1.app.lhr.life"] = False
                q1.put(_ce_line("run.localhost.tunnel.removed", "s1-v1.app.lhr.life"))
                time.sleep(0.063)
                live_origins["https://s1-v2.app.lhr.life"] = True
                q1.put(_ce_line("run.localhost.tunnel.registered", "s1-v2.app.lhr.life"))
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not any(
                    ep["url"] == "https://s1-v2.app.lhr.life" for ep in silver_runner.active_endpoints()
                ):
                    time.sleep(0.02)

                with _mock.patch("urllib.request.urlopen", side_effect=_VirtualEdgeReq.urlopen):
                    res2 = ns["mcp_call"]("tools/call", {"name": "Info", "arguments": {}}, req_id=2)
                ok2 = bool(json.loads(res2["result"]["content"][0]["text"]).get("ok"))
                learned_s1_v2 = any(ep.get("url") == "https://s1-v2.app.lhr.life" for ep in ns["gpc"].endpoints)

                # 2. Verify X-Core-Line-Renew never leaks primary key or sibling lines
                renew_ok = len(seen_renew_headers) >= 2
                for rh in seen_renew_headers:
                    dec = _decode_renew(rh)
                    eps_r = dec.get("endpoints") or []
                    if (
                        dec.get("line") != "ssh_backup"
                        or dec.get("tls_tier") != "untrusted_relay"
                        or not eps_r
                        or not all(str(e.get("key", "")).startswith("sshtok_") and e.get("key") != bkey for e in eps_r)
                        or (bkey in json.dumps(dec))
                    ):
                        renew_ok = False
                primary_never_on_wire = all(bkey not in a for a in seen_auth_values)

                # 3. Bounded overlap grace hard-revokes old sshtok_* after expiry
                time.sleep(0.45)
                old_revoked = (
                    bool(tok_s0_v1)
                    and bool(tok_s1_v1)
                    and (not silver_runner.verify_ephemeral_token(tok_s0_v1))
                    and (not silver_runner.verify_ephemeral_token(tok_s1_v1))
                )
                cur_eps = silver_runner.active_endpoints()
                cur_valid = len(cur_eps) == 2 and all(silver_runner.verify_ephemeral_token(e["key"]) for e in cur_eps)

                # 4. Overview prompt_freshness signature rotated & UI 4-state contract present
                pf_after = rt.overview().get("prompt_freshness") or {}
                sig_v2 = pf_after.get("endpoints_signature", "")
                sig_changed = bool(sig_v1 and sig_v2 and sig_v1 != sig_v2)
                app_js = (REPO_ROOT / "ui" / "app.js").read_text(encoding="utf-8")
                html_txt = (REPO_ROOT / "ui" / "index.html").read_text(encoding="utf-8")
                ui_4state_ok = (
                    "step3-freshness-note" in html_txt
                    and all(
                        st in app_js
                        for st in ("all_expired_reconnecting", "copied_stale", "partial_ready", "rotated_fresh")
                    )
                    and "hasExpiryEvidence" in app_js
                    and "connectBaselineExpiredCount" in app_js
                    and "silverExpiredCount > connectBaselineExpiredCount || hasEverBeenReady || hasCopiedOnce" in app_js
                    and "pfReadyCount === 0 && pfRunningCount > 0 && hasExpiryEvidence" in app_js
                )

                # 5. Pure-silver Pareto frontier (a.pinggy.io:443 <-> localhost.run:22) & Anti-Gresham contract
                from ingress.line_ssh_backup import (
                    ALLOWED_SSH_PROVIDERS,
                    PARETO_SSH_PROVIDERS,
                    PROVIDER_DEFAULT_PROACTIVE_ROTATE_S,
                    PROVIDER_STABILITY_RANK,
                )

                pinggy_pat = ALLOWED_SSH_PROVIDERS["a.pinggy.io"]["url_pattern"]
                pareto_ok = (
                    set(PARETO_SSH_PROVIDERS) == {"a.pinggy.io", "localhost.run"}
                    and bool(pinggy_pat.search("https://abc-1-2-3-4.run.pinggy-free.link"))
                    and bool(pinggy_pat.search("https://xyz-1-2-3-4.free.pinggy.net"))
                    and bool(pinggy_pat.search("https://legacy.pinggy.link"))
                )
                anti_gresham_ok = (
                    PROVIDER_STABILITY_RANK["a.pinggy.io"] > PROVIDER_STABILITY_RANK["localhost.run"]
                    and PROVIDER_DEFAULT_PROACTIVE_ROTATE_S["a.pinggy.io"] == 3000.0
                    and PROVIDER_DEFAULT_PROACTIVE_ROTATE_S["localhost.run"] == 0.0
                    and "latest_inband_delivered" in pf_after
                    and "primary_signature" in pf_after
                    and "standby_signature" in pf_after
                    and "primary_countdown" in pf_after
                    and "currentEntryCopyCount" in app_js
                    and "btn-outline-amber" in app_js
                    and "primary_upgraded" in app_js
                    and "renderStep3Countdown" in app_js
                )

                effect = {
                    "cloudflared_ablated": "cloudflared" not in rt.lines,
                    "wave1_failover_and_inband_s0_v2": ok1 and learned_s0_v2,
                    "wave2_leapfrog_to_s0_v2_and_inband_s1_v2": ok2 and learned_s1_v2,
                    "inband_renew_scoped_only_no_primary_leak": renew_ok and primary_never_on_wire,
                    "old_tokens_revoked_after_grace_cur_valid": old_revoked and cur_valid,
                    "freshness_signature_rotated": sig_changed,
                    "ui_4state_contract": ui_4state_ok,
                    "pareto_frontier_and_pinggy_2026_regex": pareto_ok,
                    "anti_gresham_rank_delivery_and_copy_counter": anti_gresham_ok,
                }
                notes = [k for k, v in effect.items() if not v]
                return all(effect.values()), effect, notes
            finally:
                rt.stop_all()

    # Return a reusable probe registry so Serial runs them strictly in order (1->2->3->4)
    # while Decoupled Parallel runs the EXACT SAME probes concurrently in a thread pool!
    return [
        ("P01", "1_main_program", "S1+S5/Fork1/M_share_cold_boot", "E2/F6+E4", _p01_clean_boot_builtin),
        ("P02", "1_main_program", "S2/D2/Fork2", "E2/F1+F10", _p02_six_axis_order_and_primary_election),
        ("P03", "2_lifecycle_monitor", "S2/Fork2", "E2/F2+E3/Algo1", _p03_lifecycle_and_monotonic_epoch),
        ("P04", "2_lifecycle_monitor", "S2+S3/Fork3", "E2/F5+E4", _p04_rapid_restart_no_stale_reader_clobber),
        ("P05", "2_lifecycle_monitor", "S3+S4/Fork3", "E2/F5+F6", _p05_ablation_ssh_as_primary_paired_token),
        ("P06", "2_lifecycle_monitor", "S4/M_idle_footprint", "E4/handshake", _p06_bus_monotonic_seq_and_zero_tmp_residue),
        ("P07", "3_timing_watchdog", "S3/M_idle_footprint", "E2/F2+E3/Algo1", _p07_backoff_and_hysteresis_timing),
        ("P08", "3_timing_watchdog", "S3/M_physical_cutoff_and_registry", "E2/F4+E3/PS02", _p08_boundary_4mib_and_keepalive_drain),
        ("P09", "3_timing_watchdog", "S3/M_physical_cutoff_and_registry", "E2/F5+E4", _p09_transparent_mcp_passthrough_and_physical_disconnect),
        ("P10", "4_virtual_user", "S1+S5/Fork1/M_share_cold_boot", "E1+E4", _p10_virtual_user_sharee_to_gemini_roundtrip),
        ("P11", "4_virtual_user", "S2/Fork3/M_failover_seamless", "E2/F5+E3/PS04", _p11_virtual_gemini_530_to_ssh_failover),
        ("P12", "4_virtual_user", "S3/M_public_deny_rate+M_physical_cutoff_and_registry", "E2/F3+F5", _p12_virtual_attacker_and_physical_cutoff_e2e),
        ("P13", "4_virtual_user", "S2/Fork3/LiveParity", "E2/F5+F8", _p13_external_engine_ssh_key_sync_parity),
        ("P14", "4_virtual_user", "S4+S5/Coexistence", "E2/F9+E4", _p14_multi_tunnel_coexistence_zero_clobber),
        ("P15", "1_main_program", "S2/D2/CounterfactualW0-W6", "E2/F10+E4", _p15_counterfactual_world_dependency_ranking),
        ("P16", "2_lifecycle_monitor", "S1+S2+S3/M_3step", "E2/F11+F12+E4", _p16_self_healing_reconnect_registry_and_3step_ui),
        ("P17", "4_virtual_user", "S1+S2+S3/Q2_PureSilver", "E2/F6+F13+E3/PS01-PS04", _p17_pure_silver_dual_slot_leapfrog_inband_renew_and_ui_freshness),
    ]


def _serialize_outcomes(outcomes: list[ProbeOutcome]) -> dict[str, Any]:
    return {
        o.probe_id: {
            "stage": o.stage,
            "coord1_ref": o.coord1_ref,
            "coord2_ref": o.coord2_ref,
            "passed": o.passed,
            "elapsed_ms": o.elapsed_ms,
            "effect": o.effect,
            "notes": o.notes,
        }
        for o in sorted(outcomes, key=lambda x: x.probe_id)
    }


def run_forward_serial_pipeline(*, watchdog_step_limit_ms: float = 10000.0) -> dict[str, Any]:
    """Execute strict 4-stage serial verification: Main -> Lifecycle -> Watchdog -> Virtual User."""
    t_all = time.monotonic()
    specs = _build_probe_specs()
    outcomes = [_execute_probe_spec(s, watchdog_step_limit_ms=watchdog_step_limit_ms) for s in specs]
    return {
        "mode": "forward_serial",
        "passed": all(o.passed for o in outcomes),
        "elapsed_ms": round((time.monotonic() - t_all) * 1000.0, 1),
        "probes": _serialize_outcomes(outcomes),
    }


# ---------------------------------------------------------------------------
# Part C: Decoupled Parallel Production Runtime Execution & Stress Probes
# ---------------------------------------------------------------------------


def _run_parallel_stress_round() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run one full shared-runtime concurrent stress round (R1-R5)."""
    parallel_invariants: dict[str, Any] = {}
    parallel_faults: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as td:
        rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19995")
        cp = ControlPlaneServer(rt, bind_port=0)
        try:
            cp_port = cp.start()
            loop_hdrs = {"Host": f"127.0.0.1:{cp_port}", "X-Core-Token": rt.session_token}

            # --- Parallel Race Probe R1: Concurrent cold-boot register_station_auto + _ensure_builtin_started ---
            # Should start AT MOST ONE BuiltinWindowsMcpServer and leave zero corrupt prefs/secrets files!
            builtin_ports_seen: list[int] = []
            reg_errors: list[str] = []
            barrier1 = threading.Barrier(6)

            def _worker_reg(i: int) -> None:
                try:
                    barrier1.wait(timeout=3.0)
                    if i % 2 == 0:
                        ok, _, _ = rt.register_station_auto()
                        if not ok:
                            reg_errors.append(f"reg_failed_{i}")
                    else:
                        st, _, raw = _http_request(cp_port, "POST", "/api/station/mode", headers=loop_hdrs, body=json.dumps({"mode": "auto"}).encode())
                        if st != 200:
                            reg_errors.append(f"mode_http_{st}")
                    if rt._builtin_mcp is not None and rt._builtin_mcp.port:
                        builtin_ports_seen.append(rt._builtin_mcp.port)
                except Exception as exc:
                    reg_errors.append(f"{type(exc).__name__}:{exc}")

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                list(ex.map(_worker_reg, range(6)))

            unique_builtin_ports = sorted(set(builtin_ports_seen))
            prefs_valid = False
            try:
                json.loads((Path(td) / "state" / "ingress_prefs.json").read_text(encoding="utf-8"))
                prefs_valid = True
            except Exception:
                prefs_valid = False
            r1_ok = (len(reg_errors) == 0) and (len(unique_builtin_ports) == 1) and prefs_valid
            parallel_invariants["R1_concurrent_station_boot_single_builtin"] = {
                "passed": r1_ok,
                "unique_builtin_ports": unique_builtin_ports,
                "errors": reg_errors,
                "prefs_valid_json": prefs_valid,
            }
            if not r1_ok:
                parallel_faults.append(
                    {
                        "probe_id": "R1_CONCURRENT_BOOT",
                        "direction": "parallel_to_serial",
                        "coord1_ref": "S5/Fork1",
                        "coord2_ref": "E4/server.py",
                        "detail": f"Concurrent station boot diverged from serial single-instance invariant: ports={unique_builtin_ports}, errs={reg_errors}",
                        "anchor": "server.py::CoreRuntime.register_station_auto",
                    }
                )

            # --- Parallel Race Probe R2: Concurrent config writes on Windows atomic_write_text ---
            write_errors: list[str] = []
            barrier2 = threading.Barrier(8)

            def _worker_cfg(i: int) -> None:
                try:
                    barrier2.wait(timeout=3.0)
                    st, _, raw = _http_request(
                        cp_port,
                        "POST",
                        "/api/lines/ngrok/configure",
                        headers=loop_hdrs,
                        body=json.dumps({"region": ("us", "eu", "ap", "jp")[i % 4]}).encode(),
                    )
                    if st != 200:
                        write_errors.append(f"cfg_http_{st}:{raw[:80]!r}")
                except Exception as exc:
                    write_errors.append(f"{type(exc).__name__}:{exc}")

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                list(ex.map(_worker_cfg, range(8)))

            tmp_left = list((Path(td) / "state").glob("*.tmp"))
            prefs_after_cfg = {}
            try:
                prefs_after_cfg = json.loads((Path(td) / "state" / "ingress_prefs.json").read_text(encoding="utf-8"))
            except Exception as exc:
                write_errors.append(f"prefs_corrupt:{exc}")
            r2_ok = (len(write_errors) == 0) and (len(tmp_left) == 0) and isinstance(prefs_after_cfg.get("ngrok"), dict)
            parallel_invariants["R2_concurrent_config_atomic_write"] = {
                "passed": r2_ok,
                "errors": write_errors,
                "tmp_leftovers": len(tmp_left),
            }
            if not r2_ok:
                parallel_faults.append(
                    {
                        "probe_id": "R2_CONCURRENT_ATOMIC_WRITE",
                        "direction": "parallel_to_serial",
                        "coord1_ref": "S3+S5",
                        "coord2_ref": "E4/core/config_redact.py",
                        "detail": f"Concurrent config persist raced on Windows: errs={write_errors}, tmp={len(tmp_left)}",
                        "anchor": "core/config_redact.py::atomic_write_text",
                    }
                )

            # --- Parallel Race Probe R3: Concurrent HandshakeBus emit_route_changed across 4 threads (120 events) ---
            bus_seqs: list[int] = []
            seq_lock = threading.Lock()
            barrier3 = threading.Barrier(4)

            def _worker_emit(tid: int) -> None:
                barrier3.wait(timeout=3.0)
                local_seqs = []
                for j in range(30):
                    ev = rt.bus.emit_route_changed(
                        e_route=rt.epochs.bump_route(),
                        line_name=f"line_{tid}",
                        public_url=f"https://p{tid}-{j}.trycloudflare.com",
                        tls_tier="provider_edge",
                        ready_verified=True,
                    )
                    local_seqs.append(ev["seq"])
                with seq_lock:
                    bus_seqs.extend(local_seqs)

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                list(ex.map(_worker_emit, range(4)))

            dup_count = len(bus_seqs) - len(set(bus_seqs))
            r3_ok = (len(bus_seqs) == 120) and (dup_count == 0) and (max(bus_seqs) >= 120)
            parallel_invariants["R3_concurrent_bus_seq_unique_monotonic"] = {
                "passed": r3_ok,
                "total_events": len(bus_seqs),
                "duplicate_seqs": dup_count,
                "max_seq": max(bus_seqs) if bus_seqs else 0,
            }
            if not r3_ok:
                parallel_faults.append(
                    {
                        "probe_id": "R3_CONCURRENT_BUS_SEQ",
                        "direction": "parallel_to_serial",
                        "coord1_ref": "S4",
                        "coord2_ref": "E4/handshake/bus.py",
                        "detail": f"Concurrent emit_route_changed had duplicate/stalled seqs: dup={dup_count}, max={max(bus_seqs) if bus_seqs else 0}",
                        "anchor": "handshake/bus.py::HandshakeBus.emit_route_changed",
                    }
                )

            # --- Parallel Race Probe R4: Concurrent live Gemini MCP burst + Control Plane overview + Public Attacker ---
            bkey = rt.reveal_builtin_key()["key"]
            cf_port = _make_mock_ready_line(rt, "cloudflared", "https://par-cf.trycloudflare.com")
            ssh_tok = "sshtok_" + secrets.token_hex(12)
            ssh_port = _make_mock_ready_line(rt, "ssh_backup", "https://par-ssh.app.lhr.life", ephemeral_ssh_token=ssh_tok)
            ts_port = _make_mock_ready_line(rt, "tailscale_funnel", "https://par-ts.tailnet.ts.net")

            # Start REAL background prober threads on all 3 channels concurrently!
            for lname in ("cloudflared", "ssh_backup", "tailscale_funnel"):
                rt.lines[lname].prober.start()

            burst_errors: list[str] = []
            attacker_statuses: list[int] = []
            ov_primaries: list[str | None] = []
            pvl_primaries: list[str | None] = []
            barrier4 = threading.Barrier(12)

            def _mixed_worker(wid: int) -> None:
                try:
                    barrier4.wait(timeout=3.0)
                    if wid < 4:
                        # Concurrent Gemini MCP Info + FileWrite/FileRead via cloudflared & tailscale
                        port = cf_port if wid % 2 == 0 else ts_port
                        hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {bkey}"}
                        fp = str(Path(td) / f"par_w{wid}.txt")
                        st1, _, _ = _http_request(port, "POST", "/mcp", headers=hdrs, body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "FileWrite", "arguments": {"path": fp, "content": f"ok_{wid}"}}}).encode())
                        st2, _, raw2 = _http_request(port, "POST", "/mcp", headers=hdrs, body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "FileRead", "arguments": {"path": fp}}}).encode())
                        inner = json.loads(json.loads(raw2.decode())["result"]["content"][0]["text"])
                        if st1 != 200 or st2 != 200 or inner.get("content") != f"ok_{wid}":
                            burst_errors.append(f"mcp_w{wid}:{st1}/{st2}/{inner}")
                    elif wid < 7:
                        # Concurrent Gemini MCP via ssh_backup (scoped sshtok_*) + primary bpc_* rejected with 401!
                        st_bad, _, _ = _http_request(ssh_port, "POST", "/mcp", headers={"Content-Type": "application/json", "Authorization": f"Bearer {bkey}"}, body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "Info", "arguments": {}}}).encode())
                        st_ok, _, _ = _http_request(ssh_port, "POST", "/mcp", headers={"Content-Type": "application/json", "Authorization": f"Bearer {ssh_tok}"}, body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "Info", "arguments": {}}}).encode())
                        if st_bad != 401 or st_ok != 200:
                            burst_errors.append(f"ssh_w{wid}:bad={st_bad},ok={st_ok}")
                    elif wid < 10:
                        # Concurrent Control Plane overview + primary_verified_line agreement check
                        st_ov, _, raw_ov = _http_request(cp_port, "GET", "/api/overview", headers=loop_hdrs)
                        if st_ov != 200:
                            burst_errors.append(f"ov_http_{st_ov}")
                        else:
                            if scan_text_for_secrets(raw_ov.decode("utf-8", "replace")):
                                burst_errors.append("secret_leak_in_parallel_overview")
                            ov_d = json.loads(raw_ov.decode())
                            ov_primaries.append(ov_d["fallback_summary"]["primary_line"])
                            pvl = rt.primary_verified_line()
                            pvl_primaries.append(pvl["name"] if pvl else None)
                    else:
                        # Concurrent public attacker hitting admin paths
                        for ap in ("/api/overview", "/api/station/reveal-builtin-key", "/admin"):
                            attacker_statuses.append(_http_request(cf_port, "GET", ap)[0])
                except Exception as exc:
                    burst_errors.append(f"w{wid}:{type(exc).__name__}:{exc}")

            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
                list(ex.map(_mixed_worker, range(12)))

            # Verify all 3 probers remained READY_VERIFIED despite concurrent e_route activity
            all_3_ready = all(rt.lines[n].snapshot()["ready_verified"] for n in ("cloudflared", "ssh_backup", "tailscale_funnel"))
            primaries_agree = (set(ov_primaries) == {"tailscale_funnel"}) and (set(pvl_primaries) == {"tailscale_funnel"})
            atk_all_403 = bool(attacker_statuses) and all(c == 403 for c in attacker_statuses)
            r4_ok = (len(burst_errors) == 0) and all_3_ready and primaries_agree and atk_all_403
            parallel_invariants["R4_concurrent_mixed_traffic_and_3_probers"] = {
                "passed": r4_ok,
                "burst_errors": burst_errors,
                "all_3_ready": all_3_ready,
                "ov_primaries": sorted(set(ov_primaries)),
                "pvl_primaries": sorted(set(pvl_primaries)),
                "attacker_all_403": atk_all_403,
            }
            if not r4_ok:
                parallel_faults.append(
                    {
                        "probe_id": "R4_CONCURRENT_MIXED_TRAFFIC",
                        "direction": "parallel_to_serial",
                        "coord1_ref": "S1+S2+S3",
                        "coord2_ref": "E2/F1+F2+F3+F5",
                        "detail": f"Mixed parallel workload failed: errs={burst_errors}, ov_p={ov_primaries}, pvl_p={pvl_primaries}, all3={all_3_ready}",
                        "anchor": "server.py::CoreRuntime.primary_verified_line",
                    }
                )

            # --- Parallel Race Probe R5: Concurrent identical notify_url_discovered bumps e_route ONCE (same as serial) ---
            ep5 = EpochVector()
            bus5 = HandshakeBus(epochs=ep5)
            pr5 = ActiveReadinessProber(
                line_name="cloudflared",
                tls_tier="provider_edge",
                epochs=ep5,
                bus=bus5,
                url_getter=lambda: "https://same-url.trycloudflare.com",
                running_getter=lambda: True,
            )
            e_before = ep5.snapshot()["e_route"]
            barrier5 = threading.Barrier(6)

            def _worker_url(_i: int) -> None:
                barrier5.wait(timeout=3.0)
                pr5.notify_url_discovered("https://same-url.trycloudflare.com")

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                list(ex.map(_worker_url, range(6)))

            e_delta = ep5.snapshot()["e_route"] - e_before
            r5_ok = e_delta == 1
            parallel_invariants["R5_concurrent_url_discovery_single_epoch_bump"] = {
                "passed": r5_ok,
                "e_route_delta": e_delta,
                "expected_delta": 1,
            }
            if not r5_ok:
                parallel_faults.append(
                    {
                        "probe_id": "R5_CONCURRENT_URL_EPOCH",
                        "direction": "parallel_to_serial",
                        "coord1_ref": "S2/Fork2",
                        "coord2_ref": "E2/F2+E4/ingress/readiness.py",
                        "detail": f"6 concurrent identical notify_url_discovered bumped e_route by {e_delta} (serial=1)",
                        "anchor": "ingress/readiness.py::ActiveReadinessProber.notify_url_discovered",
                    }
                )
        finally:
            cp.stop()
            rt.stop_all()

    return parallel_invariants, parallel_faults


def run_decoupled_parallel_runtime(
    *,
    watchdog_step_limit_ms: float = 12000.0,
    race_rounds: int = 3,
) -> dict[str, Any]:
    """Run P01-P13 CONCURRENTLY + Anti-First-Green multi-round shared-runtime stress (R1-R5 x N)."""
    t_all = time.monotonic()
    rounds = max(1, int(race_rounds))

    # 1. Execute ALL 13 coordinate probes CONCURRENTLY across a decoupled thread pool!
    specs = _build_probe_specs()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(_execute_probe_spec, s, watchdog_step_limit_ms=watchdog_step_limit_ms) for s in specs]
        par_outcomes = [f.result() for f in futs]
    par_probes = _serialize_outcomes(par_outcomes)
    par_probes_passed = all(o.passed for o in par_outcomes)

    # 2. Anti-First-Green Multi-Round Concurrency Stress: must pass EVERY round, never stop on 1 lucky shot!
    agg_invariants: dict[str, Any] = {}
    all_faults: list[dict[str, Any]] = []
    for r_idx in range(1, rounds + 1):
        r_inv, r_faults = _run_parallel_stress_round()
        for k, v in r_inv.items():
            rec = agg_invariants.setdefault(
                k,
                {"passed": True, "rounds_passed": 0, "rounds_total": rounds, "last_round": None},
            )
            if v.get("passed"):
                rec["rounds_passed"] += 1
            else:
                rec["passed"] = False
            rec["last_round"] = v
        for flt in r_faults:
            flt_copy = dict(flt)
            flt_copy["round"] = r_idx
            all_faults.append(flt_copy)

    return {
        "mode": "decoupled_parallel",
        "race_rounds": rounds,
        "passed": par_probes_passed and len(all_faults) == 0,
        "elapsed_ms": round((time.monotonic() - t_all) * 1000.0, 1),
        "probes": par_probes,
        "parallel_invariants": agg_invariants,
        "parallel_faults": all_faults,
    }


# ---------------------------------------------------------------------------
# Part C2: Tier 2 Live Public HTTPS + Sustained Dwell Watchdog (Anti-Early-Stop)
# ---------------------------------------------------------------------------


def _query_windows_process_mb(pid: int | None = None, name: str | None = None) -> dict[str, Any]:
    """Read-only Windows process liveness & Private RAM probe."""
    if os.name != "nt":
        return {"alive": False, "pid": pid, "priv_mb": None}
    try:
        if pid is not None:
            cmd = f"$p=Get-Process -Id {int(pid)} -ErrorAction SilentlyContinue; if($p){{ Write-Output \"$($p.Id),$([math]::Round($p.PrivateMemorySize64/1MB,1))\" }}"
        elif name:
            cmd = f"$p=Get-Process -Name '{name}' -ErrorAction SilentlyContinue | Select-Object -First 1; if($p){{ Write-Output \"$($p.Id),$([math]::Round($p.PrivateMemorySize64/1MB,1))\" }}"
        else:
            return {"alive": False, "pid": None, "priv_mb": None}
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = (proc.stdout or "").strip()
        if "," in out:
            pid_s, mb_s = out.split(",", 1)
            return {"alive": True, "pid": int(pid_s), "priv_mb": float(mb_s)}
    except Exception:
        pass
    return {"alive": False, "pid": pid, "priv_mb": None}


def run_live_public_tier2(*, dwell_samples: int = 3, dwell_interval_s: float = 3.0) -> dict[str, Any]:
    """Tier 2 real-world verification: LIVE public HTTPS tunnels + sustained multi-sample dwell watchdog.

    Explicitly prevents First-Green Early Stopping: requires `dwell_samples` consecutive
    live public HTTPS + process stability samples spaced `dwell_interval_s` apart.
    """
    t0 = time.monotonic()
    samples_n = max(2, int(dwell_samples))
    interval_s = max(1.0, float(dwell_interval_s))
    rt_path = Path(os.environ.get("LOCALAPPDATA") or "") / "GeminiPCCore" / "data" / "runtime.json"
    if not rt_path.is_file():
        return {
            "executed": True,
            "v5": V5.SUSP.value,
            "reason": "live_runtime_not_installed",
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
            "samples": [],
        }

    rt = json.loads(rt_path.read_text(encoding="utf-8"))
    port = int(rt.get("control_port") or rt.get("port") or 18095)
    daemon_pid = int(rt.get("pid") or 0)
    lo = _no_proxy_opener()

    try:
        with lo.open(urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Host": f"127.0.0.1:{port}"}), timeout=3) as r0:
            m = re.search(r"core_[A-Za-z0-9_\-]{16,}", r0.read().decode("utf-8", "replace"))
        if not m:
            return {"executed": True, "v5": V5.F.value, "reason": "session_token_missing_in_ui", "samples": []}
        tok = m.group(0)
    except Exception as exc:
        return {"executed": True, "v5": V5.SUSP.value, "reason": f"live_control_unreachable:{type(exc).__name__}", "samples": []}

    hdrs = {"Host": f"127.0.0.1:{port}", "X-Core-Token": tok}
    samples: list[dict[str, Any]] = []
    any_hard_fail = False
    ssh_failover_armed_all = True
    primary_seen_all = True
    tray_ram_ok_all = True
    daemon_stable_all = True

    for idx in range(samples_n):
        if idx > 0:
            time.sleep(interval_s)
        with lo.open(urllib.request.Request(f"http://127.0.0.1:{port}/api/overview", headers=hdrs), timeout=4) as r:
            ov = json.loads(r.read().decode("utf-8", "replace"))
        with lo.open(urllib.request.Request(f"http://127.0.0.1:{port}/api/prompt", headers=hdrs), timeout=4) as rp:
            pr = json.loads(rp.read().decode("utf-8", "replace"))

        d_proc = _query_windows_process_mb(pid=daemon_pid)
        t_proc = _query_windows_process_mb(name="GeminiPCCore_Tray")
        if not d_proc["alive"] or d_proc["pid"] != daemon_pid:
            daemon_stable_all = False
            any_hard_fail = True
        if not t_proc["alive"] or (t_proc["priv_mb"] is not None and t_proc["priv_mb"] > 35.0):
            tray_ram_ok_all = False
            any_hard_fail = True

        verified_eps = ov.get("verified_endpoints") or []
        if not verified_eps:
            primary_seen_all = False
        if not pr.get("ssh_failover_armed", True):
            ssh_failover_armed_all = False

        ep_checks: list[dict[str, Any]] = []
        for ep in verified_eps:
            u = ep["public_url"].rstrip("/")
            h_ok, _h_ms, h_reason = probe_public_health(u, expected_plane=ep["name"], timeout_s=8.0)
            h_code: Any = 200 if h_ok else h_reason
            adm_code: Any = None
            try:
                with urllib.request.urlopen(urllib.request.Request(u + "/api/overview"), timeout=8) as ra:
                    adm_code = ra.status
            except urllib.error.HTTPError as he:
                adm_code = he.code
            except Exception as exc:
                adm_code = f"ERR:{type(exc).__name__}"

            if h_code != 200 or adm_code != 403:
                any_hard_fail = True
            ep_checks.append({"name": ep["name"], "url": u, "health": h_code, "admin": adm_code})

        samples.append(
            {
                "sample_idx": idx + 1,
                "version": ov.get("version"),
                "active_engine": ov.get("station", {}).get("active_engine"),
                "has_local_upstream_bearer": pr.get("has_local_upstream_bearer"),
                "ssh_failover_armed": pr.get("ssh_failover_armed"),
                "ready_count": ov.get("fallback_summary", {}).get("ready_count", 0),
                "daemon": d_proc,
                "tray": t_proc,
                "public_endpoints": ep_checks,
            }
        )

    if any_hard_fail:
        v5 = V5.F
        reason = "live_public_or_process_dwell_failed"
    elif not primary_seen_all:
        v5 = V5.SUSP
        reason = "no_live_public_endpoint_verified"
    elif not ssh_failover_armed_all:
        v5 = V5.SUSP
        reason = "live_external_mode_ssh_backup_needs_ui_key_sync"
    else:
        v5 = V5.T
        reason = "live_public_sustained_dwell_verified"

    return {
        "executed": True,
        "v5": v5.value,
        "reason": reason,
        "dwell_samples": samples_n,
        "dwell_interval_s": interval_s,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "daemon_stable_all": daemon_stable_all,
        "tray_ram_ok_all": tray_ram_ok_all,
        "ssh_failover_armed_all": ssh_failover_armed_all,
        "samples": samples,
    }


# ---------------------------------------------------------------------------
# Part D: Anti-Early-Stop 3-Tier V5 Terminal Expectation Ledger & Report
# ---------------------------------------------------------------------------


def build_terminal_expectation_ledger(
    *,
    sandbox_passed: bool,
    serial_probes: dict[str, Any],
    coord_audit: dict[str, Any],
    live_tier2: dict[str, Any] | None,
) -> dict[str, Any]:
    """Map LIBRARY_PPT S1-S5 to explicit V5 verdicts (T / SUSP / F) across Reach Tiers 1-3.

    Prevents Premature Early Stopping: a Slide requiring Tier 2 (live public HTTPS) or
    Tier 3 (bare Windows without preinstalled Python) NEVER becomes V5.T from Tier 1 alone!
    """
    t2_v5 = V5(live_tier2["v5"]) if (live_tier2 and live_tier2.get("executed")) else V5.SUSP
    t2_ran = bool(live_tier2 and live_tier2.get("executed"))
    t2_samples = (live_tier2 or {}).get("samples") or []
    t2_all_public_200 = bool(t2_samples) and all(
        bool(s.get("public_endpoints")) and all(e["health"] == 200 and e["admin"] == 403 for e in s["public_endpoints"])
        for s in t2_samples
    )

    def _entry(slide_id: str, required_tier: str, reached_tier: str, verdict: V5, reason: str) -> dict[str, Any]:
        return {
            "slide_id": slide_id,
            "required_tier": required_tier,
            "reached_tier": reached_tier,
            "v5": verdict.value,
            "early_stop_blocked": verdict is V5.SUSP,
            "reason": reason,
        }

    s1_t1 = serial_probes.get("P10", {}).get("passed", False) and serial_probes.get("P01", {}).get("passed", False)
    if not s1_t1:
        s1 = _entry("S1", "Tier2_LivePublic", "Tier1_Sandbox", V5.F, "tier1_prompt_connect_failed")
    elif not t2_ran:
        s1 = _entry("S1", "Tier2_LivePublic", "Tier1_Sandbox", V5.SUSP, "tier2_live_public_not_executed_anti_early_stop")
    elif t2_all_public_200:
        s1 = _entry("S1", "Tier2_LivePublic", "Tier2_LivePublic", V5.T, "live_public_https_sustained_verified")
    else:
        s1 = _entry("S1", "Tier2_LivePublic", "Tier2_LivePublic", V5.F, "live_public_https_failed")

    s2_t1 = all(serial_probes.get(k, {}).get("passed", False) for k in ("P02", "P03", "P04", "P11", "P13"))
    if not s2_t1:
        s2 = _entry("S2", "Tier2_LivePublic", "Tier1_Sandbox", V5.F, "tier1_failover_or_ladder_failed")
    elif not t2_ran:
        s2 = _entry("S2", "Tier2_LivePublic", "Tier1_Sandbox", V5.SUSP, "tier2_live_public_not_executed_anti_early_stop")
    elif t2_v5 is V5.F:
        s2 = _entry("S2", "Tier2_LivePublic", "Tier2_LivePublic", V5.F, live_tier2.get("reason", "live_tier2_failed"))
    elif t2_v5 is V5.SUSP:
        s2 = _entry("S2", "Tier2_LivePublic", "Tier2_LivePublic", V5.SUSP, live_tier2.get("reason", "live_ssh_backup_unarmed"))
    else:
        s2 = _entry("S2", "Tier2_LivePublic", "Tier2_LivePublic", V5.T, "live_dual_channel_failover_armed_and_sustained")

    s3_t1 = all(serial_probes.get(k, {}).get("passed", False) for k in ("P05", "P08", "P09", "P12")) and coord_audit["passed"]
    if not s3_t1:
        s3 = _entry("S3", "Tier2_LivePublic", "Tier1_Sandbox", V5.F, "tier1_compliance_gate_failed")
    elif not t2_ran:
        s3 = _entry("S3", "Tier2_LivePublic", "Tier1_Sandbox", V5.SUSP, "tier2_live_403_check_not_executed")
    elif t2_all_public_200:
        s3 = _entry("S3", "Tier2_LivePublic", "Tier2_LivePublic", V5.T, "live_public_admin_403_and_zero_trust_verified")
    else:
        s3 = _entry("S3", "Tier2_LivePublic", "Tier2_LivePublic", V5.F, "live_public_admin_guard_failed")

    s4_ok = sandbox_passed and coord_audit["passed"] and serial_probes.get("P06", {}).get("passed", False)
    s4 = _entry(
        "S4",
        "Tier1_Sandbox",
        "Tier1_Sandbox",
        V5.T if s4_ok else V5.F,
        "zero_pip_ast_isolated_and_serial_parallel_linearizable" if s4_ok else "isolation_or_concurrency_failed",
    )

    # S5 requires Tier 3 (separate bare Windows PC without preinstalled Python).
    # Even when Tier 1 & Tier 2 pass on this dev machine, S5 HONESTLY stays V5.SUSP (NEVER fake-green)!
    s5_t1 = serial_probes.get("P01", {}).get("passed", False) and serial_probes.get("P10", {}).get("passed", False) and coord_audit["passed"]
    if not s5_t1:
        s5 = _entry("S5", "Tier3_BareWindows", "Tier1_Sandbox", V5.F, "tier1_shareability_or_dev_path_leak_failed")
    elif t2_ran and (not live_tier2.get("daemon_stable_all") or not live_tier2.get("tray_ram_ok_all")):
        s5 = _entry("S5", "Tier3_BareWindows", "Tier2_LivePublic", V5.F, "live_daemon_or_tray_dwell_failed")
    else:
        reached = "Tier2_LivePublic" if t2_ran else "Tier1_Sandbox"
        s5 = _entry(
            "S5",
            "Tier3_BareWindows",
            reached,
            V5.SUSP,
            "tier3_physical_bare_windows_no_python_bootstrap_not_yet_executed_anti_early_stop",
        )

    slides = [s1, s2, s3, s4, s5]
    agg_v5 = V5.NA
    for sl in slides:
        agg_v5 = and5(agg_v5, V5(sl["v5"]))

    early_stop_gaps = [
        {"slide_id": sl["slide_id"], "required_tier": sl["required_tier"], "reached_tier": sl["reached_tier"], "reason": sl["reason"]}
        for sl in slides
        if sl["v5"] == V5.SUSP.value
    ]
    return {
        "terminal_expectation_v5": agg_v5.value,
        "slides": slides,
        "early_stop_gaps": early_stop_gaps,
    }


def run_bidirectional_verification(
    *,
    write_report: bool = True,
    race_rounds: int = 3,
    include_live: bool = False,
    dwell_samples: int = 3,
    dwell_interval_s: float = 3.0,
) -> dict[str, Any]:
    """Run Coord Audit + Forward Serial + Multi-Round Decoupled Parallel + Optional Live Tier 2 + V5 Ledger."""
    t0 = time.monotonic()
    coord_audit = audit_dual_coordinates()
    serial_res = run_forward_serial_pipeline()
    parallel_res = run_decoupled_parallel_runtime(race_rounds=race_rounds)

    backprop_faults: list[dict[str, Any]] = []
    backprop_faults.extend(coord_audit["faults"])

    # 1. Forward Serial failures (non-short-circuit full collection)
    for pid, sp in serial_res["probes"].items():
        if not sp["passed"]:
            backprop_faults.append(
                {
                    "probe_id": pid,
                    "direction": "serial_forward",
                    "coord1_ref": sp["coord1_ref"],
                    "coord2_ref": sp["coord2_ref"],
                    "detail": "; ".join(sp["notes"]) or f"effect={sp['effect']}",
                    "serial_effect": sp["effect"],
                }
            )

    # 2. Bidirectional Serial <-> Parallel Effect Equivalence check
    equiv_mismatches: list[dict[str, Any]] = []
    for pid, sp in serial_res["probes"].items():
        pp = parallel_res["probes"].get(pid)
        if pp is None or sp["effect"] != pp["effect"]:
            mm = {
                "probe_id": pid,
                "direction": "serial_parallel_divergence",
                "coord1_ref": sp["coord1_ref"],
                "coord2_ref": sp["coord2_ref"],
                "serial_effect": sp["effect"],
                "parallel_effect": pp["effect"] if pp else None,
            }
            equiv_mismatches.append(mm)
            backprop_faults.append(mm)

    # 3. Parallel -> Serial linearizability failures
    backprop_faults.extend(parallel_res["parallel_faults"])

    # 4. Optional Tier 2 Live Public HTTPS + Sustained Dwell Watchdog
    live_tier2: dict[str, Any] | None = None
    if include_live:
        live_tier2 = run_live_public_tier2(dwell_samples=dwell_samples, dwell_interval_s=dwell_interval_s)
        if live_tier2.get("v5") == V5.F.value:
            backprop_faults.append(
                {
                    "probe_id": "TIER2_LIVE_DWELL",
                    "direction": "live_public_tier2",
                    "coord1_ref": "S1+S2+S3+S5",
                    "coord2_ref": "E2/F8+E4",
                    "detail": str(live_tier2.get("reason") or "live_tier2_failed"),
                }
            )

    sandbox_passed = (
        coord_audit["passed"]
        and serial_res["passed"]
        and parallel_res["passed"]
        and len(equiv_mismatches) == 0
    )
    ledger = build_terminal_expectation_ledger(
        sandbox_passed=sandbox_passed,
        serial_probes=serial_res["probes"],
        coord_audit=coord_audit,
        live_tier2=live_tier2,
    )
    live_not_failed = (live_tier2 is None) or (live_tier2.get("v5") != V5.F.value)
    overall_passed = sandbox_passed and live_not_failed

    report = {
        "schema": "dual-coord-bidirectional-verification/v2.0",
        "version": coord_audit["version"],
        "generated_at_epoch": int(time.time()),
        "overall_passed": overall_passed,
        "sandbox_bidir_v5": V5.T.value if sandbox_passed else V5.F.value,
        "live_public_tier2_v5": live_tier2["v5"] if live_tier2 else V5.SUSP.value,
        "terminal_expectation_v5": ledger["terminal_expectation_v5"],
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "summary": {
            "coord_audit_passed": coord_audit["passed"],
            "coord_faults_count": len(coord_audit["faults"]),
            "serial_passed_count": sum(1 for p in serial_res["probes"].values() if p["passed"]),
            "serial_total_count": len(serial_res["probes"]),
            "parallel_race_rounds": parallel_res["race_rounds"],
            "parallel_invariants_passed_count": sum(1 for p in parallel_res["parallel_invariants"].values() if p["passed"]),
            "parallel_invariants_total_count": len(parallel_res["parallel_invariants"]),
            "bidirectional_equivalence_mismatches": len(equiv_mismatches),
            "total_backprop_faults": len(backprop_faults),
            "early_stop_gaps_count": len(ledger["early_stop_gaps"]),
        },
        "terminal_expectation_ledger": ledger,
        "coord_audit": coord_audit,
        "forward_serial": serial_res,
        "decoupled_parallel": {
            "passed": parallel_res["passed"],
            "race_rounds": parallel_res["race_rounds"],
            "elapsed_ms": parallel_res["elapsed_ms"],
            "parallel_invariants": parallel_res["parallel_invariants"],
        },
        "live_public_tier2": live_tier2,
        "bidirectional_mismatches": equiv_mismatches,
        "backpropagation_faults": backprop_faults,
    }

    if write_report:
        out_p = REPO_ROOT / "library" / "verification_report.json"
        atomic_write_text(out_p, json.dumps(report, ensure_ascii=False, indent=2) + "\n")

    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Dual-Coordinate Serial-Parallel Bidirectional & Anti-Early-Stop Verifier")
    ap.add_argument("--include-live", action="store_true", help="Also run Tier 2 live public HTTPS sustained dwell watchdog")
    ap.add_argument("--race-rounds", type=int, default=3, help="Number of consecutive concurrency stress rounds (anti-first-green)")
    ap.add_argument("--dwell-samples", type=int, default=3, help="Number of sustained live public dwell samples")
    ap.add_argument("--dwell-interval-s", type=float, default=3.0, help="Seconds between sustained live dwell samples")
    ap.add_argument("--strict-terminal", action="store_true", help="Exit non-zero if terminal_expectation_v5 != T (even on SUSP)")
    args = ap.parse_args()

    rep = run_bidirectional_verification(
        write_report=True,
        race_rounds=args.race_rounds,
        include_live=args.include_live,
        dwell_samples=args.dwell_samples,
        dwell_interval_s=args.dwell_interval_s,
    )
    print(
        json.dumps(
            {
                "schema": rep["schema"],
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
    if args.strict_terminal:
        raise SystemExit(0 if rep["terminal_expectation_v5"] == V5.T.value else 1)
    raise SystemExit(0 if rep["overall_passed"] else 1)
