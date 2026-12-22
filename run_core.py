"""Single-source-of-truth CLI & standalone detached daemon launcher for Gemini PC Core (`M16`).

Decouples the core runtime from any Web UI:
- `serve [--no-ui]`: starts the loopback control plane daemon (100% backwards-compatible
  with legacy flag-only invocation `python run_core.py --port 18095 --data-dir ...`),
  writes `<data_dir>/core.lock`, `<data_dir>/runtime.json`, and
  `<data_dir>/state/cli_session.token` (inside `protected_dirs`, cleaned on exit).
- Standalone CLI subcommands (`status`, `connect`, `disconnect`, `probe`, `prompt`,
  `line`, `tuning`, `topology`) auto-discover the running daemon via `runtime.json`
  and authenticate over loopback with `X-Core-Token` (never query params, never echoed).
- `tuning` seamlessly falls back to offline `RuntimeTuningStore` when no daemon is active.
"""

from __future__ import annotations

import argparse
import ctypes
import http.client
import inspect
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config_redact import atomic_write_text, redact_object
from core.tuning import TUNING_SPEC_MAP, RuntimeTuningStore
from server import ControlPlaneServer, CoreRuntime

SUBCOMMANDS = frozenset(
    {
        "serve",
        "status",
        "connect",
        "disconnect",
        "probe",
        "prompt",
        "line",
        "tuning",
        "topology",
        "agent-log",
        "rotate-key",
        "browser-token",
        "open",
    }
)

_VALUE_FLAGS = frozenset({"--port", "--data-dir", "--upstream", "--start-line"})


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
        if not h:
            return False
        try:
            code = ctypes.c_uint32(0)
            ok = kernel32.GetExitCodeProcess(h, ctypes.byref(code))
            return bool(ok and code.value == STILL_ACTIVE)
        finally:
            kernel32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _write_core_lock(data_dir: Path, port: int) -> None:
    atomic_write_text(
        data_dir / "core.lock",
        json.dumps({"pid": os.getpid(), "port": int(port), "started_at": time.time()}, ensure_ascii=False) + "\n",
    )


def _is_core_daemon_pid(pid: int, port: int = 0) -> bool:
    """Confirm a live PID from `core.lock` genuinely belongs to Gemini PC Core (resists OS PID reuse)."""
    if port > 0 and _probe_control_plane_health(port, timeout=1.0):
        return True
    if os.name == "nt":
        try:
            create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}' -ErrorAction SilentlyContinue).CommandLine",
                ],
                capture_output=True,
                text=True,
                timeout=3,
                creationflags=create_no_window,
            )
            cmdline = (proc.stdout or "").strip().lower()
            return ("run_core.py" in cmdline) or ("gemini-pc-core" in cmdline)
        except Exception:
            return False
    try:
        proc_cmd = Path(f"/proc/{int(pid)}/cmdline")
        if proc_cmd.is_file():
            cmdline = proc_cmd.read_bytes().decode("utf-8", "replace").lower()
            return ("run_core.py" in cmdline) or ("gemini-pc-core" in cmdline)
    except Exception:
        pass
    return False


def _acquire_single_instance(data_dir: Path, port: int) -> tuple[bool, int | None]:
    """Ensure only one daemon owns `<data_dir>` (stale or reused-PID locks are verified and reclaimed)."""
    data_dir.mkdir(parents=True, exist_ok=True)
    lock_path = data_dir / "core.lock"
    if lock_path.is_file():
        try:
            old = json.loads(lock_path.read_text(encoding="utf-8-sig"))
            old_pid = int(old.get("pid") or 0)
            old_port = int(old.get("port") or 0)
            if (
                old_pid
                and old_pid != os.getpid()
                and _is_pid_alive(old_pid)
                and _is_core_daemon_pid(old_pid, old_port)
            ):
                return False, old_pid
        except Exception:
            pass
    _write_core_lock(data_dir, port)
    return True, None


def _write_runtime_json(data_dir: Path, port: int, upstream: str, *, ui_enabled: bool = True) -> None:
    atomic_write_text(
        data_dir / "runtime.json",
        json.dumps(
            {
                "pid": os.getpid(),
                "control_port": port,
                "control_url": f"http://127.0.0.1:{port}/",
                "health_url": f"http://127.0.0.1:{port}/health",
                "upstream_url": upstream,
                "ui_enabled": bool(ui_enabled),
                "app_dir": str(ROOT_DIR),
                "data_dir": str(data_dir),
                "started_at": time.time(),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
    )


def _cli_token_path(data_dir: Path) -> Path:
    return data_dir / "state" / "cli_session.token"


def _write_cli_session_token(data_dir: Path, port: int, session_token: str) -> None:
    """Atomically persist the loopback CLI session token inside `protected_dirs` (`<data_dir>/state/`)."""
    atomic_write_text(
        _cli_token_path(data_dir),
        json.dumps(
            {
                "pid": os.getpid(),
                "port": int(port),
                "token": str(session_token),
                "started_at": time.time(),
            },
            ensure_ascii=False,
        )
        + "\n",
    )


def _read_cli_session_token(data_dir: Path) -> str | None:
    p = _cli_token_path(data_dir)
    if not p.is_file():
        return None
    try:
        raw_txt = p.read_text(encoding="utf-8-sig").strip()
        if not raw_txt:
            return None
        if raw_txt.startswith("{"):
            obj = json.loads(raw_txt)
            tok = str(obj.get("token") or "").strip()
            return tok or None
        return raw_txt
    except Exception:
        return None


def _cleanup_stale_tmp_files(data_dir: Path) -> int:
    """Remove orphaned atomic-write `.tmp` files left in `<data_dir>/state/` after abrupt shutdowns."""
    removed = 0
    state_dir = data_dir / "state"
    if not state_dir.is_dir():
        return 0
    for p in state_dir.glob(".*.tmp"):
        try:
            if p.is_file():
                p.unlink()
                removed += 1
        except OSError:
            pass
    return removed


def _cleanup_runtime_files(data_dir: Path) -> None:
    for p in (data_dir / "runtime.json", data_dir / "core.lock", _cli_token_path(data_dir)):
        try:
            if p.is_file():
                raw = json.loads(p.read_text(encoding="utf-8-sig"))
                if int(raw.get("pid") or 0) == os.getpid():
                    p.unlink()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Daemon Auto-Discovery & Loopback API Client (Zero Proxy, Header Token Only)
# ---------------------------------------------------------------------------


def _candidate_runtime_paths(explicit_data_dir: str = "") -> list[Path]:
    cands: list[Path] = []
    if explicit_data_dir:
        cands.append(Path(explicit_data_dir).resolve() / "runtime.json")
        return cands
    cands.append(ROOT_DIR / "state" / "runtime.json")
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        cands.append(Path(local_app) / "GeminiPCCore" / "data" / "runtime.json")
    cands.append(ROOT_DIR / "runtime.json")
    seen: set[Path] = set()
    uniq: list[Path] = []
    for p in cands:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            uniq.append(p)
    return uniq


def _probe_control_plane_health(port: int, timeout: float = 1.5) -> bool:
    if port <= 0 or port > 65535:
        return False
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", "/health", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            return False
        data = json.loads(raw.decode("utf-8", "replace"))
        return isinstance(data, dict) and data.get("role") == "control_plane"
    except Exception:
        return False
    finally:
        conn.close()


def _discover_daemon(
    *,
    explicit_port: int | None = None,
    explicit_data_dir: str = "",
) -> tuple[int | None, Path | None, str | None]:
    """Locate an active loopback control plane `(port, data_dir, session_token)`."""
    cands = _candidate_runtime_paths(explicit_data_dir)
    for rt_path in cands:
        if not rt_path.is_file():
            continue
        try:
            meta = json.loads(rt_path.read_text(encoding="utf-8-sig"))
        except Exception:
            continue
        pid = int(meta.get("pid") or 0)
        port = int(meta.get("control_port") or 0)
        data_dir = Path(str(meta.get("data_dir") or rt_path.parent)).resolve()
        if explicit_port is not None and port != explicit_port:
            continue
        if pid and not _is_pid_alive(pid):
            continue
        if port and _probe_control_plane_health(port):
            tok = _read_cli_session_token(data_dir)
            return port, data_dir, tok

    # Fallback: explicit port specified without matching runtime.json
    if explicit_port is not None and _probe_control_plane_health(explicit_port):
        fallback_dir = Path(explicit_data_dir).resolve() if explicit_data_dir else (ROOT_DIR / "state")
        tok = _read_cli_session_token(fallback_dir)
        if not tok and not explicit_data_dir:
            for rt_path in cands:
                tok = _read_cli_session_token(rt_path.parent)
                if tok:
                    fallback_dir = rt_path.parent
                    break
        return explicit_port, fallback_dir, tok

    return None, None, None


def _api_request(
    port: int,
    token: str | None,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    """Send an authenticated loopback HTTP request using `X-Core-Token` header (never query params)."""
    headers: dict[str, str] = {
        "Host": f"127.0.0.1:{port}",
        "Accept": "application/json",
    }
    if token:
        headers["X-Core-Token"] = token
    body: bytes | None = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body))
    elif method.upper() in ("POST", "PATCH", "PUT"):
        body = b"{}"
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = "2"

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method.upper(), path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        try:
            parsed = json.loads(raw.decode("utf-8", "replace")) if raw else {}
        except Exception:
            parsed = {"ok": False, "error": "non_json_response", "status": resp.status}
        if not isinstance(parsed, dict):
            parsed = {"ok": resp.status < 400, "data": parsed}
        return resp.status, parsed
    finally:
        conn.close()


def _parse_scalar_value(raw: str, *, expected_type: str | None = None) -> Any:
    s = raw.strip()
    if expected_type == "str":
        return raw
    if expected_type == "bool":
        low_b = s.lower()
        if low_b == "true":
            return True
        if low_b == "false":
            return False
        raise ValueError(f"invalid_bool:{raw}")
    if expected_type == "int":
        if s.lower() in ("true", "false"):
            raise ValueError(f"invalid_int_bool:{raw}")
        return int(s)
    if expected_type == "float":
        if s.lower() in ("true", "false"):
            raise ValueError(f"invalid_float_bool:{raw}")
        return float(s)
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none"):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    try:
        return float(s)
    except ValueError:
        return raw


def _parse_kv_pairs(pairs: list[str], *, use_tuning_schema: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in pairs:
        if "=" not in item:
            raise ValueError(f"expected_key_equals_value:{item}")
        k, v = item.split("=", 1)
        key = k.strip()
        if not key:
            raise ValueError(f"empty_key_in_pair:{item}")
        exp_type = TUNING_SPEC_MAP[key].type if (use_tuning_schema and key in TUNING_SPEC_MAP) else None
        out[key] = _parse_scalar_value(v, expected_type=exp_type)
    return out


def _print_json(data: Any) -> None:
    print(json.dumps(redact_object(data), ensure_ascii=False, indent=2), flush=True)


def _require_daemon(args: argparse.Namespace) -> tuple[int, Path, str] | None:
    port, data_dir, token = _discover_daemon(
        explicit_port=getattr(args, "port", None),
        explicit_data_dir=getattr(args, "data_dir", ""),
    )
    if port is None or data_dir is None:
        err = {"ok": False, "error": "daemon_not_running", "hint": "Start the daemon with: python run_core.py serve"}
        if getattr(args, "json", False):
            _print_json(err)
        else:
            print("Error: Gemini PC Core daemon is not running. Start it with: python run_core.py serve", file=sys.stderr)
        return None
    if not token:
        err = {
            "ok": False,
            "error": "cli_session_token_missing",
            "data_dir": str(data_dir),
            "hint": "Restart the daemon so <data_dir>/state/cli_session.token is generated.",
        }
        if getattr(args, "json", False):
            _print_json(err)
        else:
            print(f"Error: CLI session token not found under {data_dir} (state/cli_session.token).", file=sys.stderr)
        return None
    return port, data_dir, token


# ---------------------------------------------------------------------------
# Subcommand Implementations
# ---------------------------------------------------------------------------


def _cmd_serve(args: argparse.Namespace) -> int:
    data_dir = Path(args.data_dir).resolve() if args.data_dir else (ROOT_DIR / "state")
    acquired, existing_pid = _acquire_single_instance(data_dir, args.port)
    if not acquired:
        if args.print_status_json:
            print(json.dumps({"ok": False, "error": "already_running", "existing_pid": existing_pid}), flush=True)
        return 0

    _cleanup_stale_tmp_files(data_dir)
    rt = CoreRuntime(
        state_dir=data_dir,
        control_port=args.port,
        upstream_url=args.upstream,
    )
    reg_ok, reg_reason, _ = rt.register_station_auto()
    serve_ui = not bool(getattr(args, "no_ui", False))
    srv_kwargs: dict[str, Any] = {"bind_port": args.port}
    if "serve_ui" in inspect.signature(ControlPlaneServer.__init__).parameters:
        srv_kwargs["serve_ui"] = serve_ui
    srv = ControlPlaneServer(rt, **srv_kwargs)
    bound_port = srv.start()
    _write_core_lock(data_dir, bound_port)
    _write_runtime_json(data_dir, bound_port, args.upstream, ui_enabled=serve_ui)
    _write_cli_session_token(data_dir, bound_port, rt.session_token)

    line_err = ""
    start_mode = (args.start_line or "").strip().lower()
    if start_mode == "fallback":
        # Non-blocking background cascade starter so /health 200 responds immediately while primary + hot standby boot!
        threading.Thread(
            target=rt.start_fallback_cascade,
            kwargs={"include_ssh_auto_pin": True},
            name="core-fallback-autostart",
            daemon=True,
        ).start()
    elif start_mode and start_mode != "none":
        slot = rt.lines.get(args.start_line)
        if slot is not None:
            try:
                slot.start()
            except Exception as exc:
                line_err = str(exc)

    if args.print_status_json:
        print(
            json.dumps(
                {
                    "control_url": f"http://127.0.0.1:{bound_port}/",
                    "pid": os.getpid(),
                    "data_dir": str(data_dir),
                    "ui_enabled": serve_ui,
                    "station_registered": reg_ok,
                    "station_reason": reg_reason,
                    "start_line": args.start_line,
                    "line_error": line_err,
                },
                ensure_ascii=False,
            ),
            flush=True,
        )

    if args.open_browser and serve_ui:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{bound_port}/health", timeout=3) as r:
                if r.status == 200:
                    tkt = srv._mint_panel_ticket()
                    webbrowser.open(f"http://127.0.0.1:{bound_port}/#ticket={tkt}")
        except Exception:
            pass

    stop_flag = False

    def _sig(_signum, _frame):
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    try:
        while not stop_flag:
            time.sleep(0.5)
    finally:
        rt.stop_all()
        srv.stop()
        _cleanup_runtime_files(data_dir)
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, data_dir, token = found
    status_code, data = _api_request(port, token, "GET", "/api/overview")
    if args.json:
        _print_json(data)
        return 0 if status_code == 200 else 1
    if status_code != 200:
        print(f"Error (HTTP {status_code}): {data.get('error', data)}", file=sys.stderr)
        return 1

    fb = data.get("fallback_summary") or {}
    pf = data.get("prompt_freshness") or {}
    st = data.get("station") if isinstance(data.get("station"), dict) else {}
    active_engine = st.get("active_engine") or data.get("active_engine") or "-"
    station_mode = st.get("station_mode") or data.get("station_mode") or "-"
    print(f"Gemini PC Core v{data.get('version', '?')} (http://127.0.0.1:{port}/)")
    print(f"  Data dir       : {data_dir}")
    print(f"  UI enabled     : {data.get('ui_enabled', True)}")
    print(f"  Station engine : {active_engine} (mode={station_mode})")
    print(
        f"  Public ingress : loopback_only={data.get('loopback_only', True)} | "
        f"ready={fb.get('ready_count', 0)}/{len(data.get('lines') or [])} | "
        f"running={fb.get('running_count', 0)}"
    )
    if fb.get("primary_line"):
        print(f"  Primary line   : {fb.get('primary_line')} -> {fb.get('primary_url', '-')}")
    if pf:
        print(
            f"  Prompt fresh   : sig={pf.get('endpoints_signature', '-')} | "
            f"settling={pf.get('settling', False)} | "
            f"inband_delivered={pf.get('latest_inband_delivered', False)}"
        )
    ap = data.get("agent_presence") or {}
    if isinstance(ap, dict) and ap:
        last_agent = ap.get("last_agent_identity") or ap.get("last_client_name") or "-"
        log_count = int(ap.get("log_count") or 0)
        sr = ap.get("last_self_reported")
        sr_tag = ""
        if last_agent != "-" and sr is not None:
            sr_tag = " [self-reported]" if sr else " [unnamed]"
        print(
            f"  Agent presence : active={bool(ap.get('active', False))} | "
            f"last_agent={last_agent}{sr_tag} | log_count={log_count}"
        )
    for ln in data.get("lines") or []:
        st = ln.get("health_state", "-")
        url = ln.get("public_url") or "-"
        print(f"  - {ln.get('name', '?'):<18} state={st:<19} url={url}")
    return 0


def _cmd_connect(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    payload = {"include_ssh_auto_pin": not bool(args.no_ssh_pin)}
    status_code, data = _api_request(port, token, "POST", "/api/ingress/fallback-start", payload, timeout=30.0)
    if args.json:
        _print_json(data)
        return 0 if status_code == 200 else 1
    if status_code != 200:
        print(f"Error (HTTP {status_code}): {data.get('error', data)}", file=sys.stderr)
        return 1
    results = data.get("results") or {}
    if results.get("mode") == "direct_registered":
        print(f"Connected (direct registered route: {results.get('selected_line', '-')}):")
    else:
        print("Connected (no-signup fallback started):")
    for k, v in results.items():
        if k in ("mode", "selected_line"):
            continue
        print(f"  - {k}: {v}")
    return 0


def _cmd_disconnect(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    status_code, data = _api_request(port, token, "POST", "/api/ingress/disconnect-all", {})
    if args.json:
        _print_json(data)
        return 0 if status_code == 200 else 1
    if status_code != 200:
        print(f"Error (HTTP {status_code}): {data.get('error', data)}", file=sys.stderr)
        return 1
    print("Disconnected all public ingress channels (returned to loopback_only standby).")
    for k, v in (data.get("stopped") or {}).items():
        print(f"  - {k}: {v}")
    return 0


def _cmd_probe(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    status_code, data = _api_request(port, token, "POST", "/api/ingress/probe-all", {}, timeout=30.0)
    if args.json:
        _print_json(data)
        return 0 if status_code == 200 else 1
    if status_code != 200:
        print(f"Error (HTTP {status_code}): {data.get('error', data)}", file=sys.stderr)
        return 1
    print("Active readiness probe completed:")
    for k, v in (data.get("probed") or {}).items():
        if isinstance(v, dict):
            print(f"  - {k}: ready={v.get('ready_verified')} state={v.get('health_state')} url={v.get('public_url') or '-'}")
        else:
            print(f"  - {k}: {v}")
    return 0


def _cmd_prompt(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    q = f"?lang={urllib.parse.quote(args.lang)}" if args.lang else ""
    status_code, data = _api_request(port, token, "GET", f"/api/prompt{q}")
    safe_data = redact_object(data)
    if args.json:
        print(json.dumps(safe_data, ensure_ascii=False, indent=2), flush=True)
        return 0 if status_code == 200 else 1
    if status_code != 200:
        print(f"Error (HTTP {status_code}): {safe_data.get('error', safe_data)}", file=sys.stderr)
        return 1
    prompt_txt = str(safe_data.get("prompt") or "")
    if prompt_txt:
        print(prompt_txt)
    else:
        print(json.dumps(safe_data, ensure_ascii=False, indent=2))
    return 0


def _cmd_line(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    action = args.action
    line_name = args.line_name.strip()
    payload: dict[str, Any] = {}
    if action == "configure":
        raw_pairs = list(args.set or []) + list(args.extra_kv or [])
        if not raw_pairs:
            err = {"ok": False, "error": "configure_requires_at_least_one_set_pair"}
            if args.json:
                _print_json(err)
            else:
                print("Error: `line configure` requires at least one `--set key=value` pair.", file=sys.stderr)
            return 2
        try:
            payload = _parse_kv_pairs(raw_pairs, use_tuning_schema=False)
        except ValueError as exc:
            err = {"ok": False, "error": str(exc)}
            if args.json:
                _print_json(err)
            else:
                print(f"Error: {exc}", file=sys.stderr)
            return 2

    safe_line = urllib.parse.quote(line_name, safe="")
    status_code, data = _api_request(port, token, "POST", f"/api/lines/{safe_line}/{action}", payload, timeout=30.0)
    if args.json:
        _print_json(data)
        return 0 if status_code == 200 else 1
    if status_code != 200:
        print(f"Error (HTTP {status_code}): {data.get('error', data)}", file=sys.stderr)
        return 1
    ln = data.get("line") if isinstance(data.get("line"), dict) else data
    print(f"Line `{line_name}` {action}: ok (state={ln.get('health_state', '-')}, url={ln.get('public_url') or '-'})")
    return 0


def _cmd_tuning(args: argparse.Namespace) -> int:
    action = args.action
    items = list(args.items or [])

    port, discovered_dir, token = _discover_daemon(
        explicit_port=args.port,
        explicit_data_dir=args.data_dir,
    )
    online = bool(port and token)

    if online and port is not None:
        if action == "get":
            status_code, data = _api_request(port, token, "GET", "/api/tuning")
            if status_code == 200 and items:
                vals = data.get("values") or {}
                unknown = [k for k in items if k not in vals]
                if unknown:
                    err = {"ok": False, "error": f"unknown_tuning_key:{unknown[0]}"}
                    if args.json:
                        _print_json(err)
                    else:
                        print(f"Error: unknown tuning key `{unknown[0]}`", file=sys.stderr)
                    return 2
                data = {
                    "ok": True,
                    "mode": "online",
                    "revision": data.get("revision"),
                    "values": {k: vals[k] for k in items},
                }
            elif status_code == 200:
                data["mode"] = "online"
        elif action == "set":
            if not items:
                err = {"ok": False, "error": "tuning_set_requires_key_equals_value"}
                if args.json:
                    _print_json(err)
                else:
                    print("Error: `tuning set` requires one or more `key=value` arguments.", file=sys.stderr)
                return 2
            try:
                patch = _parse_kv_pairs(items, use_tuning_schema=True)
            except ValueError as exc:
                err = {"ok": False, "error": str(exc)}
                if args.json:
                    _print_json(err)
                else:
                    print(f"Error: {exc}", file=sys.stderr)
                return 2
            status_code, data = _api_request(port, token, "PATCH", "/api/tuning", {"values": patch})
            if status_code == 200:
                data["mode"] = "online"
        elif action == "reset":
            body: dict[str, Any] = {"keys": items} if items else {}
            status_code, data = _api_request(port, token, "POST", "/api/tuning/reset", body)
            if status_code == 200:
                data["mode"] = "online"
        else:  # reload
            status_code, data = _api_request(port, token, "POST", "/api/tuning/reload", {})
            if status_code == 200:
                data["mode"] = "online"

        if args.json:
            _print_json(data)
            return 0 if status_code == 200 else 1
        if status_code != 200:
            print(f"Error (HTTP {status_code}): {data.get('error', data)}", file=sys.stderr)
            return 1
        _print_tuning_human(action, data, mode="online")
        return 0

    # Offline fallback: directly operate on RuntimeTuningStore with identical validation & atomic persistence
    offline_dir = Path(args.data_dir).resolve() if args.data_dir else (discovered_dir or (ROOT_DIR / "state"))
    store = RuntimeTuningStore(state_dir=offline_dir)
    try:
        if action == "get":
            snap = store.snapshot()
            if items:
                vals = snap["values"]
                unknown = [k for k in items if k not in vals]
                if unknown:
                    raise ValueError(f"unknown_tuning_key:{unknown[0]}")
                data = {"ok": True, "mode": "offline", "revision": snap["revision"], "path": snap["path"], "values": {k: vals[k] for k in items}}
            else:
                data = {**snap, "mode": "offline"}
        elif action == "set":
            if not items:
                raise ValueError("tuning_set_requires_key_equals_value")
            patch = _parse_kv_pairs(items, use_tuning_schema=True)
            data = {**store.update(patch), "mode": "offline"}
        elif action == "reset":
            data = {**store.reset(keys=items or None), "mode": "offline"}
        else:  # reload
            data = {**store.reload_if_changed(force=True), "mode": "offline"}
    except ValueError as exc:
        err = {"ok": False, "mode": "offline", "error": str(exc)}
        if args.json:
            _print_json(err)
        else:
            print(f"Error (offline): {exc}", file=sys.stderr)
        return 1

    if args.json:
        _print_json(data)
        return 0
    _print_tuning_human(action, data, mode="offline")
    return 0


def _print_tuning_human(action: str, data: dict[str, Any], *, mode: str) -> None:
    snap = data.get("snapshot") if isinstance(data.get("snapshot"), dict) else data
    rev = snap.get("revision", "-")
    path = snap.get("path", "-")
    overrides = snap.get("overrides") or {}
    values = snap.get("values") or {}
    print(f"Runtime Tuning [{mode}] action={action} revision={rev}")
    print(f"  File      : {path}")
    if "changed" in data:
        print(f"  Changed   : {', '.join(data.get('changed') or []) or '(none)'}")
    if snap.get("last_reload_error"):
        print(f"  Warning   : {snap['last_reload_error']}")
    if action == "get":
        for k, v in sorted(values.items()):
            mark = " *" if k in overrides else ""
            print(f"  {k:<40} = {v}{mark}")
    else:
        print(f"  Overrides : {len(overrides)} active")


def _cmd_topology(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    status_code, data = _api_request(port, token, "GET", "/api/topology")
    if args.json:
        _print_json(data)
        return 0 if status_code == 200 else 1
    if status_code != 200:
        print(f"Error (HTTP {status_code}): {data.get('error', data)}", file=sys.stderr)
        return 1
    nodes = data.get("nodes") or []
    edges = data.get("edges") or []
    print(f"ApiHub Topology v{data.get('hub_version') or data.get('version', '?')} ({len(nodes)} nodes, {len(edges)} directed edges)")
    print("[Nodes]")
    for n in nodes:
        calls = n.get("call_counts") or {}
        total_calls = sum(int(v) for v in calls.values()) if isinstance(calls, dict) else 0
        print(
            f"  - {n.get('module_id', '?'):<4} {n.get('node_id', '?'):<22} "
            f"kind={n.get('kind', '-'):<14} calls={total_calls}"
        )
    print("[Directed Edges]")
    for e in edges:
        print(
            f"  - {e.get('source', '?')} -> {e.get('target', '?')} "
            f"[{e.get('contract', '-')} | {e.get('relation', '-')} | {e.get('trust_direction', '-')}]"
        )
    return 0


def _agent_log_path(data_dir: Path) -> Path:
    return data_dir / "state" / "agent_access_log.json"


def _resolve_offline_agent_log_dir(explicit_data_dir: str, discovered_dir: Path | None) -> Path:
    if explicit_data_dir:
        return Path(explicit_data_dir).resolve()
    if discovered_dir is not None:
        return discovered_dir
    default_dir = ROOT_DIR / "state"
    if _agent_log_path(default_dir).is_file():
        return default_dir
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        installed_dir = Path(local_app) / "GeminiPCCore" / "data"
        if _agent_log_path(installed_dir).is_file():
            return installed_dir
    return default_dir


def _read_offline_agent_log_entries(log_path: Path) -> list[dict[str, Any]]:
    if not log_path.is_file():
        return []
    try:
        raw = json.loads(log_path.read_text(encoding="utf-8-sig"))
    except Exception:
        return []
    if isinstance(raw, dict):
        items = raw.get("entries")
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    if not isinstance(items, list):
        return []
    entries = [x for x in items if isinstance(x, dict)]
    entries.sort(
        key=lambda e: (float(e.get("timestamp") or 0.0), int(e.get("entry_seq") or 0)),
        reverse=True,
    )
    return entries[:300]


def _print_agent_log_human(data: dict[str, Any], *, mode: str, cleared: bool) -> None:
    if cleared:
        print(f"Agent Access Log [{mode}] cleared={int(data.get('cleared') or 0)}")
        return
    entries = data.get("entries") or []
    count = int(data.get("count") if data.get("count") is not None else len(entries))
    active = bool(data.get("active", False))
    last_id = str(data.get("last_agent_identity") or "").strip() or "-"
    print(f"Agent Access Log [{mode}] count={count} active={active} last_agent={last_id}")
    if not entries:
        print("  (no agent access records)")
        return
    for e in entries:
        seq = e.get("entry_seq", "-")
        ts = e.get("iso_time") or "-"
        ident = str(e.get("agent_identity") or "").strip() or "Unnamed Agent"
        tag = "self-reported" if e.get("self_reported") else "unnamed"
        plane = e.get("plane") or "-"
        rpc = str(e.get("rpc_method") or "").strip()
        tool = str(e.get("tool_name") or "").strip()
        path = str(e.get("path") or "").strip()
        summary = str(e.get("action_summary") or "").strip()
        action = f"{rpc}:{tool}" if (rpc and tool) else (rpc or path or "-")
        if summary:
            action = f"{action} -> {summary}"
        print(f"  #{seq:<4} [{ts}] {ident} ({tag}) | plane={plane} | {action}")


def _cmd_rotate_key(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    status_code, data = _api_request(port, token, "POST", "/api/station/rotate-builtin-key", {})
    safe = redact_object(data)
    if args.json:
        _print_json(safe)
        return 0 if status_code == 200 else 1
    if status_code != 200:
        print(f"Error (HTTP {status_code}): {safe.get('error', safe)}", file=sys.stderr)
        return 1
    print("Built-in local access key rotated. Previous invitations are now invalid.")
    return 0


def _cmd_open(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    status_code, data = _api_request(port, token, "POST", "/api/panel/bootstrap-ticket", {})
    if status_code != 200 or not data.get("ticket"):
        err = redact_object(data)
        if args.json:
            _print_json(err)
        else:
            print(f"Error (HTTP {status_code}): {err.get('error', err)}", file=sys.stderr)
        return 1
    tkt = str(data["ticket"])
    url = f"http://127.0.0.1:{port}/#ticket={tkt}"
    webbrowser.open(url)
    if args.json:
        _print_json({"ok": True, "control_url": f"http://127.0.0.1:{port}/", "opened": True})
    else:
        print(f"Opened local control panel at http://127.0.0.1:{port}/ (single-use ticket issued).")
    return 0


def _cmd_agent_log(args: argparse.Namespace) -> int:
    port, discovered_dir, token = _discover_daemon(
        explicit_port=args.port,
        explicit_data_dir=args.data_dir,
    )
    clear_flag = bool(getattr(args, "clear", False))

    if port is not None and token:
        if clear_flag:
            status_code, data = _api_request(port, token, "POST", "/api/agent-log/clear", {})
        else:
            status_code, data = _api_request(port, token, "GET", "/api/agent-log")
        if status_code == 200:
            data["mode"] = "online"
        if args.json:
            _print_json(data)
            return 0 if status_code == 200 else 1
        if status_code != 200:
            print(f"Error (HTTP {status_code}): {data.get('error', data)}", file=sys.stderr)
            return 1
        _print_agent_log_human(data, mode="online", cleared=clear_flag)
        return 0

    # Offline fallback: directly read/clear <data_dir>/state/agent_access_log.json
    offline_dir = _resolve_offline_agent_log_dir(args.data_dir, discovered_dir)
    log_path = _agent_log_path(offline_dir)
    entries = _read_offline_agent_log_entries(log_path)
    if clear_flag:
        cleared_n = len(entries)
        if log_path.is_file() or cleared_n > 0:
            atomic_write_text(
                log_path,
                json.dumps({"entries": [], "updated_at": time.time()}, ensure_ascii=False, indent=2) + "\n",
            )
        data = {"ok": True, "mode": "offline", "cleared": cleared_n, "path": str(log_path)}
    else:
        last_id = str(entries[0].get("agent_identity") or "") if entries else ""
        data = {
            "ok": True,
            "mode": "offline",
            "count": len(entries),
            "active": False,
            "last_agent_identity": last_id,
            "entries": entries,
            "path": str(log_path),
        }

    if args.json:
        _print_json(data)
        return 0
    _print_agent_log_human(data, mode="offline", cleared=clear_flag)
    return 0


# ---------------------------------------------------------------------------
# Argument Parser & Backwards-Compatible Routing
# ---------------------------------------------------------------------------


def _add_client_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--port", type=int, default=None, help="Override loopback control plane port")
    p.add_argument("--data-dir", default="", help="Override runtime data directory (for runtime.json & cli_session.token)")
    p.add_argument("--json", action="store_true", help="Output sanitized machine-readable JSON")


def _add_serve_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--port", type=int, default=18095, help="Loopback control plane port (default 18095)")
    parser.add_argument("--data-dir", default="", help="Persistent runtime state directory (default <root>/state)")
    parser.add_argument("--upstream", default="http://127.0.0.1:18765", help="Local Gemini PC Control upstream URL")
    parser.add_argument("--start-line", default="none", help="Auto-start ingress line (default none: wait for explicit Connect; optional fallback|cloudflared|ssh_backup|ngrok|custom_domain)")
    parser.add_argument("--no-ui", action="store_true", help="Headless API-only mode (disable HTML/JS Web UI serving)")
    parser.add_argument("--open-browser", action="store_true", help="Open loopback control console once healthy (ignored with --no-ui)")
    parser.add_argument("--print-status-json", action="store_true", help="Print sanitized startup status JSON to stdout")


def _cmd_browser_token(args: argparse.Namespace) -> int:
    found = _require_daemon(args)
    if found is None:
        return 1
    port, _, token = found
    if args.rotate:
        sc, data = _api_request(port, token, "POST", "/api/browser/extension/rotate-token", {})
    else:
        sc, data = _api_request(port, token, "GET", "/api/browser/extension")
    if args.json:
        _print_json(data)
        return 0 if sc == 200 else 1
    if sc != 200:
        print(f"Error (HTTP {sc}): {data.get('error', data)}", file=sys.stderr)
        return 1
    print(f"Browser Extension Bridge (127.0.0.1:{data.get('ws_port', 18098)})")
    if data.get("extension_dir"):
        print(f"  Extension Dir : {data['extension_dir']}")
    print(f"  Connected     : {data.get('connected', False)}")
    print(f"  Pairing Token : {data.get('pairing_token', '')}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gemini-pc-core",
        description=(
            "Gemini PC Core — Headless-first CLI & standalone detached daemon "
            "(100% decoupled from the optional Web UI)."
        ),
        epilog=(
            "Backwards compatibility: invoking without a subcommand (e.g. `python run_core.py --port 18095`) "
            "automatically routes to `serve`."
        ),
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    # 1. serve
    p_serve = sub.add_parser("serve", help="Run the loopback control plane daemon (default if no subcommand given)")
    _add_serve_args(p_serve)
    p_serve.set_defaults(func=_cmd_serve)

    # 2. status
    p_status = sub.add_parser("status", help="Show sanitized runtime overview (GET /api/overview)")
    _add_client_common_args(p_status)
    p_status.set_defaults(func=_cmd_status)

    # 3. connect
    p_connect = sub.add_parser("connect", help="Start public ingress fallback cascade (POST /api/ingress/fallback-start)")
    _add_client_common_args(p_connect)
    p_connect.add_argument("--no-ssh-pin", action="store_true", help="Skip automatic non-destructive SSH host-key pinning")
    p_connect.set_defaults(func=_cmd_connect)

    # 4. disconnect
    p_disc = sub.add_parser("disconnect", help="Physically stop all public ingress tunnels & proxies (POST /api/ingress/disconnect-all)")
    _add_client_common_args(p_disc)
    p_disc.set_defaults(func=_cmd_disconnect)

    # 5. probe
    p_probe = sub.add_parser("probe", help="Actively probe all running public ingress endpoints (POST /api/ingress/probe-all)")
    _add_client_common_args(p_probe)
    p_probe.set_defaults(func=_cmd_probe)

    # 6. prompt
    p_prompt = sub.add_parser("prompt", help="Fetch sanitized Gemini sandbox prompt template (GET /api/prompt; zero builtin secrets)")
    _add_client_common_args(p_prompt)
    p_prompt.add_argument("--lang", choices=["zh", "en"], default=None, help="Prompt language (zh|en)")
    p_prompt.set_defaults(func=_cmd_prompt)

    # 7. line
    p_line = sub.add_parser("line", help="Control an individual ingress line (start|stop|probe|configure)")
    p_line.add_argument("action", choices=["start", "stop", "probe", "configure"], help="Line action")
    p_line.add_argument("line_name", help="Ingress line name (e.g. cloudflared, ssh_backup, tailscale_funnel, ngrok, custom_domain)")
    p_line.add_argument("--set", action="append", default=[], metavar="KEY=VALUE", help="Config key=value pair for `configure` (repeatable)")
    p_line.add_argument("extra_kv", nargs="*", help="Optional positional key=value pairs for `configure`")
    _add_client_common_args(p_line)
    p_line.set_defaults(func=_cmd_line)

    # 8. tuning
    p_tuning = sub.add_parser("tuning", help="Inspect or hot-modify runtime tuning parameters (online API or offline fallback)")
    p_tuning.add_argument("action", choices=["get", "set", "reset", "reload"], help="Tuning action")
    p_tuning.add_argument("items", nargs="*", help="Optional keys (get/reset) or key=value pairs (set)")
    _add_client_common_args(p_tuning)
    p_tuning.set_defaults(func=_cmd_tuning)

    # 9. topology
    p_topo = sub.add_parser("topology", help="Inspect ApiHub module nodes and directed relation edges (GET /api/topology)")
    _add_client_common_args(p_topo)
    p_topo.set_defaults(func=_cmd_topology)

    # 10. agent-log
    p_alog = sub.add_parser("agent-log", help="View or clear persisted remote Agent access log (online API or offline fallback)")
    p_alog.add_argument("--clear", action="store_true", help="Clear all persisted remote Agent access log entries")
    _add_client_common_args(p_alog)
    p_alog.set_defaults(func=_cmd_agent_log)

    # 11. rotate-key
    p_rot = sub.add_parser("rotate-key", help="Rotate the built-in local access key immediately (POST /api/station/rotate-builtin-key)")
    _add_client_common_args(p_rot)
    p_rot.set_defaults(func=_cmd_rotate_key)

    # 11b. browser-token
    p_btok = sub.add_parser(
        "browser-token",
        help="Show or rotate the local Gold MV3 browser extension pairing token (GET/POST /api/browser/extension)",
    )
    p_btok.add_argument("--rotate", action="store_true", help="Rotate the local browser extension pairing token")
    _add_client_common_args(p_btok)
    p_btok.set_defaults(func=_cmd_browser_token)

    # 12. open
    p_open = sub.add_parser("open", help="Open the local Web UI with a single-use authentication ticket")
    _add_client_common_args(p_open)
    p_open.set_defaults(func=_cmd_open)

    return parser


def _normalize_argv(raw_argv: list[str]) -> list[str]:
    """Preserve 100% backwards compatibility when invoked without an explicit subcommand."""
    if not raw_argv:
        return ["serve"]
    if raw_argv[0] in ("-h", "--help"):
        return raw_argv
    if raw_argv[0] in SUBCOMMANDS:
        return raw_argv

    # Scan past leading flags to see if a known subcommand appears after global-style flags
    i = 0
    leading: list[str] = []
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok in _VALUE_FLAGS:
            leading.append(tok)
            if i + 1 < len(raw_argv):
                leading.append(raw_argv[i + 1])
                i += 2
            else:
                i += 1
            continue
        if any(tok.startswith(f + "=") for f in _VALUE_FLAGS) or tok.startswith("-"):
            leading.append(tok)
            i += 1
            continue
        if tok in SUBCOMMANDS:
            # Move leading flags after subcommand so argparse subparser accepts them cleanly
            return [tok] + leading + raw_argv[i + 1 :]
        break

    return ["serve"] + raw_argv


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    norm_argv = _normalize_argv(raw_argv)
    parser = _build_parser()
    args = parser.parse_args(norm_argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 0
    return int(func(args))


if __name__ == "__main__":
    raise SystemExit(main())
