"""Zero-dependency Built-in Native Windows MCP PC Control Engine (`Gemini PC Core v1.0`).

Eliminates the P0 shareability gap (Q1 / Fork 1): when a shared user's clean Windows PC does
not have an external upstream (like legacy PC Bridge :18765), this loopback-only StreamableHTTP
MCP server activates automatically so cloud Gemini Agent can immediately inspect and operate
the PC using 100% Python stdlib + native Windows Win32/ctypes/PowerShell.

Safety & Compliance invariants:
- Strictly bound to 127.0.0.1:0 (never exposed directly to LAN/public).
- Mandatory constant-time Bearer token check on `/mcp` (returns RFC 9728 WWW-Authenticate on 401).
- Never bypasses UAC, lock screens, or CAPTCHAs; bounded outputs & timeouts.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from collections import OrderedDict
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from core.config_redact import atomic_write_text
from core.framing import STREAM_CHUNK_BYTES, read_bounded_body, send_json_framed
from station.agy_cli import AgyCliManager
from station.browser_cdp import CdpBrowserController
from station.browser_ext_bridge import DEFAULT_EXT_WS_PORT, ExtensionBrowserBridge
from station.desktop_ops import DesktopController
from station.file_ops import (
    TxSnapshotStore,
    execute_file_edit,
    execute_file_search,
    execute_rollback,
)
from station.shell_ops import (
    ShellTaskManager,
    close_handle as _win32_close_handle,
    create_kill_on_close_job as _win32_create_kill_on_close_job,
    run_shell_bounded as _run_shell_bounded,
)

def _read_version() -> str:
    vp = Path(__file__).resolve().parent.parent / "VERSION"
    return vp.read_text(encoding="utf-8").strip() if vp.is_file() else "0.0.0"


BUILTIN_VERSION = f"{_read_version()}-builtin"

TOOLS_CATALOG: list[dict[str, Any]] = [
    {
        "name": "Info",
        "description": (
            "Read-only system summary: OS, hostname, desktop path, active window, and optional "
            "monitors/DPI, CPU/RAM/disk resources, listening TCP ports, processes, and Antigravity CLI (agy) status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_monitors": {"type": "boolean", "default": False},
                "include_resources": {"type": "boolean", "default": False},
                "include_ports": {"type": "boolean", "default": False},
                "include_processes": {"type": "boolean", "default": False},
                "include_agy": {"type": "boolean", "default": True},
                "process_filter": {"type": "string"},
                "limit": {"type": "integer", "default": 40},
            },
        },
    },
    {
        "name": "Observe",
        "description": (
            "Read-only desktop perception with monotonic obs_epoch: visible top-level windows, "
            "optional zero-pip PNG screenshot (PrintWindow occlusion-safe or screen/bbox), and optional .NET UIA tree."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 25},
                "include_screenshot": {"type": "boolean", "default": False},
                "include_uia": {"type": "boolean", "default": False},
                "hwnd": {"type": "integer"},
                "title_contains": {"type": "string"},
                "bbox": {"type": "object", "properties": {"x": {"type": "integer"}, "y": {"type": "integer"}, "w": {"type": "integer"}, "h": {"type": "integer"}}},
                "max_width": {"type": "integer", "default": 1280},
                "max_depth": {"type": "integer", "default": 4},
                "max_nodes": {"type": "integer", "default": 120},
            },
        },
    },
    {
        "name": "FileRead",
        "description": "Read a text file with line range bounds (UTF-8, max 64 KiB).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start_line": {"type": "integer", "default": 1},
                "max_lines": {"type": "integer", "default": 200},
            },
            "required": ["path"],
        },
    },
    {
        "name": "FileEdit",
        "description": (
            "Exact single or multi-block text replacement preserving original encoding & CRLF/LF, "
            "with automatic pre-write atomic snapshot (tx_id) for Rollback."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "old_text": {"type": "string"},
                "new_text": {"type": "string"},
                "replace_all": {"type": "boolean", "default": False},
                "edits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {"type": "string"},
                            "new_text": {"type": "string"},
                            "replace_all": {"type": "boolean", "default": False},
                        },
                        "required": ["old_text", "new_text"],
                    },
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "FileSearch",
        "description": (
            "Multi-mode safe search inside a directory: mode='files' (glob listing, default), "
            "mode='text' (literal/regex content grep), or mode='symbols' (Python AST & regex symbol index)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string"},
                "mode": {"type": "string", "enum": ["files", "text", "symbols"], "default": "files"},
                "pattern": {"type": "string", "default": "*"},
                "query": {"type": "string"},
                "regex": {"type": "boolean", "default": False},
                "case_sensitive": {"type": "boolean", "default": False},
                "context_lines": {"type": "integer", "default": 0},
                "max_results": {"type": "integer", "default": 50},
                "recursive": {"type": "boolean", "default": False},
            },
            "required": ["directory"],
        },
    },
    {
        "name": "FileWrite",
        "description": "Atomically write UTF-8 text to a local file with automatic pre-write snapshot (tx_id) for Rollback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "Rollback",
        "description": "List, undo, or clear pre-write atomic file snapshots captured by FileWrite, FileEdit, and Batch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "op": {"type": "string", "enum": ["undo", "list", "clear"], "default": "undo"},
                "tx_id": {"type": "string"},
            },
        },
    },
    {
        "name": "Shell",
        "description": (
            "Run a non-interactive PowerShell command on this PC: mode='sync' (bounded up to 60s, default) "
            "or mode='async' (background Job-Object task polled via ShellTask / terminated via ShellTaskKill)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "mode": {"type": "string", "enum": ["sync", "async"], "default": "sync"},
                "cwd": {"type": "string"},
                "timeout_s": {"type": "number", "default": 20},
                "max_runtime_s": {"type": "number", "default": 3600},
            },
            "required": ["command"],
        },
    },
    {
        "name": "ShellTask",
        "description": "Poll incremental stdout/stderr offsets or list background async Shell tasks (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "op": {"type": "string", "enum": ["poll", "list"], "default": "poll"},
                "task_id": {"type": "string"},
                "since_offset": {"type": "integer"},
                "since_stderr_offset": {"type": "integer"},
                "max_bytes": {"type": "integer", "default": 24000},
            },
        },
    },
    {
        "name": "ShellTaskKill",
        "description": "Terminate a background async Shell task and its entire Windows process tree.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
        },
    },
    {
        "name": "Act",
        "description": (
            "Desktop actions: open_url, focus_window, launch_app (shell=False), mouse (move/click/double_click/right_click/drag/wheel), "
            "keyboard (Unicode text or hotkey chord), clipboard_get/clipboard_set, wait_window, sleep, and watchdog-guarded latches "
            "(pointer_press/pointer_release/key_hold/key_release/release_all_latches)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "open_url",
                        "focus_window",
                        "launch_app",
                        "mouse",
                        "keyboard",
                        "clipboard_get",
                        "clipboard_set",
                        "wait_window",
                        "sleep",
                        "pointer_press",
                        "pointer_release",
                        "key_hold",
                        "key_release",
                        "release_all_latches",
                    ],
                },
                "url": {"type": "string"},
                "title_contains": {"type": "string"},
                "hwnd": {"type": "integer"},
                "app": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
                "op": {"type": "string"},
                "button": {"type": "string", "enum": ["left", "right", "middle"]},
                "x": {"type": "integer"},
                "y": {"type": "integer"},
                "to_x": {"type": "integer"},
                "to_y": {"type": "integer"},
                "steps": {"type": "integer"},
                "clicks": {"type": "integer"},
                "delta": {"type": "integer"},
                "text": {"type": "string"},
                "hotkey": {"type": "string"},
                "key": {"type": "string"},
                "ttl_s": {"type": "number", "default": 10},
                "timeout_s": {"type": "number", "default": 10},
                "ms": {"type": "integer", "default": 200},
            },
            "required": ["action"],
        },
    },
    {
        "name": "Batch",
        "description": (
            "Execute up to 20 tool steps sequentially in a single round-trip with optional "
            "continue_on_error and transactional auto_rollback of prior file writes/edits on failure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "tool": {"type": "string"},
                            "arguments": {"type": "object"},
                        },
                        "required": ["tool"],
                    },
                },
                "continue_on_error": {"type": "boolean", "default": False},
                "auto_rollback": {"type": "boolean", "default": False},
            },
            "required": ["steps"],
        },
    },
    {
        "name": "FileTransfer",
        "description": (
            "Chunked binary file upload/download over POST /mcp (shares strict path firewall, "
            "sequential offset guard, SHA-256 verification & atomic commit; <= 2 MiB raw per chunk)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "op": {
                    "type": "string",
                    "enum": ["upload_init", "upload_chunk", "upload_complete", "upload_abort", "download_chunk"],
                },
                "path": {"type": "string"},
                "total_size": {"type": "integer"},
                "sha256": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
                "upload_id": {"type": "string"},
                "offset": {"type": "integer", "default": 0},
                "data_b64": {"type": "string"},
                "max_bytes": {"type": "integer", "default": 2097152},
            },
            "required": ["op"],
        },
    },
    {
        "name": "AgyDelegate",
        "description": (
            "Gold PC Control route: delegate complex multi-step coding, desktop CUA, or browser workflows "
            "to the user's locally installed Antigravity CLI (`agy -p --output-format stream-json`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "op": {"type": "string", "enum": ["status", "start", "poll", "list", "cancel"], "default": "status"},
                "prompt": {"type": "string"},
                "cwd": {"type": "string"},
                "add_dirs": {"type": "array", "items": {"type": "string"}},
                "conversation_id": {"type": "string"},
                "continue_last": {"type": "boolean", "default": False},
                "mode": {"type": "string", "enum": ["accept-edits", "auto", "plan"]},
                "model": {"type": "string"},
                "effort": {"type": "string", "enum": ["low", "medium", "high", "xhigh", "max"]},
                "timeout_s": {"type": "number"},
                "sandbox": {"type": "boolean", "default": False},
                "skip_permissions": {"type": "boolean", "default": False},
                "task_id": {"type": "string"},
                "since_offset": {"type": "integer"},
                "since_event_seq": {"type": "integer"},
                "max_bytes": {"type": "integer", "default": 24000},
            },
        },
    },
    {
        "name": "Browser",
        "description": (
            "Dual-route browser control (zero pip deps): Gold route uses the dedicated MV3 browser extension "
            "(Blue Tab-Group auth, silent DOM + opt-in CDP on real Chrome/Edge); Silver route connects directly "
            "to an isolated Chrome/Edge remote debugging CDP port over stdlib WebSocket. Enforces 3-layer SSRF guard."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "op": {
                    "type": "string",
                    "enum": [
                        "status",
                        "launch",
                        "close_browser",
                        "tabs",
                        "open_tab",
                        "close_tab",
                        "activate_tab",
                        "goto",
                        "observe",
                        "act",
                        "eval_js",
                        "cdp_raw",
                        "detach_cdp",
                    ],
                    "default": "status",
                },
                "route": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                "url": {"type": "string"},
                "tab_id": {"type": ["string", "integer"]},
                "mode": {"type": "string", "enum": ["snapshot", "text", "links", "tables", "screenshot"], "default": "snapshot"},
                "max_elements": {"type": "integer", "default": 100},
                "include_screenshot": {"type": "boolean", "default": False},
                "quality": {"type": "integer", "default": 75},
                "action": {
                    "type": "string",
                    "enum": ["click", "double_click", "hover", "type", "fill", "select", "press_key", "scroll", "back", "forward", "reload"],
                },
                "ref": {"type": "string"},
                "selector": {"type": "string"},
                "x": {"type": "number"},
                "y": {"type": "number"},
                "text": {"type": "string"},
                "value": {"type": "string"},
                "key": {"type": "string"},
                "clear": {"type": "boolean", "default": True},
                "delta_x": {"type": "number", "default": 0},
                "delta_y": {"type": "number", "default": 500},
                "ignore_cache": {"type": "boolean", "default": False},
                "expression": {"type": "string"},
                "method": {"type": "string"},
                "params": {"type": "object"},
                "browser": {"type": "string", "enum": ["auto", "chrome", "edge"], "default": "auto"},
                "headless": {"type": "boolean", "default": False},
                "port": {"type": "integer"},
            },
        },
    },
]

_DEFAULT_DESKTOP = DesktopController()
_DEFAULT_SHELL_MANAGER = ShellTaskManager()
_DEFAULT_AGY_MANAGER = AgyCliManager()


def _win32_visible_windows(limit: int = 25) -> tuple[str, list[dict[str, Any]]]:
    """Enumerate visible top-level windows using native Windows user32.dll (zero pip deps)."""
    return _DEFAULT_DESKTOP.visible_windows(limit=limit)


def _win32_focus_window(title_contains: str) -> dict[str, Any]:
    return _DEFAULT_DESKTOP.focus_window(title_contains=title_contains)


def _win32_screen_size() -> dict[str, int]:
    return _DEFAULT_DESKTOP.screen_size()


def execute_builtin_tool(
    name: str,
    arguments: dict[str, Any],
    *,
    file_manager: BuiltinFileTransferManager | None = None,
    snapshot_store: TxSnapshotStore | None = None,
    shell_manager: ShellTaskManager | None = None,
    desktop: DesktopController | None = None,
    agy_manager: AgyCliManager | None = None,
    browser_cdp: CdpBrowserController | None = None,
    browser_ext: ExtensionBrowserBridge | None = None,
    default_browser_route: str = "auto",
) -> dict[str, Any]:
    """Execute one built-in native Windows tool cleanly and safely."""
    args = arguments if isinstance(arguments, dict) else {}
    desk = desktop if desktop is not None else _DEFAULT_DESKTOP
    sh_mgr = shell_manager if shell_manager is not None else _DEFAULT_SHELL_MANAGER
    agy_mgr = agy_manager if agy_manager is not None else _DEFAULT_AGY_MANAGER

    if name == "Info":
        fg_title, wins = desk.visible_windows(limit=10)
        desktop_dir = str(Path.home() / "Desktop")
        info_out: dict[str, Any] = {
            "ok": True,
            "engine": "gemini-pc-core-builtin",
            "version": BUILTIN_VERSION,
            "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python": platform.python_version(),
            "cwd": os.getcwd(),
            "home": str(Path.home()),
            "desktop": desktop_dir,
            "screen": desk.screen_size(),
            "foreground_window": fg_title,
            "visible_windows_sample": len(wins),
        }
        if bool(args.get("include_monitors", False)):
            info_out["monitors"] = desk.list_monitors()
        if bool(args.get("include_resources", False)):
            info_out["resources"] = desk.get_system_resources()
        if bool(args.get("include_ports", False)):
            info_out["listening_ports"] = desk.list_listening_ports(limit=int(args.get("limit") or 40))
        if bool(args.get("include_processes", False)):
            info_out["processes"] = desk.list_processes(
                filter_text=str(args.get("process_filter") or ""),
                limit=int(args.get("limit") or 40),
            )
        if bool(args.get("include_agy", True)):
            agy_st = agy_mgr.status()
            info_out["agy_cli"] = {
                "installed": agy_st.get("installed", False),
                "version": agy_st.get("version", ""),
                "default_mode": agy_st.get("default_mode", "accept-edits"),
                "active_tasks": agy_st.get("active_tasks", 0),
            }
        return info_out

    if name == "Observe":
        lim = max(1, min(60, int(args.get("limit") or 25)))
        fg, wins = desk.visible_windows(limit=lim)
        obs_out: dict[str, Any] = {
            "ok": True,
            "obs_epoch": desk.next_obs_epoch(),
            "screen": desk.screen_size(),
            "foreground_window": fg,
            "windows": wins,
            "untrusted_ui_content": True,
        }
        if bool(args.get("include_screenshot", False)):
            shot = desk.capture_screenshot(
                hwnd=int(args["hwnd"]) if args.get("hwnd") is not None else None,
                title_contains=str(args.get("title_contains") or "") or None,
                bbox=args.get("bbox"),
                max_width=int(args.get("max_width") or 1280),
            )
            obs_out["screenshot"] = shot
            if shot.get("ok") and shot.get("obs_epoch"):
                obs_out["obs_epoch"] = shot["obs_epoch"]
        if bool(args.get("include_uia", False)):
            uia = desk.dump_uia_tree(
                hwnd=int(args["hwnd"]) if args.get("hwnd") is not None else None,
                title_contains=str(args.get("title_contains") or "") or None,
                max_depth=int(args.get("max_depth") or 4),
                max_nodes=int(args.get("max_nodes") or 120),
            )
            obs_out["uia"] = uia
            if uia.get("ok") and uia.get("obs_epoch"):
                obs_out["obs_epoch"] = uia["obs_epoch"]
        return obs_out

    fm = file_manager if file_manager is not None else BuiltinFileTransferManager()

    def _validate_file_for_ops(raw_path: str, *, must_exist: bool = False, allow_relative: bool = True) -> Path:
        return _validate_safe_file_path(
            raw_path,
            protected_dirs=fm.protected_dirs,
            must_exist=must_exist,
            block_workspace_secrets=False,
            allow_relative=allow_relative,
        )

    def _validate_dir_for_ops(raw_dir: str, *, allow_relative: bool = True) -> Path:
        return _validate_safe_dir_path(
            raw_dir,
            protected_dirs=fm.protected_dirs,
            allow_relative=allow_relative,
        )

    def _check_write_for_ops(target: Path) -> None:
        _check_write_protection(
            target,
            write_protected_dirs=fm.write_protected_dirs,
            write_protected_files=fm.write_protected_files,
        )

    if name == "FileRead":
        raw_p = str(args.get("path") or "").strip("\r\n")
        if not raw_p or not raw_p.strip():
            return {"ok": False, "error": "path_required"}
        raw_start = args.get("start_line")
        raw_max = args.get("max_lines")
        try:
            if isinstance(raw_start, bool) or isinstance(raw_max, bool):
                raise ValueError("bool_not_allowed")
            start = max(1, int(raw_start if raw_start is not None else 1))
            max_lines = max(1, min(500, int(raw_max if raw_max is not None else 200)))
        except (TypeError, ValueError):
            return {"ok": False, "error": "invalid_line_range"}
        try:
            p = _validate_safe_file_path(
                raw_p,
                protected_dirs=fm.protected_dirs,
                must_exist=True,
                block_workspace_secrets=False,
                allow_relative=True,
            )
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(p), flags)
        except (FileNotFoundError, PermissionError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "error": f"open_failed:{exc}"}
        fd_owned = True
        end_line = start + max_lines - 1
        max_scan_bytes = max(65536, int(getattr(fm, "file_read_max_scan_bytes", 4 * 1024 * 1024)))
        max_chunk_read = 65536
        sliced: list[str] = []
        total_lines = 0
        scanned_bytes = 0
        collected_chars = 0
        truncated = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return {"ok": False, "error": "not_regular_file"}
            if int(st.st_nlink) != 1:
                return {"ok": False, "error": "hardlink_forbidden"}
            fp = os.fdopen(fd, "rb")
            fd_owned = False
            with fp:
                at_line_start = True
                while scanned_bytes < max_scan_bytes:
                    rem = max_scan_bytes - scanned_bytes
                    chunk = fp.readline(min(max_chunk_read, rem))
                    if not chunk:
                        break
                    scanned_bytes += len(chunk)
                    if at_line_start:
                        total_lines += 1
                    if start <= total_lines <= end_line:
                        piece = chunk.rstrip(b"\r\n").decode("utf-8", "replace")
                        if at_line_start:
                            if collected_chars < 65536:
                                sliced.append(piece)
                                collected_chars += len(piece) + 1
                            else:
                                truncated = True
                        elif sliced:
                            if collected_chars < 65536:
                                sliced[-1] += piece
                                collected_chars += len(piece)
                            else:
                                truncated = True
                    at_line_start = chunk.endswith(b"\n")
                    if scanned_bytes >= max_scan_bytes:
                        # Check if more unread data exists beyond budget
                        if int(st.st_size) > scanned_bytes:
                            truncated = True
                        break
        except OSError as exc:
            return {"ok": False, "error": f"read_failed:{exc}"}
        finally:
            if fd_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
        text = "\n".join(sliced)
        if len(text.encode("utf-8")) > 65536:
            text = text[:32000] + "\n...<truncated>"
            truncated = True
        return {
            "ok": True,
            "path": str(p.resolve()),
            "total_lines": total_lines,
            "start_line": start,
            "returned_lines": len(sliced),
            "truncated": truncated,
            "content": text,
        }

    if name == "FileEdit":
        return execute_file_edit(
            args,
            validator_fn=_validate_file_for_ops,
            write_check_fn=_check_write_for_ops,
            snapshot_store=snapshot_store,
        )

    if name == "FileSearch":
        return execute_file_search(
            args,
            dir_validator_fn=_validate_dir_for_ops,
            safe_entry_fn=lambda entry: _is_safe_search_entry(
                entry,
                protected_dirs=fm.protected_dirs,
                block_workspace_secrets=False,
            ),
            is_under_dir_fn=_is_under_dir,
        )

    if name == "FileWrite":
        raw_p = str(args.get("path") or "").strip("\r\n")
        if not raw_p or not raw_p.strip():
            return {"ok": False, "error": "path_required"}
        try:
            p = _validate_file_for_ops(raw_p, must_exist=False, allow_relative=True)
            _check_write_for_ops(p)
            if p.exists():
                if p.is_dir():
                    return {"ok": False, "error": "is_directory"}
                st = p.stat()
                if int(st.st_nlink) != 1:
                    return {"ok": False, "error": "hardlink_forbidden"}
        except (PermissionError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "error": f"write_check_failed:{exc}"}
        content = str(args.get("content") if args.get("content") is not None else "")
        tx_id: str | None = None
        if snapshot_store is not None:
            with snapshot_store.ambient_tx(f"FileWrite:{p.name}") as (tx, owned):
                tx.snapshot_before_write(p)
                atomic_write_text(p, content)
                tx_id = tx.commit() if owned else tx.tx_id
        else:
            atomic_write_text(p, content)
        res_fw: dict[str, Any] = {
            "ok": True,
            "path": str(p.resolve()),
            "bytes_written": len(content.encode("utf-8")),
        }
        if tx_id:
            res_fw["tx_id"] = tx_id
        return res_fw

    if name == "Rollback":
        return execute_rollback(
            args,
            snapshot_store=snapshot_store,
            validator_fn=_validate_file_for_ops,
            write_check_fn=_check_write_for_ops,
        )

    if name == "Shell":
        cmd = str(args.get("command") or "").strip()
        if not cmd:
            return {"ok": False, "error": "command_required"}
        sh_mode = str(args.get("mode") or "sync").strip().lower()
        cwd = str(args.get("cwd") or "").strip() or str(_default_work_dir())
        if sh_mode == "async":
            max_rt = float(args.get("max_runtime_s") or 3600.0)
            return sh_mgr.start_async(cmd, cwd=cwd, max_runtime_s=max_rt)
        if sh_mode not in ("", "sync"):
            return {"ok": False, "error": f"unknown_shell_mode:{sh_mode}"}
        timeout_s = max(1.0, min(60.0, float(args.get("timeout_s") or 20.0)))
        return sh_mgr.run_sync(cmd, cwd=cwd, timeout_s=timeout_s)

    if name == "ShellTask":
        op = str(args.get("op") or "poll").strip().lower()
        if op == "list":
            return sh_mgr.list_tasks()
        if op == "poll":
            return sh_mgr.poll(
                str(args.get("task_id") or ""),
                since_offset=int(args["since_offset"]) if args.get("since_offset") is not None else None,
                since_stderr_offset=int(args["since_stderr_offset"]) if args.get("since_stderr_offset") is not None else None,
                max_bytes=int(args.get("max_bytes") or 24000),
            )
        return {"ok": False, "error": f"unknown_shell_task_op:{op}"}

    if name == "ShellTaskKill":
        return sh_mgr.kill(str(args.get("task_id") or ""))

    if name == "Act":
        act = str(args.get("action") or "").strip().lower()
        if act == "open_url":
            url = str(args.get("url") or "").strip()
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                return {"ok": False, "error": "only_http_https_urls_allowed"}
            webbrowser.open(url)
            return {"ok": True, "opened_url": url}
        if act == "focus_window":
            return desk.focus_window(
                title_contains=str(args.get("title_contains") or "") or None,
                hwnd=int(args["hwnd"]) if args.get("hwnd") is not None else None,
            )
        if act == "launch_app":
            raw_app = str(args.get("app") or "").strip()
            if not raw_app or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_app):
                return {"ok": False, "error": "invalid_app_name"}
            raw_args = args.get("args")
            launch_args: list[str] = []
            if raw_args is not None:
                if not isinstance(raw_args, list):
                    return {"ok": False, "error": "invalid_app_args"}
                for item in raw_args:
                    s_arg = str(item)
                    if any(ch in s_arg for ch in ("\x00", "\r", "\n")):
                        return {"ok": False, "error": "invalid_app_arg_control_char"}
                    launch_args.append(s_arg)
            if os.name != "nt":
                return {"ok": False, "error": "windows_only"}
            try:
                proc = subprocess.Popen([raw_app, *launch_args], shell=False)
                return {
                    "ok": True,
                    "launched_app": raw_app,
                    "args": launch_args,
                    "pid": int(proc.pid),
                }
            except Exception as exc:
                return {"ok": False, "error": f"launch_failed:{type(exc).__name__}:{exc}"}
        if act == "mouse":
            return desk.mouse_action(args)
        if act == "keyboard":
            return desk.keyboard_action(args)
        if act == "clipboard_get":
            return desk.clipboard_get()
        if act == "clipboard_set":
            if "text" not in args:
                return {"ok": False, "error": "text_required"}
            return desk.clipboard_set(str(args.get("text") or ""))
        if act == "wait_window":
            return desk.wait_window(
                title_contains=str(args.get("title_contains") or ""),
                timeout_s=float(args.get("timeout_s") or 10.0),
            )
        if act == "sleep":
            ms = max(0, min(10000, int(args.get("ms") or 200)))
            time.sleep(ms / 1000.0)
            return {"ok": True, "action": "sleep", "slept_ms": ms}
        if act == "pointer_press":
            return desk.pointer_press(
                button=str(args.get("button") or "left"),
                x=int(args["x"]) if args.get("x") is not None else None,
                y=int(args["y"]) if args.get("y") is not None else None,
                ttl_s=float(args.get("ttl_s") or 10.0),
            )
        if act == "pointer_release":
            return desk.pointer_release(
                button=str(args.get("button") or "left"),
                x=int(args["x"]) if args.get("x") is not None else None,
                y=int(args["y"]) if args.get("y") is not None else None,
            )
        if act == "key_hold":
            return desk.key_hold(key=str(args.get("key") or ""), ttl_s=float(args.get("ttl_s") or 10.0))
        if act == "key_release":
            return desk.key_release(key=str(args.get("key") or ""))
        if act == "release_all_latches":
            return desk.release_all_latches()
        return {"ok": False, "error": f"unknown_act:{act}"}

    if name == "Batch":
        steps = args.get("steps")
        if not isinstance(steps, list) or not steps:
            return {"ok": False, "error": "steps_required"}
        if len(steps) > 20:
            return {"ok": False, "error": "batch_too_many_steps:max=20"}
        continue_on_error = bool(args.get("continue_on_error", False))
        auto_rollback = bool(args.get("auto_rollback", False))
        results: list[dict[str, Any]] = []
        failed_idx: int | None = None

        def _run_steps() -> None:
            nonlocal failed_idx
            for idx, st_item in enumerate(steps):
                if not isinstance(st_item, dict):
                    res_s: dict[str, Any] = {"ok": False, "error": "invalid_step_object"}
                    results.append({"step": idx, "tool": "", "result": res_s})
                    failed_idx = idx
                    if not continue_on_error:
                        break
                    continue
                st_tool = str(st_item.get("tool") or st_item.get("name") or "").strip()
                st_args = st_item.get("arguments") if isinstance(st_item.get("arguments"), dict) else {}
                if st_tool == "Batch":
                    res_s = {"ok": False, "error": "nested_batch_forbidden"}
                else:
                    res_s = execute_builtin_tool(
                        st_tool,
                        st_args,
                        file_manager=fm,
                        snapshot_store=snapshot_store,
                        shell_manager=sh_mgr,
                        desktop=desk,
                        agy_manager=agy_mgr,
                        browser_cdp=browser_cdp,
                        browser_ext=browser_ext,
                        default_browser_route=default_browser_route,
                    )
                results.append({"step": idx, "tool": st_tool, "result": res_s})
                if not res_s.get("ok"):
                    if failed_idx is None:
                        failed_idx = idx
                    if not continue_on_error:
                        break

        if snapshot_store is not None:
            with snapshot_store.ambient_tx("Batch") as (tx, owned):
                _run_steps()
                if failed_idx is not None and auto_rollback and owned:
                    rb = tx.rollback(validator_fn=_validate_file_for_ops, write_check_fn=_check_write_for_ops)
                    return {
                        "ok": False,
                        "failed_step": failed_idx,
                        "rolled_back": True,
                        "rollback": rb,
                        "results": results,
                    }
                tx_id = tx.commit() if owned else tx.tx_id
            out_b: dict[str, Any] = {
                "ok": failed_idx is None,
                "steps_executed": len(results),
                "results": results,
            }
            if failed_idx is not None:
                out_b["failed_step"] = failed_idx
            if tx_id:
                out_b["tx_id"] = tx_id
            return out_b

        _run_steps()
        out_plain: dict[str, Any] = {
            "ok": failed_idx is None,
            "steps_executed": len(results),
            "results": results,
        }
        if failed_idx is not None:
            out_plain["failed_step"] = failed_idx
        return out_plain

    if name == "AgyDelegate":
        op = str(args.get("op") or "status").strip().lower()
        if op == "status":
            return agy_mgr.status()
        if op == "list":
            return agy_mgr.list_tasks()
        if op == "start":
            return agy_mgr.start(
                args,
                default_cwd=str(_default_work_dir()),
                dir_validator_fn=_validate_dir_for_ops,
            )
        if op == "poll":
            return agy_mgr.poll(
                str(args.get("task_id") or ""),
                since_offset=int(args["since_offset"]) if args.get("since_offset") is not None else None,
                since_event_seq=int(args["since_event_seq"]) if args.get("since_event_seq") is not None else None,
                max_bytes=int(args.get("max_bytes") or 24000),
            )
        if op == "cancel":
            return agy_mgr.cancel(str(args.get("task_id") or ""))
        return {"ok": False, "error": f"unknown_agy_op:{op}"}

    if name == "Browser":
        op = str(args.get("op") or "status").strip().lower()
        req_route = str(args.get("route") or default_browser_route or "auto").strip().lower()
        if req_route not in ("auto", "extension", "cdp"):
            return {"ok": False, "error": f"invalid_browser_route:{req_route}"}
        if op == "status" and req_route == "auto":
            ext_st = browser_ext.status() if browser_ext is not None else {"ok": True, "route": "extension", "connected": False}
            cdp_st = browser_cdp.status() if browser_cdp is not None else {"ok": True, "route": "cdp", "running": False}
            active_route = "extension" if ext_st.get("connected") else ("cdp" if cdp_st.get("running") else "none")
            return {
                "ok": True,
                "active_route": active_route,
                "default_route": default_browser_route,
                "extension": ext_st,
                "cdp": cdp_st,
            }
        # Lifecycle ops `launch` and `close_browser` belong to the Silver isolated CDP profile
        if op in ("launch", "close_browser"):
            if browser_cdp is None:
                return {"ok": False, "error": "browser_cdp_unavailable"}
            return browser_cdp.dispatch(op, args)
        if req_route == "extension":
            if browser_ext is None:
                return {"ok": False, "error": "browser_extension_bridge_unavailable"}
            return browser_ext.dispatch(op, args)
        if req_route == "cdp":
            if browser_cdp is None:
                return {"ok": False, "error": "browser_cdp_unavailable"}
            return browser_cdp.dispatch(op, args)
        # route == "auto": prefer Gold extension when connected, else fallback to Silver CDP
        if browser_ext is not None and browser_ext.is_connected():
            return browser_ext.dispatch(op, args)
        if browser_cdp is not None:
            return browser_cdp.dispatch(op, args)
        return {"ok": False, "error": "browser_subsystem_unavailable"}

    if name == "FileTransfer":
        op = str(args.get("op") or "").strip().lower()
        if op == "upload_init":
            _, res = fm.handle_upload_init(args)
            if res.get("ok"):
                res = {**res, "max_chunk_bytes": min(int(res.get("max_chunk_bytes") or MCP_MAX_CHUNK_BYTES), MCP_MAX_CHUNK_BYTES)}
            return res
        if op == "upload_chunk":
            uid = str(args.get("upload_id") or "").strip()
            try:
                off = int(args.get("offset", 0))
            except (TypeError, ValueError):
                return {"ok": False, "error": "invalid_offset"}
            b64_raw = args.get("data_b64")
            if not isinstance(b64_raw, str):
                return {"ok": False, "error": "data_b64_required"}
            try:
                raw_bytes = base64.b64decode(b64_raw.encode("ascii"), validate=True)
            except Exception:
                return {"ok": False, "error": "invalid_data_b64"}
            return fm.write_chunk_bytes(uid, off, raw_bytes)
        if op == "upload_complete":
            uid = str(args.get("upload_id") or "").strip()
            _, res = fm.handle_upload_complete(uid, args)
            return res
        if op == "upload_abort":
            uid = str(args.get("upload_id") or "").strip()
            _, res = fm.handle_upload_delete(uid)
            return res
        if op == "download_chunk":
            raw_p = str(args.get("path") or "")
            try:
                off = int(args.get("offset", 0))
            except (TypeError, ValueError):
                return {"ok": False, "error": "invalid_offset"}
            try:
                mb = int(args.get("max_bytes", MCP_MAX_CHUNK_BYTES))
            except (TypeError, ValueError):
                return {"ok": False, "error": "invalid_max_bytes"}
            return fm.read_download_chunk(raw_p, offset=off, max_bytes=mb)
        return {"ok": False, "error": f"unknown_filetransfer_op:{op}"}

    return {"ok": False, "error": f"unknown_tool:{name}"}


# ============================================================================
# Built-in Zero-Memory-Spike File Transfer Engine (1:1 aligned with PC Bridge)
# ============================================================================

MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024          # 2 GiB per file
MAX_CHUNK_BYTES = 8 * 1024 * 1024                # 8 MiB per HTTP chunk
MCP_MAX_CHUNK_BYTES = 2 * 1024 * 1024            # 2 MiB raw per MCP FileTransfer chunk (base64 stays < 4 MiB /mcp cap)
MAX_TOTAL_STAGING_BYTES = 4 * 1024 * 1024 * 1024 # 4 GiB total staging quota
MAX_ACTIVE_UPLOADS = 16
UPLOAD_TTL_S = 3600.0

_UPLOAD_ID_RE = re.compile(r"^[a-f0-9]{24}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_WIN_RESERVED_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _win32_is_reparse_point(path_str: str) -> bool:
    if os.name != "nt":
        return False
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path_str))
        if attrs < 0 or attrs == 0xFFFFFFFF:
            return False
        return bool(attrs & 0x0400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except Exception:
        return False


def _default_work_dir() -> Path:
    """Default working directory for relative paths & Shell commands (user home, never installed app\\)."""
    try:
        h = Path.home()
        if h.is_dir():
            return h
    except Exception:
        pass
    return Path.cwd()


def _win32_long_path(path_str: str) -> str:
    if os.name != "nt":
        return path_str
    try:
        k32 = ctypes.windll.kernel32
        buf = ctypes.create_unicode_buffer(32768)
        n = k32.GetLongPathNameW(str(path_str), buf, len(buf))
        if n > 0 and n < len(buf) and buf.value:
            return buf.value
    except Exception:
        pass
    return path_str


def _expand_deepest_existing_long_path(norm_str: str) -> str:
    """Expand Windows 8.3 short names even for not-yet-created files via deepest existing ancestor."""
    if os.name != "nt":
        return norm_str
    cur = Path(norm_str)
    tail: list[str] = []
    while True:
        if os.path.exists(str(cur)):
            expanded_cur = Path(_win32_long_path(str(cur)))
            for seg in reversed(tail):
                expanded_cur = expanded_cur / seg
            return os.path.abspath(str(expanded_cur))
        parent = cur.parent
        if parent == cur:
            return norm_str
        tail.append(cur.name)
        cur = parent


def _is_under_dir(candidate: Path, forbidden_dir: Path) -> bool:
    try:
        c_norm = os.path.normcase(_expand_deepest_existing_long_path(os.path.abspath(str(candidate))))
        f_norm = os.path.normcase(_expand_deepest_existing_long_path(os.path.abspath(str(forbidden_dir)))).rstrip("\\/")
        return c_norm == f_norm or c_norm.startswith(f_norm + os.sep)
    except Exception:
        return True


def _check_write_protection(
    target: Path,
    *,
    write_protected_dirs: list[Path] | None = None,
    write_protected_files: list[Path] | None = None,
) -> None:
    """Enforce write-only protection on installed app/ & uninstaller files (reads remain allowed)."""
    for wpdir in (write_protected_dirs or []):
        if _is_under_dir(target, wpdir):
            raise PermissionError("installed_app_write_protected")
    if write_protected_files:
        t_norm = os.path.normcase(_expand_deepest_existing_long_path(os.path.abspath(str(target))))
        for wpf in write_protected_files:
            if t_norm == os.path.normcase(_expand_deepest_existing_long_path(os.path.abspath(str(wpf)))):
                raise PermissionError("installed_app_write_protected")


def _validate_safe_path_base(
    raw_path: str,
    *,
    protected_dirs: list[Path],
    allow_relative: bool = False,
    empty_error: str = "path_required",
) -> Path:
    """Shared physical safety & self-protection path firewall base (files & directories)."""
    s = (raw_path or "").strip("\r\n")
    if not s or not s.strip():
        raise ValueError(empty_error)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        raise ValueError("invalid_control_char_in_path")
    if s.startswith(("\\\\", "//")):
        raise PermissionError("unc_path_forbidden")
    # Drive-relative paths like "C:foo" (missing slash after colon)
    if len(s) >= 2 and s[1] == ":" and (len(s) == 2 or s[2] not in ("\\", "/")):
        raise ValueError("drive_relative_path_forbidden")
    expanded = os.path.expanduser(s)
    if not os.path.isabs(expanded):
        if not allow_relative:
            raise ValueError("absolute_path_required")
        rel_parts = re.split(r"[\\/]+", expanded.strip("\\/"))
        for seg in rel_parts:
            if not seg:
                continue
            if seg == "..":
                raise PermissionError("path_traversal_forbidden")
            if seg != "." and seg.endswith((".", " ")):
                raise ValueError("trailing_dot_or_space_forbidden")
            stem = seg.split(".", 1)[0].upper()
            if stem in _WIN_RESERVED_NAMES:
                raise PermissionError(f"reserved_device_name_forbidden:{stem}")
        expanded = os.path.abspath(os.path.join(str(_default_work_dir()), expanded))
    after_drive = expanded[2:] if (len(expanded) >= 2 and expanded[1] == ":") else expanded
    if ":" in after_drive:
        raise PermissionError("ntfs_ads_forbidden")

    raw_parts = re.split(r"[\\/]+", after_drive.strip("\\/"))
    for seg in raw_parts:
        if not seg:
            continue
        if seg in (".", ".."):
            raise PermissionError("path_traversal_forbidden")
        if seg.endswith((".", " ")):
            raise ValueError("trailing_dot_or_space_forbidden")
        stem = seg.split(".", 1)[0].upper()
        if stem in _WIN_RESERVED_NAMES:
            raise PermissionError(f"reserved_device_name_forbidden:{stem}")

    norm_str = _expand_deepest_existing_long_path(os.path.abspath(expanded))
    target = Path(norm_str)

    # Check every existing ancestor + target for symlinks / Windows reparse points
    check_chain = list(reversed(target.parents)) + [target]
    for node in check_chain:
        ns = str(node)
        if os.path.islink(ns) or _win32_is_reparse_point(ns):
            raise PermissionError("symlink_or_reparse_point_forbidden")

    # Protect core control-plane state & staging directories (self-integrity only; no user business blacklists)
    for pdir in protected_dirs:
        if _is_under_dir(target, pdir):
            raise PermissionError("protected_core_directory_forbidden")

    return target


def _validate_safe_file_path(
    raw_path: str,
    *,
    protected_dirs: list[Path],
    must_exist: bool = False,
    block_workspace_secrets: bool = False,
    allow_relative: bool = False,
) -> Path:
    """Physical safety + core state self-protection file path validator (v1.4.0)."""
    _ = block_workspace_secrets
    target = _validate_safe_path_base(
        raw_path,
        protected_dirs=protected_dirs,
        allow_relative=allow_relative,
        empty_error="path_required",
    )
    if must_exist and not target.is_file():
        raise FileNotFoundError(f"file_not_found:{raw_path}")
    return target


def _validate_safe_dir_path(
    raw_dir: str,
    *,
    protected_dirs: list[Path],
    allow_relative: bool = False,
) -> Path:
    """Directory counterpart to `_validate_safe_file_path` for `FileSearch`."""
    target = _validate_safe_path_base(
        raw_dir,
        protected_dirs=protected_dirs,
        allow_relative=allow_relative,
        empty_error="directory_required",
    )
    if not target.is_dir():
        raise FileNotFoundError(f"directory_not_found:{raw_dir}")
    return target


def _is_safe_search_entry(
    entry: Path,
    *,
    protected_dirs: list[Path],
    block_workspace_secrets: bool = False,
) -> bool:
    """Filter protected core state dirs and symlinks/reparse points out of `FileSearch` listings."""
    _ = block_workspace_secrets
    try:
        es = str(entry)
        if os.path.islink(es) or _win32_is_reparse_point(es):
            return False
        for pdir in protected_dirs:
            if _is_under_dir(entry, pdir):
                return False
        return True
    except Exception:
        return False


def _parse_single_byte_range(range_header: str, file_size: int) -> tuple[int, int] | None:
    """Parse HTTP `Range: bytes=...` header. Returns `(start, end)` inclusive, or raises ValueError on 416."""
    raw = (range_header or "").strip()
    if not raw:
        return None
    if not raw.lower().startswith("bytes="):
        raise ValueError("unsupported_range_unit")
    spec = raw[6:].strip()
    if "," in spec or "-" not in spec:
        raise ValueError("multi_or_malformed_range")
    if file_size <= 0:
        raise ValueError("empty_file_range")
    s_part, e_part = spec.split("-", 1)
    s_part, e_part = s_part.strip(), e_part.strip()
    if not s_part:
        # Suffix range: bytes=-N
        if not e_part.isdigit():
            raise ValueError("invalid_suffix_range")
        suffix = int(e_part)
        if suffix <= 0:
            raise ValueError("zero_suffix_range")
        start = max(0, file_size - suffix)
        return start, file_size - 1
    if not s_part.isdigit():
        raise ValueError("invalid_range_start")
    start = int(s_part)
    if start >= file_size:
        raise ValueError("range_start_out_of_bounds")
    if not e_part:
        return start, file_size - 1
    if not e_part.isdigit():
        raise ValueError("invalid_range_end")
    end = int(e_part)
    if end < start:
        raise ValueError("range_end_before_start")
    return start, min(end, file_size - 1)


@dataclass
class _UploadSession:
    upload_id: str
    target_path: Path
    part_path: Path
    total_size: int | None
    expected_sha256: str | None
    overwrite: bool
    created_mono: float
    received_bytes: int = 0


class BuiltinFileTransferManager:
    """Zero-memory-spike chunked upload & Range 206 streaming download manager (stdlib + ctypes)."""

    def __init__(
        self,
        *,
        staging_dir: Path | str | None = None,
        protected_dirs: list[Path | str] | None = None,
        write_protected_dirs: list[Path | str] | None = None,
        write_protected_files: list[Path | str] | None = None,
    ) -> None:
        raw_staging = Path(staging_dir) if staging_dir else (Path(tempfile.gettempdir()) / "gpc_builtin_staging")
        self.staging_dir = Path(_expand_deepest_existing_long_path(os.path.abspath(str(raw_staging))))
        self.protected_dirs: list[Path] = [
            Path(_expand_deepest_existing_long_path(os.path.abspath(str(p)))) for p in (protected_dirs or [])
        ]
        self.protected_dirs.append(self.staging_dir)
        self.write_protected_dirs: list[Path] = [
            Path(_expand_deepest_existing_long_path(os.path.abspath(str(p)))) for p in (write_protected_dirs or [])
        ]
        self.write_protected_files: list[Path] = [
            Path(_expand_deepest_existing_long_path(os.path.abspath(str(p)))) for p in (write_protected_files or [])
        ]
        self.max_file_bytes: int = MAX_FILE_BYTES
        self.max_chunk_bytes: int = MAX_CHUNK_BYTES
        self.file_read_max_scan_bytes: int = 4 * 1024 * 1024
        self._lock = threading.RLock()
        self._sessions: dict[str, _UploadSession] = {}
        self._sha_cache: dict[tuple[str, int, int], str] = {}

    def _cleanup_expired_locked(self, now: float) -> None:
        expired = [uid for uid, s in self._sessions.items() if (now - s.created_mono) > UPLOAD_TTL_S]
        for uid in expired:
            sess = self._sessions.pop(uid, None)
            if sess is not None:
                shutil.rmtree(sess.part_path.parent, ignore_errors=True)

    def _total_staging_bytes_locked(self) -> int:
        total = 0
        for s in self._sessions.values():
            try:
                if s.part_path.is_file():
                    total += int(s.part_path.stat().st_size)
            except OSError:
                pass
        return total

    def _compute_file_sha256_streaming(self, fd: int, path_key: str, mtime_ns: int, size: int) -> str:
        cache_key = (path_key, mtime_ns, size)
        with self._lock:
            cached = self._sha_cache.get(cache_key)
            if cached:
                return cached
        h = hashlib.sha256()
        os.lseek(fd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(fd, STREAM_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
        digest = h.hexdigest()
        with self._lock:
            if len(self._sha_cache) > 128:
                self._sha_cache.clear()
            self._sha_cache[cache_key] = digest
        return digest

    def open_safe_file_for_read(self, raw_path: str) -> tuple[int, Path, os.stat_result]:
        target = _validate_safe_file_path(raw_path, protected_dirs=self.protected_dirs, must_exist=True)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError("not_regular_file")
            if int(st.st_nlink) != 1:
                raise PermissionError("hardlink_forbidden")
            return fd, target, st
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def handle_upload_init(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        raw_path = str(payload.get("path") or "").strip("\r\n")
        try:
            target = _validate_safe_file_path(raw_path, protected_dirs=self.protected_dirs, must_exist=False)
            _check_write_protection(
                target,
                write_protected_dirs=self.write_protected_dirs,
                write_protected_files=self.write_protected_files,
            )
        except PermissionError as exc:
            return 403, {"ok": False, "error": str(exc)}
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}

        overwrite = bool(payload.get("overwrite", False))
        if target.exists() and not overwrite:
            return 409, {"ok": False, "error": "target_exists", "path": str(target)}

        raw_total = payload.get("total_size") if payload.get("total_size") is not None else payload.get("total_bytes")
        total_size: int | None = None
        if raw_total is not None:
            try:
                total_size = int(raw_total)
            except (TypeError, ValueError):
                return 400, {"ok": False, "error": "invalid_total_size"}
            if total_size < 0:
                return 400, {"ok": False, "error": "negative_total_size"}
            if total_size > self.max_file_bytes:
                return 413, {"ok": False, "error": "file_too_large"}

        raw_sha = payload.get("sha256")
        expected_sha: str | None = None
        if raw_sha is not None and str(raw_sha).strip():
            cand = str(raw_sha).strip().lower()
            if not _SHA256_RE.match(cand):
                return 400, {"ok": False, "error": "invalid_sha256"}
            expected_sha = cand

        now = time.monotonic()
        with self._lock:
            self._cleanup_expired_locked(now)
            if len(self._sessions) >= MAX_ACTIVE_UPLOADS:
                return 429, {"ok": False, "error": "too_many_active_uploads"}
            used = self._total_staging_bytes_locked()
            if used + (total_size or 0) > MAX_TOTAL_STAGING_BYTES:
                return 507, {"ok": False, "error": "staging_quota_exceeded"}
            upload_id = secrets.token_hex(12)
            sess_dir = self.staging_dir / upload_id
            sess_dir.mkdir(parents=True, exist_ok=True)
            part_path = sess_dir / "part.bin"
            part_path.write_bytes(b"")
            self._sessions[upload_id] = _UploadSession(
                upload_id=upload_id,
                target_path=target,
                part_path=part_path,
                total_size=total_size,
                expected_sha256=expected_sha,
                overwrite=overwrite,
                created_mono=now,
                received_bytes=0,
            )
        return 200, {
            "ok": True,
            "upload_id": upload_id,
            "max_chunk_bytes": self.max_chunk_bytes,
            "target_path": str(target),
            "expires_in": int(UPLOAD_TTL_S),
        }

    @staticmethod
    def _sha256_file_slice(path: Path, offset: int, length: int) -> str:
        h = hashlib.sha256()
        rem = length
        with open(path, "rb") as fp:
            fp.seek(offset)
            while rem > 0:
                buf = fp.read(min(STREAM_CHUNK_BYTES, rem))
                if not buf:
                    break
                h.update(buf)
                rem -= len(buf)
        return h.hexdigest()

    def handle_upload_chunk(self, handler: BaseHTTPRequestHandler, upload_id: str, raw_query: str) -> tuple[int, dict[str, Any], bool]:
        if not _UPLOAD_ID_RE.match(upload_id):
            return 400, {"ok": False, "error": "invalid_upload_id"}, True
        qs = urllib.parse.parse_qs(raw_query)
        raw_off = (qs.get("offset", [""])[0] or "").strip()
        try:
            offset = int(raw_off) if raw_off != "" else 0
            if offset < 0:
                raise ValueError("neg")
        except ValueError:
            return 400, {"ok": False, "error": "invalid_offset"}, True

        raw_cl = handler.headers.get("Content-Length")
        try:
            cl = int(str(raw_cl).strip()) if raw_cl is not None else 0
            if cl < 0:
                raise ValueError("neg")
        except ValueError:
            return 400, {"ok": False, "error": "invalid_content_length"}, True

        if cl > self.max_chunk_bytes:
            return 413, {"ok": False, "error": "chunk_too_large"}, True

        now = time.monotonic()
        with self._lock:
            self._cleanup_expired_locked(now)
            sess = self._sessions.get(upload_id)
            if sess is None:
                return 404, {"ok": False, "error": "upload_session_not_found"}, True
            prev_size = sess.received_bytes
            if offset < prev_size and (offset + cl) <= prev_size and cl > 0:
                # Idempotent prefix/chunk retry (covers halved retries): verify incoming SHA-256 matches staged bytes
                inc_h = hashlib.sha256()
                rem = cl
                try:
                    while rem > 0:
                        buf = handler.rfile.read(min(STREAM_CHUNK_BYTES, rem))
                        if not buf:
                            return 400, {"ok": False, "error": "incomplete_chunk_body"}, True
                        inc_h.update(buf)
                        rem -= len(buf)
                    existing_sha = self._sha256_file_slice(sess.part_path, offset, cl)
                except OSError as exc:
                    return 500, {"ok": False, "error": f"chunk_verify_error:{exc}"}, True
                if hmac.compare_digest(existing_sha, inc_h.hexdigest()):
                    return 200, {
                        "ok": True,
                        "upload_id": upload_id,
                        "offset": offset,
                        "written": 0,
                        "received_bytes": prev_size,
                        "idempotent_replay": True,
                    }, False
                return 409, {
                    "ok": False,
                    "error": "chunk_retry_mismatch",
                    "expected_offset": prev_size,
                }, True
            if offset != prev_size:
                return 400, {"ok": False, "error": "non_sequential_offset", "expected_offset": prev_size}, True
            if prev_size + cl > self.max_file_bytes:
                return 413, {"ok": False, "error": "file_too_large"}, True
            if sess.total_size is not None and prev_size + cl > sess.total_size:
                return 400, {"ok": False, "error": "exceeds_declared_total_size"}, True

            written = 0
            try:
                with open(sess.part_path, "r+b") as fp:
                    fp.seek(prev_size)
                    rem = cl
                    while rem > 0:
                        buf = handler.rfile.read(min(STREAM_CHUNK_BYTES, rem))
                        if not buf:
                            fp.truncate(prev_size)
                            return 400, {"ok": False, "error": "incomplete_chunk_body"}, True
                        fp.write(buf)
                        written += len(buf)
                        rem -= len(buf)
                    fp.flush()
                    if self._total_staging_bytes_locked() > MAX_TOTAL_STAGING_BYTES:
                        fp.truncate(prev_size)
                        fp.flush()
                        return 507, {"ok": False, "error": "staging_quota_exceeded"}, True
            except OSError as exc:
                return 500, {"ok": False, "error": f"chunk_write_error:{exc}"}, True
            sess.received_bytes = prev_size + written
            return 200, {
                "ok": True,
                "upload_id": upload_id,
                "offset": offset,
                "written": written,
                "received_bytes": sess.received_bytes,
            }, False

    def handle_upload_complete(self, upload_id: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not _UPLOAD_ID_RE.match(upload_id):
            return 400, {"ok": False, "error": "invalid_upload_id"}
        now = time.monotonic()
        with self._lock:
            self._cleanup_expired_locked(now)
            sess = self._sessions.get(upload_id)
            if sess is None:
                return 404, {"ok": False, "error": "upload_session_not_found"}

            req_sha = str(payload.get("sha256") or "").strip().lower() or None
            if req_sha and not _SHA256_RE.match(req_sha):
                return 400, {"ok": False, "error": "invalid_sha256"}
            expected_sha = req_sha or sess.expected_sha256
            if req_sha and sess.expected_sha256 and req_sha != sess.expected_sha256:
                return 422, {"ok": False, "error": "sha256_mismatch"}

            # 64 KiB streaming SHA-256 verification
            h = hashlib.sha256()
            actual_size = 0
            try:
                with open(sess.part_path, "rb") as fp:
                    while True:
                        chunk = fp.read(STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        h.update(chunk)
                        actual_size += len(chunk)
            except OSError as exc:
                return 500, {"ok": False, "error": f"staging_read_error:{exc}"}

            actual_sha = h.hexdigest()
            if sess.total_size is not None and actual_size != sess.total_size:
                return 422, {"ok": False, "error": "size_mismatch", "expected": sess.total_size, "actual": actual_size}
            if expected_sha and actual_sha != expected_sha:
                return 422, {"ok": False, "error": "sha256_mismatch", "expected": expected_sha, "actual": actual_sha}

            # Second path firewall check right before atomic commit
            try:
                target = _validate_safe_file_path(str(sess.target_path), protected_dirs=self.protected_dirs, must_exist=False)
                _check_write_protection(
                    target,
                    write_protected_dirs=self.write_protected_dirs,
                    write_protected_files=self.write_protected_files,
                )
            except PermissionError as exc:
                return 403, {"ok": False, "error": str(exc)}
            except ValueError as exc:
                return 400, {"ok": False, "error": str(exc)}

            if target.exists() and not sess.overwrite:
                return 409, {"ok": False, "error": "target_exists", "path": str(target)}

            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_fd, tmp_name = tempfile.mkstemp(prefix=".gpc_commit_", suffix=".tmp", dir=str(target.parent))
            try:
                with os.fdopen(tmp_fd, "wb") as dst_fp, open(sess.part_path, "rb") as src_fp:
                    while True:
                        chunk = src_fp.read(STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        dst_fp.write(chunk)
                    dst_fp.flush()
                    os.fsync(dst_fp.fileno())
                os.replace(tmp_name, target)
            except Exception as exc:
                try:
                    if os.path.exists(tmp_name):
                        os.unlink(tmp_name)
                except OSError:
                    pass
                return 500, {"ok": False, "error": f"commit_failed:{exc}"}
            finally:
                self._sessions.pop(upload_id, None)
                shutil.rmtree(sess.part_path.parent, ignore_errors=True)

        return 200, {
            "ok": True,
            "upload_id": upload_id,
            "path": str(target),
            "size_bytes": actual_size,
            "sha256": actual_sha,
        }

    def handle_upload_delete(self, upload_id: str) -> tuple[int, dict[str, Any]]:
        if not _UPLOAD_ID_RE.match(upload_id):
            return 400, {"ok": False, "error": "invalid_upload_id"}
        with self._lock:
            sess = self._sessions.pop(upload_id, None)
        if sess is None:
            return 404, {"ok": False, "error": "upload_session_not_found"}
        shutil.rmtree(sess.part_path.parent, ignore_errors=True)
        return 200, {"ok": True, "upload_id": upload_id, "aborted": True}

    def write_chunk_bytes(self, upload_id: str, offset: int, raw_bytes: bytes) -> dict[str, Any]:
        """MCP FileTransfer helper: sequential chunk write (<= 2 MiB raw) sharing all upload guards."""
        if not _UPLOAD_ID_RE.match(upload_id):
            return {"ok": False, "error": "invalid_upload_id"}
        if offset < 0:
            return {"ok": False, "error": "invalid_offset"}
        if len(raw_bytes) > MCP_MAX_CHUNK_BYTES:
            return {"ok": False, "error": f"chunk_too_large:max={MCP_MAX_CHUNK_BYTES}"}

        now = time.monotonic()
        with self._lock:
            self._cleanup_expired_locked(now)
            sess = self._sessions.get(upload_id)
            if sess is None:
                return {"ok": False, "error": "upload_session_not_found"}
            try:
                prev_size = int(sess.part_path.stat().st_size) if sess.part_path.exists() else 0
            except OSError:
                prev_size = sess.received_bytes
            if offset < prev_size and (offset + len(raw_bytes)) <= prev_size and len(raw_bytes) > 0:
                try:
                    existing_sha = self._sha256_file_slice(sess.part_path, offset, len(raw_bytes))
                except OSError as exc:
                    return {"ok": False, "error": f"chunk_verify_error:{exc}"}
                incoming_sha = hashlib.sha256(raw_bytes).hexdigest()
                if hmac.compare_digest(existing_sha, incoming_sha):
                    return {
                        "ok": True,
                        "upload_id": upload_id,
                        "offset": offset,
                        "written": 0,
                        "received_bytes": prev_size,
                        "idempotent_replay": True,
                    }
                return {"ok": False, "error": "chunk_retry_mismatch", "expected_offset": prev_size}
            if offset != prev_size:
                return {"ok": False, "error": "non_sequential_offset", "expected_offset": prev_size, "got_offset": offset}
            if prev_size + len(raw_bytes) > self.max_file_bytes:
                return {"ok": False, "error": "file_too_large"}
            if sess.total_size is not None and (prev_size + len(raw_bytes)) > sess.total_size:
                return {"ok": False, "error": "exceeds_declared_total_size"}
            try:
                with open(sess.part_path, "r+b") as fp:
                    fp.seek(offset)
                    if raw_bytes:
                        fp.write(raw_bytes)
                    fp.flush()
                    if self._total_staging_bytes_locked() > MAX_TOTAL_STAGING_BYTES:
                        fp.truncate(prev_size)
                        fp.flush()
                        return {"ok": False, "error": "staging_quota_exceeded"}
            except OSError as exc:
                return {"ok": False, "error": f"chunk_write_error:{exc}"}
            sess.received_bytes = prev_size + len(raw_bytes)
            return {
                "ok": True,
                "upload_id": upload_id,
                "offset": offset,
                "written": len(raw_bytes),
                "received_bytes": sess.received_bytes,
            }

    def read_download_chunk(
        self,
        raw_path: str,
        offset: int = 0,
        max_bytes: int = MCP_MAX_CHUNK_BYTES,
    ) -> dict[str, Any]:
        """MCP FileTransfer helper: single-handle safe chunked read (<= 2 MiB raw) with SHA-256."""
        clean_raw = (raw_path or "").strip("\r\n")
        try:
            fd, target, st = self.open_safe_file_for_read(clean_raw)
        except FileNotFoundError as exc:
            return {"ok": False, "error": str(exc)}
        except PermissionError as exc:
            return {"ok": False, "error": str(exc)}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "error": f"open_failed:{exc}"}

        try:
            file_size = int(st.st_size)
            if offset < 0 or offset > file_size:
                return {"ok": False, "error": "offset_out_of_range", "total_size": file_size}
            file_sha = self._compute_file_sha256_streaming(fd, str(target), int(st.st_mtime_ns), file_size)
            if file_size == 0 or offset == file_size:
                return {
                    "ok": True,
                    "path": str(target),
                    "offset": offset,
                    "size_bytes": 0,
                    "total_size": file_size,
                    "eof": True,
                    "sha256": file_sha,
                    "data_b64": "",
                }
            clamped = max(1, min(MCP_MAX_CHUNK_BYTES, int(max_bytes)))
            want = min(clamped, file_size - offset)
            os.lseek(fd, offset, os.SEEK_SET)
            parts: list[bytes] = []
            remaining = want
            while remaining > 0:
                piece = os.read(fd, min(STREAM_CHUNK_BYTES, remaining))
                if not piece:
                    break
                parts.append(piece)
                remaining -= len(piece)
            data = b"".join(parts)
            return {
                "ok": True,
                "path": str(target),
                "offset": offset,
                "size_bytes": len(data),
                "total_size": file_size,
                "eof": (offset + len(data)) >= file_size,
                "sha256": file_sha,
                "data_b64": base64.b64encode(data).decode("ascii"),
            }
        except OSError as exc:
            return {"ok": False, "error": f"read_failed:{exc}"}
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def handle_download(self, handler: BaseHTTPRequestHandler, raw_query: str) -> None:
        qs = urllib.parse.parse_qs(raw_query)
        raw_path = (qs.get("path", [""])[0] or "").strip("\r\n")
        try:
            fd, target, st = self.open_safe_file_for_read(raw_path)
        except FileNotFoundError as exc:
            send_json_framed(handler, 404, {"ok": False, "error": str(exc)}, drain_before_send=True)
            return
        except PermissionError as exc:
            send_json_framed(handler, 403, {"ok": False, "error": str(exc)}, drain_before_send=True)
            return
        except ValueError as exc:
            send_json_framed(handler, 400, {"ok": False, "error": str(exc)}, drain_before_send=True)
            return
        except OSError as exc:
            send_json_framed(handler, 500, {"ok": False, "error": f"open_failed:{exc}"}, drain_before_send=True)
            return

        try:
            file_size = int(st.st_size)
            range_hdr = (handler.headers.get("Range") or "").strip()
            if range_hdr:
                try:
                    byte_range = _parse_single_byte_range(range_hdr, file_size)
                except ValueError:
                    file_sha = self._compute_file_sha256_streaming(fd, str(target), int(st.st_mtime_ns), file_size)
                    send_json_framed(
                        handler,
                        416,
                        {"ok": False, "error": "range_not_satisfiable", "size_bytes": file_size},
                        extra_headers={
                            "Content-Range": f"bytes */{file_size}",
                            "Accept-Ranges": "bytes",
                            "X-File-SHA256": file_sha,
                        },
                        drain_before_send=True,
                    )
                    return
                assert byte_range is not None
                start, end = byte_range
                status_code = 206
                send_len = end - start + 1
            else:
                start = 0
                end = max(0, file_size - 1)
                status_code = 200
                send_len = file_size

            file_sha = self._compute_file_sha256_streaming(fd, str(target), int(st.st_mtime_ns), file_size)
            ascii_name = re.sub(r"[^A-Za-z0-9._\-]", "_", target.name) or "download.bin"
            utf8_name = urllib.parse.quote(target.name, safe="")

            handler.close_connection = True
            handler.send_response(status_code)
            handler.send_header("Content-Type", "application/octet-stream")
            handler.send_header("Content-Length", str(send_len))
            handler.send_header("Accept-Ranges", "bytes")
            if status_code == 206:
                handler.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
            handler.send_header("Content-Disposition", f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{utf8_name}")
            handler.send_header("X-File-SHA256", file_sha)
            handler.send_header("X-Content-Type-Options", "nosniff")
            handler.send_header("Cache-Control", "no-store")
            handler.send_header("Content-Encoding", "identity")
            handler.send_header("Connection", "close")
            handler.end_headers()

            if send_len > 0:
                os.lseek(fd, start, os.SEEK_SET)
                rem = send_len
                try:
                    while rem > 0:
                        chunk = os.read(fd, min(STREAM_CHUNK_BYTES, rem))
                        if not chunk:
                            break
                        handler.wfile.write(chunk)
                        rem -= len(chunk)
                    handler.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


class BuiltinWindowsMcpServer:
    """Loopback-only StreamableHTTP MCP + /files/* transfer server built into Gemini PC Core."""

    def __init__(
        self,
        *,
        access_token: str | None = None,
        staging_dir: Path | str | None = None,
        state_dir: Path | str | None = None,
        ext_ws_port: int | None = None,
        protected_dirs: list[Path | str] | None = None,
        write_protected_dirs: list[Path | str] | None = None,
        write_protected_files: list[Path | str] | None = None,
    ) -> None:
        self._access_token = (access_token or "").strip() or ("bpc_" + secrets.token_urlsafe(24))
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0
        self._sessions: OrderedDict[str, float] = OrderedDict()
        self._sessions_max_entries: int = 512
        self._sessions_ttl_s: float = 86400.0
        self._lock = threading.RLock()
        self._idem_lock = threading.Lock()
        self._idem_cache: dict[tuple[str, str], dict[str, Any]] = {}
        self.idem_ttl_s: float = 120.0
        self.idem_max_entries: int = 128
        self.idem_wait_s: float = 15.0
        base_state = (
            Path(state_dir)
            if state_dir is not None
            else (Path(staging_dir).parent if staging_dir else Path(tempfile.gettempdir()) / "gemini_pc_core_state")
        )
        tx_hist_dir = base_state / "tx_history"
        eff_protected = list(protected_dirs or [])
        eff_protected.append(tx_hist_dir)
        eff_protected.append(base_state / "state")
        self.file_transfer = BuiltinFileTransferManager(
            staging_dir=staging_dir,
            protected_dirs=eff_protected,
            write_protected_dirs=write_protected_dirs,
            write_protected_files=write_protected_files,
        )
        self.snapshot_store = TxSnapshotStore(tx_hist_dir)
        self.shell_manager = ShellTaskManager()
        self.desktop = DesktopController()
        self.agy_manager = AgyCliManager()
        self.default_browser_route: str = "auto"
        self.browser_cdp = CdpBrowserController(state_dir=base_state)
        eff_ws_port = DEFAULT_EXT_WS_PORT if ext_ws_port is None else int(ext_ws_port)
        self.browser_ext = ExtensionBrowserBridge(state_dir=base_state, ws_port=eff_ws_port)

    def apply_tuning(self, values: dict[str, Any]) -> None:
        """Hot-apply bounded station idempotency, file transfer, Gold agy CLI & Browser limits."""
        if "station.idempotency_ttl_s" in values:
            self.idem_ttl_s = max(10.0, float(values["station.idempotency_ttl_s"]))
        if "station.idempotency_max_entries" in values:
            self.idem_max_entries = max(16, int(values["station.idempotency_max_entries"]))
        if "station.idempotency_wait_s" in values:
            self.idem_wait_s = max(1.0, float(values["station.idempotency_wait_s"]))
        if "station.file_read_max_scan_mib" in values:
            self.file_transfer.file_read_max_scan_bytes = max(
                65536, int(float(values["station.file_read_max_scan_mib"]) * 1024 * 1024)
            )
        if "station.max_upload_file_mib" in values:
            self.file_transfer.max_file_bytes = max(
                16 * 1024 * 1024, int(int(values["station.max_upload_file_mib"]) * 1024 * 1024)
            )
        if "proxy.upload_max_body_mib" in values:
            upload_mib = max(2.0, min(64.0, float(values["proxy.upload_max_body_mib"])))
            self.file_transfer.max_chunk_bytes = max(65536, int(upload_mib * 1024 * 1024) - 65536)
        self.agy_manager.apply_tuning(values)
        if "browser.default_route" in values:
            br = str(values["browser.default_route"] or "auto").strip().lower()
            if br in ("auto", "extension", "cdp"):
                self.default_browser_route = br
        self.browser_cdp.apply_tuning(values)
        self.browser_ext.apply_tuning(values)

    @property
    def access_token(self) -> str:
        with self._lock:
            return self._access_token

    def rotate_access_token(self, new_token: str | None = None) -> str:
        """Atomically rotate the built-in access token and invalidate prior sessions & idempotency entries."""
        tok = (new_token or "").strip() or ("bpc_" + secrets.token_urlsafe(24))
        with self._lock:
            self._access_token = tok
            self._sessions.clear()
        with self._idem_lock:
            self._idem_cache.clear()
        return tok

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}" if self.port else ""

    def start(self) -> int:
        if self._httpd is not None:
            return self.port
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                parent._handle(self, "GET")

            def do_POST(self) -> None:
                parent._handle(self, "POST")

            def do_PUT(self) -> None:
                parent._handle(self, "PUT")

            def do_DELETE(self) -> None:
                parent._handle(self, "DELETE")

        class _Reusable(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = (os.name != "nt")

            def server_bind(self) -> None:
                if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                super().server_bind()

        self._httpd = _Reusable(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="builtin-win-mcp",
            daemon=True,
        )
        self._thread.start()
        try:
            self.browser_ext.start()
        except OSError:
            # Coexistence fallback (F9): if default 18098 is already held by another instance, bind ephemeral port
            try:
                self.browser_ext.ws_port = 0
                self.browser_ext.start()
            except OSError:
                pass
        return self.port

    def stop(self) -> None:
        try:
            self.desktop.release_all_latches()
        except Exception:
            pass
        try:
            self.shell_manager.kill_all()
        except Exception:
            pass
        try:
            self.agy_manager.cancel_all()
        except Exception:
            pass
        try:
            self.browser_ext.stop()
        except Exception:
            pass
        try:
            self.browser_cdp.close_browser()
        except Exception:
            pass
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except OSError:
                pass
            self._httpd = None
            self.port = 0

    def _public_origin(self, handler: BaseHTTPRequestHandler) -> str:
        proto = (handler.headers.get("X-Forwarded-Proto") or "http").strip().lower()
        host = (handler.headers.get("X-Forwarded-Host") or handler.headers.get("Host") or f"127.0.0.1:{self.port}").strip()
        return f"{proto}://{host}"

    def _check_bearer_auth(self, handler: BaseHTTPRequestHandler) -> bool:
        auth = (handler.headers.get("Authorization") or "").strip()
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        if not bearer or not hmac.compare_digest(bearer, self.access_token):
            origin = self._public_origin(handler)
            send_json_framed(
                handler,
                401,
                {"detail": "Invalid token"},
                extra_headers={
                    "WWW-Authenticate": (
                        f'Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource/mcp", scope="mcp"'
                    )
                },
                drain_before_send=True,
            )
            return False
        return True

    def _handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        parsed_req = urllib.parse.urlsplit(handler.path or "/")
        path = parsed_req.path or "/"
        raw_query = parsed_req.query or ""

        if method == "GET" and path == "/health":
            agy_st = self.agy_manager.status()
            ext_st = self.browser_ext.status()
            send_json_framed(
                handler,
                200,
                {
                    "ok": True,
                    "version": BUILTIN_VERSION,
                    "engine": "builtin_native_windows",
                    "subsystems": {
                        "desktop": {"ok": True},
                        "files": {"ok": True},
                        "shell": {"ok": True},
                        "agy": {"ok": True, "installed": bool(agy_st.get("installed"))},
                        "browser": {
                            "ok": True,
                            "ext_connected": bool(ext_st.get("connected")),
                            "ext_ws_port": int(ext_st.get("ws_port") or 0),
                            "cdp_port": int(self.browser_cdp.cdp_port),
                        },
                    },
                },
                drain_before_send=True,
            )
            return

        if method == "GET" and path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
            origin = self._public_origin(handler)
            send_json_framed(
                handler,
                200,
                {
                    "resource": f"{origin}/mcp",
                    "authorization_servers": [origin],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["mcp"],
                },
                drain_before_send=True,
            )
            return

        # Built-in /files/* zero-memory-spike transfer endpoints (1:1 aligned with PC Bridge protocol)
        if path == "/files/download" and method == "GET":
            if not self._check_bearer_auth(handler):
                return
            self.file_transfer.handle_download(handler, raw_query)
            return

        if path == "/files/upload/init" and method == "POST":
            if not self._check_bearer_auth(handler):
                return
            body, err_code, err_reason, force_close = read_bounded_body(handler)
            if err_code is not None:
                send_json_framed(handler, err_code, {"ok": False, "error": err_reason}, force_close=force_close)
                return
            try:
                payload = json.loads((body or b"{}").decode("utf-8", "replace"))
                if not isinstance(payload, dict):
                    raise ValueError("dict_required")
            except ValueError:
                send_json_framed(handler, 400, {"ok": False, "error": "invalid_json"})
                return
            code, res_obj = self.file_transfer.handle_upload_init(payload)
            send_json_framed(handler, code, res_obj)
            return

        if path.startswith("/files/upload/"):
            parts = path.strip("/").split("/")
            if len(parts) == 4 and parts[3] == "chunk" and method == "PUT":
                if not self._check_bearer_auth(handler):
                    return
                code, res_obj, fc = self.file_transfer.handle_upload_chunk(handler, parts[2], raw_query)
                send_json_framed(handler, code, res_obj, force_close=fc)
                return
            if len(parts) == 4 and parts[3] == "complete" and method == "POST":
                if not self._check_bearer_auth(handler):
                    return
                body, err_code, err_reason, force_close = read_bounded_body(handler)
                if err_code is not None:
                    send_json_framed(handler, err_code, {"ok": False, "error": err_reason}, force_close=force_close)
                    return
                payload = {}
                if body:
                    try:
                        parsed_p = json.loads(body.decode("utf-8", "replace"))
                        if isinstance(parsed_p, dict):
                            payload = parsed_p
                    except ValueError:
                        send_json_framed(handler, 400, {"ok": False, "error": "invalid_json"})
                        return
                code, res_obj = self.file_transfer.handle_upload_complete(parts[2], payload)
                send_json_framed(handler, code, res_obj)
                return
            if len(parts) == 3 and method == "DELETE":
                if not self._check_bearer_auth(handler):
                    return
                code, res_obj = self.file_transfer.handle_upload_delete(parts[2])
                send_json_framed(handler, code, res_obj, drain_before_send=True)
                return

        if method == "POST" and path == "/mcp":
            if not self._check_bearer_auth(handler):
                return

            body, err_code, err_reason, force_close = read_bounded_body(handler)
            if err_code is not None:
                send_json_framed(handler, err_code, {"ok": False, "error": err_reason}, force_close=force_close)
                return
            try:
                msg = json.loads((body or b"{}").decode("utf-8", "replace"))
            except ValueError:
                send_json_framed(handler, 400, {"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}})
                return

            req_id = msg.get("id")
            rpc_method = str(msg.get("method") or "")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            extra_headers: dict[str, str] = {}

            if rpc_method == "initialize":
                sid = "bwin_" + secrets.token_hex(12)
                now_s = time.monotonic()
                with self._lock:
                    expired_sids = [
                        k for k, ts in self._sessions.items() if (now_s - ts) > self._sessions_ttl_s
                    ]
                    for k in expired_sids:
                        self._sessions.pop(k, None)
                    while len(self._sessions) >= self._sessions_max_entries:
                        self._sessions.popitem(last=False)
                    self._sessions[sid] = now_s
                extra_headers["Mcp-Session-Id"] = sid
                send_json_framed(
                    handler,
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "gemini-pc-core-builtin", "version": BUILTIN_VERSION},
                        },
                    },
                    extra_headers=extra_headers,
                )
                return

            if rpc_method == "notifications/initialized":
                send_json_framed(handler, 200, {"ok": True})
                return

            if rpc_method == "tools/list":
                send_json_framed(handler, 200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_CATALOG}})
                return

            if rpc_method == "tools/call":
                tname = str(params.get("name") or "")
                targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                raw_idem = (handler.headers.get("X-Idempotency-Key") or "").strip()
                valid_idem = (
                    raw_idem
                    if (8 <= len(raw_idem) <= 128 and all(33 <= ord(ch) <= 126 for ch in raw_idem))
                    else ""
                )
                if not valid_idem:
                    out = execute_builtin_tool(
                        tname,
                        targs,
                        file_manager=self.file_transfer,
                        snapshot_store=self.snapshot_store,
                        shell_manager=self.shell_manager,
                        desktop=self.desktop,
                        agy_manager=self.agy_manager,
                        browser_cdp=self.browser_cdp,
                        browser_ext=self.browser_ext,
                        default_browser_route=self.default_browser_route,
                    )
                    send_json_framed(
                        handler,
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}],
                                "isError": not bool(out.get("ok")),
                            },
                        },
                    )
                    return

                auth_raw = (handler.headers.get("Authorization") or "").strip()
                idem_cache_key = (hashlib.sha256(auth_raw.encode("utf-8")).hexdigest()[:16], valid_idem)
                req_fp = hashlib.sha256(
                    json.dumps({"tool": tname, "args": targs}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()[:32]
                now_m = time.monotonic()
                wait_ev: threading.Event | None = None
                entry: dict[str, Any] | None = None
                replayed_out: dict[str, Any] | None = None
                payload_mismatch = False
                with self._idem_lock:
                    ttl_s = float(self.idem_ttl_s)
                    max_ent = int(self.idem_max_entries)
                    expired_keys = [
                        k for k, v in self._idem_cache.items() if v.get("done") and (now_m - float(v.get("ts", 0.0))) > ttl_s
                    ]
                    for k in expired_keys:
                        self._idem_cache.pop(k, None)
                    existing = self._idem_cache.get(idem_cache_key)
                    if existing is not None:
                        if existing.get("req_fp") != req_fp:
                            payload_mismatch = True
                        elif existing.get("done"):
                            replayed_out = existing.get("out")
                        else:
                            wait_ev = existing.get("event")
                    else:
                        if len(self._idem_cache) >= max_ent:
                            done_items = [(k, float(v.get("ts", 0.0))) for k, v in self._idem_cache.items() if v.get("done")]
                            if done_items:
                                done_items.sort(key=lambda x: x[1])
                                self._idem_cache.pop(done_items[0][0], None)
                        entry = {"done": False, "event": threading.Event(), "ts": now_m, "out": None, "req_fp": req_fp}
                        self._idem_cache[idem_cache_key] = entry

                if payload_mismatch:
                    send_json_framed(
                        handler,
                        409,
                        {"ok": False, "error": "idempotency_key_payload_mismatch"},
                    )
                    return

                if replayed_out is not None:
                    send_json_framed(
                        handler,
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [{"type": "text", "text": json.dumps(replayed_out, ensure_ascii=False)}],
                                "isError": not bool(replayed_out.get("ok")),
                            },
                        },
                        extra_headers={"X-Idempotency-Replayed": "true"},
                    )
                    return

                if wait_ev is not None:
                    wait_ev.wait(timeout=max(1.0, float(self.idem_wait_s)))
                    with self._idem_lock:
                        after = self._idem_cache.get(idem_cache_key)
                        if after is not None and after.get("done"):
                            replayed_out = after.get("out")
                    if replayed_out is not None:
                        send_json_framed(
                            handler,
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "content": [{"type": "text", "text": json.dumps(replayed_out, ensure_ascii=False)}],
                                    "isError": not bool(replayed_out.get("ok")),
                                },
                            },
                            extra_headers={"X-Idempotency-Replayed": "true"},
                        )
                        return
                    send_json_framed(
                        handler,
                        409,
                        {"ok": False, "error": "idempotency_key_in_flight"},
                    )
                    return

                assert entry is not None
                try:
                    out = execute_builtin_tool(
                        tname,
                        targs,
                        file_manager=self.file_transfer,
                        snapshot_store=self.snapshot_store,
                        shell_manager=self.shell_manager,
                        desktop=self.desktop,
                        agy_manager=self.agy_manager,
                        browser_cdp=self.browser_cdp,
                        browser_ext=self.browser_ext,
                        default_browser_route=self.default_browser_route,
                    )
                except Exception:
                    with self._idem_lock:
                        if self._idem_cache.get(idem_cache_key) is entry:
                            self._idem_cache.pop(idem_cache_key, None)
                    entry["event"].set()
                    raise
                with self._idem_lock:
                    entry["out"] = out
                    entry["done"] = True
                    entry["ts"] = time.monotonic()
                entry["event"].set()
                send_json_framed(
                    handler,
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}],
                            "isError": not bool(out.get("ok")),
                        },
                    },
                )
                return

            send_json_framed(
                handler,
                200,
                {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {rpc_method}"}},
            )
            return

        send_json_framed(handler, 404, {"ok": False, "error": "not_found"}, drain_before_send=True)
