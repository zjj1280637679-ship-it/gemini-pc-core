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

def _read_version() -> str:
    vp = Path(__file__).resolve().parent.parent / "VERSION"
    return vp.read_text(encoding="utf-8").strip() if vp.is_file() else "0.0.0"


BUILTIN_VERSION = f"{_read_version()}-builtin"

TOOLS_CATALOG: list[dict[str, Any]] = [
    {
        "name": "Info",
        "description": "Read-only system summary: OS, hostname, desktop path, CPU/RAM, active window title.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "Observe",
        "description": "Read-only list of visible top-level Windows desktop windows (title, PID, bounds) and foreground window.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "default": 25}},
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
        "name": "FileSearch",
        "description": "List or glob-search files inside a directory (bounded to 100 results).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string"},
                "pattern": {"type": "string", "default": "*"},
                "recursive": {"type": "boolean", "default": False},
            },
            "required": ["directory"],
        },
    },
    {
        "name": "FileWrite",
        "description": "Atomically write UTF-8 text to a local file (W1 reversible).",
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
        "name": "Shell",
        "description": "Run a bounded non-interactive PowerShell command on this PC.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "cwd": {"type": "string"},
                "timeout_s": {"type": "number", "default": 20},
            },
            "required": ["command"],
        },
    },
    {
        "name": "Act",
        "description": "Desktop actions: open_url (https/http only), focus_window (by title substring), or launch_app (any valid executable/app with optional args, shell=False).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["open_url", "focus_window", "launch_app"]},
                "url": {"type": "string"},
                "title_contains": {"type": "string"},
                "app": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["action"],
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
]


def _win32_visible_windows(limit: int = 25) -> tuple[str, list[dict[str, Any]]]:
    """Enumerate visible top-level windows using native Windows user32.dll (zero pip deps)."""
    if os.name != "nt":
        return "", []
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetForegroundWindow.restype = ctypes.wintypes.HWND
    user32.GetWindowTextLengthW.argtypes = [ctypes.wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [ctypes.wintypes.HWND, ctypes.c_wchar_p, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.IsWindowVisible.argtypes = [ctypes.wintypes.HWND]
    user32.IsWindowVisible.restype = ctypes.wintypes.BOOL
    user32.GetWindowRect.argtypes = [ctypes.wintypes.HWND, ctypes.POINTER(ctypes.wintypes.RECT)]
    user32.GetWindowRect.restype = ctypes.wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [ctypes.wintypes.HWND, ctypes.POINTER(ctypes.wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = ctypes.wintypes.DWORD

    def _title_of(hwnd: Any) -> str:
        n = user32.GetWindowTextLengthW(hwnd)
        if n <= 0:
            return ""
        buf = ctypes.create_unicode_buffer(n + 1)
        user32.GetWindowTextW(hwnd, buf, n + 1)
        return buf.value.strip()

    fg_hwnd = user32.GetForegroundWindow()
    fg_title = _title_of(fg_hwnd) if fg_hwnd else ""
    results: list[dict[str, Any]] = []

    enum_proc_t = ctypes.WINFUNCTYPE(ctypes.wintypes.BOOL, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM)

    def _cb(hwnd: Any, _lparam: Any) -> bool:
        if len(results) >= limit:
            return False
        if not user32.IsWindowVisible(hwnd):
            return True
        title = _title_of(hwnd)
        if not title:
            return True
        rect = ctypes.wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        pid = ctypes.wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        w = max(0, int(rect.right - rect.left))
        h = max(0, int(rect.bottom - rect.top))
        if w < 10 or h < 10:
            return True
        results.append(
            {
                "hwnd": int(hwnd),
                "pid": int(pid.value),
                "title": title[:160],
                "bounds": {"x": int(rect.left), "y": int(rect.top), "w": w, "h": h},
                "foreground": bool(hwnd == fg_hwnd),
            }
        )
        return True

    user32.EnumWindows(enum_proc_t(_cb), 0)
    return fg_title, results


def _win32_focus_window(title_contains: str) -> dict[str, Any]:
    needle = (title_contains or "").strip().lower()
    if not needle:
        return {"ok": False, "error": "title_contains_required"}
    if os.name != "nt":
        return {"ok": False, "error": "windows_only"}
    _, wins = _win32_visible_windows(limit=60)
    match = next((w for w in wins if needle in w["title"].lower()), None)
    if not match:
        return {"ok": False, "error": f"window_not_found:{title_contains}"}
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    hwnd = ctypes.wintypes.HWND(match["hwnd"])
    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
    user32.SetForegroundWindow(hwnd)
    return {"ok": True, "focused": match["title"], "pid": match["pid"]}


def _win32_screen_size() -> dict[str, int]:
    if os.name != "nt":
        return {"width": 0, "height": 0}
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        return {"width": int(user32.GetSystemMetrics(0)), "height": int(user32.GetSystemMetrics(1))}
    except Exception:
        return {"width": 0, "height": 0}


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _win32_create_kill_on_close_job(proc_handle: int) -> int | None:
    """Create a Windows Job Object with KILL_ON_JOB_CLOSE and assign the process to it."""
    if os.name != "nt" or not proc_handle:
        return None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        k32.CreateJobObjectW.restype = ctypes.wintypes.HANDLE
        k32.SetInformationJobObject.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.wintypes.DWORD,
        ]
        k32.SetInformationJobObject.restype = ctypes.wintypes.BOOL
        k32.AssignProcessToJobObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.HANDLE]
        k32.AssignProcessToJobObject.restype = ctypes.wintypes.BOOL
        k32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
        k32.CloseHandle.restype = ctypes.wintypes.BOOL

        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok_set = k32.SetInformationJobObject(
            job,
            9,  # JobObjectExtendedLimitInformation
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok_set or not k32.AssignProcessToJobObject(job, ctypes.wintypes.HANDLE(proc_handle)):
            k32.CloseHandle(job)
            return None
        return int(job)
    except Exception:
        return None


def _win32_close_handle(handle: int | None) -> None:
    if os.name != "nt" or not handle:
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
        k32.CloseHandle.restype = ctypes.wintypes.BOOL
        k32.CloseHandle(ctypes.wintypes.HANDLE(handle))
    except Exception:
        pass


def _run_shell_bounded(argv: list[str], *, cwd: str | None, timeout_s: float) -> dict[str, Any]:
    """Run a shell command with temp-file redirection + Win32 Job Object tree kill on timeout.

    Avoids OS pipe inheritance deadlocks when a command spawns background child processes.
    """
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    out_path = ""
    err_path = ""
    job_handle: int | None = None
    proc: subprocess.Popen[Any] | None = None
    try:
        out_fd, out_path = tempfile.mkstemp(prefix="gpc_sh_out_", suffix=".tmp")
        err_fd, err_path = tempfile.mkstemp(prefix="gpc_sh_err_", suffix=".tmp")
        with os.fdopen(out_fd, "wb") as out_fp, os.fdopen(err_fd, "wb") as err_fp:
            proc = subprocess.Popen(
                argv,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=out_fp,
                stderr=err_fp,
                creationflags=creationflags,
            )
            if os.name == "nt":
                job_handle = _win32_create_kill_on_close_job(int(getattr(proc, "_handle", 0) or 0))
            try:
                rc = proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                if job_handle:
                    _win32_close_handle(job_handle)
                    job_handle = None
                if os.name == "nt":
                    try:
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                            capture_output=True,
                            timeout=5,
                            creationflags=creationflags,
                        )
                    except Exception:
                        pass
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
                return {"ok": False, "error": f"shell_timeout:{timeout_s}s"}

        if job_handle:
            _win32_close_handle(job_handle)
            job_handle = None

        stdout_text = ""
        stderr_text = ""
        try:
            with open(out_path, "rb") as fp:
                stdout_text = fp.read(65536).decode("utf-8", "replace")
        except OSError:
            pass
        try:
            with open(err_path, "rb") as fp:
                stderr_text = fp.read(65536).decode("utf-8", "replace")
        except OSError:
            pass
        return {
            "ok": rc == 0,
            "exit_code": int(rc),
            "stdout": stdout_text[:24000],
            "stderr": stderr_text[:8000],
        }
    except Exception as exc:
        return {"ok": False, "error": f"shell_error:{type(exc).__name__}:{exc}"}
    finally:
        if job_handle:
            _win32_close_handle(job_handle)
        for p_tmp in (out_path, err_path):
            if p_tmp:
                try:
                    if os.path.exists(p_tmp):
                        os.unlink(p_tmp)
                except OSError:
                    pass


def execute_builtin_tool(
    name: str,
    arguments: dict[str, Any],
    *,
    file_manager: BuiltinFileTransferManager | None = None,
) -> dict[str, Any]:
    """Execute one built-in native Windows tool cleanly and safely."""
    args = arguments if isinstance(arguments, dict) else {}

    if name == "Info":
        fg_title, wins = _win32_visible_windows(limit=10)
        desktop = str(Path.home() / "Desktop")
        return {
            "ok": True,
            "engine": "gemini-pc-core-builtin",
            "version": BUILTIN_VERSION,
            "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python": platform.python_version(),
            "cwd": os.getcwd(),
            "home": str(Path.home()),
            "desktop": desktop,
            "screen": _win32_screen_size(),
            "foreground_window": fg_title,
            "visible_windows_sample": len(wins),
        }

    if name == "Observe":
        lim = max(1, min(60, int(args.get("limit") or 25)))
        fg, wins = _win32_visible_windows(limit=lim)
        return {
            "ok": True,
            "screen": _win32_screen_size(),
            "foreground_window": fg,
            "windows": wins,
            "untrusted_ui_content": True,
        }

    fm = file_manager if file_manager is not None else BuiltinFileTransferManager()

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

    if name == "FileSearch":
        raw_d = str(args.get("directory") or "").strip("\r\n")
        if not raw_d or not raw_d.strip():
            return {"ok": False, "error": "directory_required"}
        try:
            d = _validate_safe_dir_path(raw_d, protected_dirs=fm.protected_dirs, allow_relative=True)
        except (FileNotFoundError, PermissionError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        pat = str(args.get("pattern") or "*").strip() or "*"
        pat_parts = re.split(r"[\\/]+", pat)
        if pat.startswith(("/", "\\")) or ":" in pat or ".." in pat_parts:
            return {"ok": False, "error": "invalid_search_pattern"}
        rec = bool(args.get("recursive", False))
        it = d.rglob(pat) if rec else d.glob(pat)
        items: list[dict[str, Any]] = []
        try:
            for entry in it:
                if len(items) >= 100:
                    break
                if not _is_under_dir(entry, d):
                    continue
                if not _is_safe_search_entry(entry, protected_dirs=fm.protected_dirs, block_workspace_secrets=False):
                    continue
                try:
                    st = entry.stat()
                    items.append(
                        {
                            "path": str(entry),
                            "is_dir": entry.is_dir(),
                            "size": int(st.st_size) if entry.is_file() else 0,
                        }
                    )
                except OSError:
                    continue
        except OSError:
            pass
        return {"ok": True, "directory": str(d.resolve()), "count": len(items), "items": items}

    if name == "FileWrite":
        raw_p = str(args.get("path") or "").strip("\r\n")
        if not raw_p or not raw_p.strip():
            return {"ok": False, "error": "path_required"}
        try:
            p = _validate_safe_file_path(
                raw_p,
                protected_dirs=fm.protected_dirs,
                must_exist=False,
                block_workspace_secrets=False,
                allow_relative=True,
            )
            _check_write_protection(
                p,
                write_protected_dirs=fm.write_protected_dirs,
                write_protected_files=fm.write_protected_files,
            )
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
        atomic_write_text(p, content)
        return {"ok": True, "path": str(p.resolve()), "bytes_written": len(content.encode("utf-8"))}

    if name == "Shell":
        cmd = str(args.get("command") or "").strip()
        if not cmd:
            return {"ok": False, "error": "command_required"}
        timeout_s = max(1.0, min(60.0, float(args.get("timeout_s") or 20.0)))
        cwd = str(args.get("cwd") or "").strip() or str(_default_work_dir())
        ps_exe = shutil.which("powershell") or "powershell.exe"
        return _run_shell_bounded(
            [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd],
            cwd=cwd,
            timeout_s=timeout_s,
        )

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
            return _win32_focus_window(str(args.get("title_contains") or ""))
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
        return {"ok": False, "error": f"unknown_act:{act}"}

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
        self.file_transfer = BuiltinFileTransferManager(
            staging_dir=staging_dir,
            protected_dirs=protected_dirs,
            write_protected_dirs=write_protected_dirs,
            write_protected_files=write_protected_files,
        )

    def apply_tuning(self, values: dict[str, Any]) -> None:
        """Hot-apply bounded station idempotency & file transfer limits."""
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
        return self.port

    def stop(self) -> None:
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
            send_json_framed(
                handler,
                200,
                {
                    "ok": True,
                    "version": BUILTIN_VERSION,
                    "engine": "builtin_native_windows",
                    "subsystems": {"desktop": {"ok": True}, "files": {"ok": True}, "shell": {"ok": True}},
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
                    out = execute_builtin_tool(tname, targs, file_manager=self.file_transfer)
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
                    out = execute_builtin_tool(tname, targs, file_manager=self.file_transfer)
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
