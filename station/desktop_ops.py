"""Silver Native Windows GUI, Zero-Pip PNG Capture, .NET UIA, Input & Latch Watchdog (`M28`).

Design invariants:
- 100% Python 3.10+ standard library + isolated `ctypes.WinDLL(..., use_last_error=True)`.
- Never mutates `ctypes.windll` global caches; safe to import on non-Windows hosts.
- Zero third-party pip dependencies: pure-stdlib PNG encoding (`struct` + `zlib`) using
  native slice BGRA->RGB conversion and automatic size downscaling under the 4 MiB MCP cap.
- On-demand bounded `.NET UIAutomationClient` snapshot (zero idle background PowerShell RAM).
- Mandatory background latch watchdog (`ttl_s <= 15.0s`) + `atexit` + explicit `release_all_latches()`
  so a dropped cloud tunnel can never leave a mouse button or modifier key stuck.
"""

from __future__ import annotations

import atexit
import base64
import csv
import ctypes
import ctypes.wintypes as wt
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Callable

from station.shell_ops import run_shell_bounded

MAX_LATCH_TTL_S = 15.0
DEFAULT_LATCH_TTL_S = 10.0
MAX_PNG_MCP_BYTES = 2_400_000  # Base64 ~3.2 MiB, safely under 4 MiB /mcp cap

VK_MAP: dict[str, int] = {
    "ctrl": 0x11, "control": 0x11, "lctrl": 0xA2, "rctrl": 0xA3,
    "shift": 0x10, "lshift": 0xA0, "rshift": 0xA1,
    "alt": 0x12, "menu": 0x12, "lalt": 0xA4, "ralt": 0xA5,
    "win": 0x5B, "lwin": 0x5B, "rwin": 0x5C, "apps": 0x5D,
    "enter": 0x0D, "return": 0x0D, "tab": 0x09, "esc": 0x1B, "escape": 0x1B,
    "space": 0x20, "backspace": 0x08, "bksp": 0x08, "delete": 0x2E, "del": 0x2E,
    "insert": 0x2D, "ins": 0x2D, "home": 0x24, "end": 0x23,
    "pageup": 0x21, "pgup": 0x21, "pagedown": 0x22, "pgdn": 0x22,
    "up": 0x26, "down": 0x28, "left": 0x25, "right": 0x27,
    "capslock": 0x14, "numlock": 0x90, "scrolllock": 0x91,
    "printscreen": 0x2C, "prtsc": 0x2C, "pause": 0x13,
    "+": 0xBB, "plus": 0xBB, "=": 0xBB, "equals": 0xBB,
    "-": 0xBD, "minus": 0xBD, "_": 0xBD,
    ",": 0xBC, "comma": 0xBC, "<": 0xBC,
    ".": 0xBE, "period": 0xBE, "dot": 0xBE, ">": 0xBE,
    "/": 0xBF, "slash": 0xBF, "?": 0xBF,
    ";": 0xBA, "semicolon": 0xBA, ":": 0xBA,
    "'": 0xDE, "quote": 0xDE,
    "[": 0xDB, "lbracket": 0xDB, "{": 0xDB,
    "]": 0xDD, "rbracket": 0xDD, "}": 0xDD,
    "\\": 0xDC, "backslash": 0xDC, "|": 0xDC,
    "`": 0xC0, "~": 0xC0, "backtick": 0xC0, "tilde": 0xC0,
    **{f"f{i}": 0x6F + i for i in range(1, 25)},
    **{c: ord(c.upper()) for c in "abcdefghijklmnopqrstuvwxyz0123456789"},
}

_MOUSE_BTN_FLAGS: dict[str, tuple[int, int]] = {
    "left": (0x0002, 0x0004),    # MOUSEEVENTF_LEFTDOWN / LEFTUP
    "right": (0x0008, 0x0010),   # MOUSEEVENTF_RIGHTDOWN / RIGHTUP
    "middle": (0x0020, 0x0040),  # MOUSEEVENTF_MIDDLEDOWN / MIDDLEUP
}


# ============================================================================
# Pure-Stdlib Zero-Pip PNG Encoder (BGRA Top-Down -> RGB PNG)
# ============================================================================

def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_bgra_to_png(
    bgra: bytes | bytearray | memoryview,
    width: int,
    height: int,
    *,
    max_width: int | None = None,
    compress_level: int = 6,
) -> tuple[bytes, int, int]:
    """Encode top-down 32-bit BGRA pixels into a valid 24-bit RGB PNG using pure stdlib."""
    w = int(width)
    h = int(height)
    if w <= 0 or h <= 0:
        raise ValueError("invalid_image_dimensions")
    expected = w * h * 4
    mv = memoryview(bgra)
    if len(mv) < expected:
        raise ValueError(f"bgra_buffer_too_small:got={len(mv)}:expected={expected}")

    step = 1
    if max_width is not None and int(max_width) > 0 and w > int(max_width):
        step = max(1, (w + int(max_width) - 1) // int(max_width))

    out_w = (w + step - 1) // step
    out_h = (h + step - 1) // step
    row_stride = w * 4
    pixel_stride = 4 * step

    raw_rows = bytearray(out_h * (1 + out_w * 3))
    out_row_len = 1 + out_w * 3
    dst_pos = 0
    for src_y in range(0, h, step):
        row_start = src_y * row_stride
        row_end = row_start + row_stride
        row_slice = mv[row_start:row_end]
        raw_rows[dst_pos] = 0  # PNG filter type 0 (None)
        rgb_base = dst_pos + 1
        rgb_end = dst_pos + out_row_len
        raw_rows[rgb_base:rgb_end:3] = row_slice[2::pixel_stride]
        raw_rows[rgb_base + 1 : rgb_end : 3] = row_slice[1::pixel_stride]
        raw_rows[rgb_base + 2 : rgb_end : 3] = row_slice[0::pixel_stride]
        dst_pos += out_row_len

    ihdr = struct.pack(">IIBBBBB", out_w, out_h, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=max(1, min(9, int(compress_level))))
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
    return png, out_w, out_h


def parse_hotkey(raw: str) -> list[int]:
    """Parse hotkey chord like 'Ctrl+Shift+S' or 'Ctrl++' into Win32 VK codes."""
    tokens: list[str] = []
    cur = ""
    for ch in (raw or "").strip():
        if ch == "+":
            if cur.strip():
                tokens.append(cur.strip().lower())
                cur = ""
            else:
                tokens.append("+")
        else:
            cur += ch
    if cur.strip():
        tokens.append(cur.strip().lower())
    if not tokens:
        raise ValueError("empty_hotkey")
    bad = next((k for k in tokens if k not in VK_MAP), None)
    if bad is not None:
        raise ValueError(f"unknown_key:{bad}")
    return [VK_MAP[k] for k in tokens]


# ============================================================================
# Isolated 64-bit Win32 Structures & Lazy DLL Binding
# ============================================================================

class _RECT(ctypes.Structure):
    _fields_ = [("left", wt.LONG), ("top", wt.LONG), ("right", wt.LONG), ("bottom", wt.LONG)]


class _MONITORINFOEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("rcMonitor", _RECT),
        ("rcWork", _RECT),
        ("dwFlags", wt.DWORD),
        ("szDevice", wt.WCHAR * 32),
    ]


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wt.DWORD),
        ("dwMemoryLoad", wt.DWORD),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wt.DWORD),
        ("biWidth", wt.LONG),
        ("biHeight", wt.LONG),
        ("biPlanes", wt.WORD),
        ("biBitCount", wt.WORD),
        ("biCompression", wt.DWORD),
        ("biSizeImage", wt.DWORD),
        ("biXPelsPerMeter", wt.LONG),
        ("biYPelsPerMeter", wt.LONG),
        ("biClrUsed", wt.DWORD),
        ("biClrImportant", wt.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", _BITMAPINFOHEADER), ("bmiColors", wt.DWORD * 3)]


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wt.LONG),
        ("dy", wt.LONG),
        ("mouseData", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wt.WORD),
        ("wScan", wt.WORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", wt.DWORD), ("wParamL", wt.WORD), ("wParamH", wt.WORD)]


class _INPUT_U(ctypes.Union):
    _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("hi", _HARDWAREINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", wt.DWORD), ("u", _INPUT_U)]


class _Win32Api:
    """Isolated per-module Win32 DLL bindings with explicit 64-bit argtypes/restype."""

    def __init__(self) -> None:
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.shcore: Any = None

        H, I, U, B, D, LP, HG = (
            wt.HWND,
            ctypes.c_int,
            wt.UINT,
            wt.BOOL,
            wt.DWORD,
            wt.LPARAM,
            wt.HGLOBAL,
        )
        HDC, HBITMAP, HGDIOBJ, HMONITOR = wt.HDC, wt.HBITMAP, wt.HGDIOBJ, wt.HMONITOR

        self.ENUM_WND_PROC = ctypes.WINFUNCTYPE(B, H, LP)
        self.ENUM_MON_PROC = ctypes.WINFUNCTYPE(B, HMONITOR, HDC, ctypes.POINTER(_RECT), LP)

        u32_sigs: dict[str, tuple[list[Any], Any]] = {
            "SetProcessDPIAware": ([], B),
            "GetSystemMetrics": ([I], I),
            "GetForegroundWindow": ([], H),
            "IsIconic": ([H], B),
            "IsWindow": ([H], B),
            "ShowWindow": ([H, I], B),
            "BringWindowToTop": ([H], B),
            "SetForegroundWindow": ([H], B),
            "AttachThreadInput": ([D, D, B], B),
            "IsWindowVisible": ([H], B),
            "GetWindowTextLengthW": ([H], I),
            "GetWindowTextW": ([H, wt.LPWSTR, I], I),
            "GetWindowRect": ([H, ctypes.POINTER(_RECT)], B),
            "GetWindowThreadProcessId": ([H, ctypes.POINTER(D)], D),
            "EnumWindows": ([self.ENUM_WND_PROC, LP], B),
            "EnumDisplayMonitors": ([HDC, ctypes.POINTER(_RECT), self.ENUM_MON_PROC, LP], B),
            "GetMonitorInfoW": ([HMONITOR, ctypes.c_void_p], B),
            "GetDC": ([H], HDC),
            "GetWindowDC": ([H], HDC),
            "ReleaseDC": ([H, HDC], I),
            "PrintWindow": ([H, HDC, U], B),
            "SetCursorPos": ([I, I], B),
            "SendInput": ([U, ctypes.POINTER(_INPUT), I], U),
            "OpenClipboard": ([H], B),
            "CloseClipboard": ([], B),
            "EmptyClipboard": ([], B),
            "IsClipboardFormatAvailable": ([U], B),
            "GetClipboardData": ([U], wt.HANDLE),
            "SetClipboardData": ([U, wt.HANDLE], wt.HANDLE),
        }
        for name, (at, rt) in u32_sigs.items():
            fn = getattr(self.user32, name)
            fn.argtypes, fn.restype = at, rt

        g32_sigs: dict[str, tuple[list[Any], Any]] = {
            "CreateCompatibleDC": ([HDC], HDC),
            "CreateCompatibleBitmap": ([HDC, I, I], HBITMAP),
            "SelectObject": ([HDC, HGDIOBJ], HGDIOBJ),
            "BitBlt": ([HDC, I, I, I, I, HDC, I, I, D], B),
            "GetDIBits": ([HDC, HBITMAP, U, U, ctypes.c_void_p, ctypes.POINTER(_BITMAPINFO), U], I),
            "DeleteObject": ([HGDIOBJ], B),
            "DeleteDC": ([HDC], B),
        }
        for name, (at, rt) in g32_sigs.items():
            fn = getattr(self.gdi32, name)
            fn.argtypes, fn.restype = at, rt

        k32_sigs: dict[str, tuple[list[Any], Any]] = {
            "GetCurrentThreadId": ([], D),
            "GlobalAlloc": ([U, ctypes.c_size_t], HG),
            "GlobalLock": ([HG], ctypes.c_void_p),
            "GlobalUnlock": ([HG], B),
            "GlobalFree": ([HG], HG),
            "GlobalMemoryStatusEx": ([ctypes.POINTER(_MEMORYSTATUSEX)], B),
        }
        for name, (at, rt) in k32_sigs.items():
            fn = getattr(self.kernel32, name)
            fn.argtypes, fn.restype = at, rt

        try:
            sh = ctypes.WinDLL("shcore", use_last_error=True)
            sh.SetProcessDpiAwareness.argtypes, sh.SetProcessDpiAwareness.restype = [I], ctypes.c_long
            sh.GetDpiForMonitor.argtypes = [HMONITOR, I, ctypes.POINTER(U), ctypes.POINTER(U)]
            sh.GetDpiForMonitor.restype = ctypes.c_long
            sh.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
            self.shcore = sh
        except Exception:
            try:
                self.user32.SetProcessDPIAware()
            except Exception:
                pass


_WIN32_LOCK = threading.Lock()
_WIN32_API: _Win32Api | None = None


def _get_win32() -> _Win32Api:
    global _WIN32_API
    if os.name != "nt":
        raise RuntimeError("windows_only")
    with _WIN32_LOCK:
        if _WIN32_API is None:
            _WIN32_API = _Win32Api()
        return _WIN32_API


# ============================================================================
# On-Demand .NET UIA Tree Script (Zero Idle Background PowerShell)
# ============================================================================

_UIA_ONE_SHOT_PS = r"""
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$OutputEncoding=[Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$ErrorActionPreference='SilentlyContinue'
$hv=[int64]{hwnd}
$md=[int]{max_depth}
$mn=[int]{max_nodes}
$w=[Windows.Automation.TreeWalker]::ControlViewWalker
$ns=New-Object Collections.ArrayList
function _wk($e,$d){{
  if($null -eq $e -or $d -gt $md -or $ns.Count -ge $mn){{return}}
  try{{
    $c=$e.Current
    $r=$c.BoundingRectangle
    $ok=(-not [double]::IsInfinity($r.X)) -and (-not [double]::IsNaN($r.X)) -and ($r.Width -gt 0) -and ($r.Height -gt 0)
    if($c.Name -or $c.AutomationId -or $ok){{
      $rc=if($ok){{@{{x=[int]$r.X;y=[int]$r.Y;w=[int]$r.Width;h=[int]$r.Height;cx=[int]($r.X+$r.Width/2);cy=[int]($r.Y+$r.Height/2)}}}}else{{$null}}
      [void]$ns.Add(@{{
        depth=$d
        name=$c.Name
        control_type=($c.ControlType.ProgrammaticName -replace '^ControlType\.','')
        automation_id=$c.AutomationId
        enabled=$c.IsEnabled
        rect=$rc
      }})
    }}
    $ch=$w.GetFirstChild($e)
    while($null -ne $ch -and $ns.Count -lt $mn){{
      _wk $ch ($d+1)
      $ch=$w.GetNextSibling($ch)
    }}
  }}catch{{}}
}}
try{{
  $h=[IntPtr]::new($hv)
  $rt=if($h -ne [IntPtr]::Zero){{[Windows.Automation.AutomationElement]::FromHandle($h)}}else{{[Windows.Automation.AutomationElement]::RootElement}}
  _wk $rt 0
  if($ns.Count -eq 0){{'[]'}}elseif($ns.Count -eq 1){{'['+($ns[0]|ConvertTo-Json -Depth 5 -Compress)+']'}}else{{$ns|ConvertTo-Json -Depth 5 -Compress}}
}}catch{{
  '{{"__error__":'+($_.Exception.Message|ConvertTo-Json -Compress)+'}}'
}}
"""


class DesktopController:
    """Silver built-in desktop perception, input, clipboard, diagnostics & latch watchdog."""

    def __init__(
        self,
        *,
        send_input_fn: Callable[[list[_INPUT]], None] | None = None,
        watchdog_interval_s: float = 0.25,
    ) -> None:
        self._obs_lock = threading.Lock()
        self._obs_epoch: int = 0
        self._clip_lock = threading.Lock()
        self._latch_lock = threading.Lock()
        self._held_buttons: dict[str, float] = {}  # button -> expire_mono
        self._held_keys: dict[int, tuple[str, float]] = {}  # vk -> (name, expire_mono)
        self._watchdog_started = False
        self._watchdog_stop = threading.Event()
        self._watchdog_interval_s = max(0.05, float(watchdog_interval_s))
        self._custom_send_input = send_input_fn
        atexit.register(self.release_all_latches)

    def next_obs_epoch(self) -> int:
        with self._obs_lock:
            self._obs_epoch += 1
            return self._obs_epoch

    def current_obs_epoch(self) -> int:
        with self._obs_lock:
            return self._obs_epoch

    # --- Low-level input dispatch ---

    def _dispatch_inputs(self, items: list[_INPUT]) -> None:
        if not items:
            return
        if self._custom_send_input is not None:
            self._custom_send_input(items)
            return
        api = _get_win32()
        arr = (_INPUT * len(items))(*items)
        sent = int(api.user32.SendInput(len(items), arr, ctypes.sizeof(_INPUT)))
        if sent != len(items):
            raise RuntimeError(f"send_input_partial:{sent}/{len(items)}:winerr={ctypes.get_last_error()}")

    @staticmethod
    def _mouse_abs_input(x: int, y: int, flags: int, mouse_data: int = 0) -> _INPUT:
        api = _get_win32()
        vx = int(api.user32.GetSystemMetrics(76))
        vy = int(api.user32.GetSystemMetrics(77))
        vw = int(api.user32.GetSystemMetrics(78))
        vh = int(api.user32.GetSystemMetrics(79))
        if vw <= 0 or vh <= 0:
            vx, vy = 0, 0
            vw = max(1, int(api.user32.GetSystemMetrics(0)))
            vh = max(1, int(api.user32.GetSystemMetrics(1)))
        nx = int(round((x - vx) * 65535.0 / max(1, vw - 1)))
        ny = int(round((y - vy) * 65535.0 / max(1, vh - 1)))
        nx = max(0, min(65535, nx))
        ny = max(0, min(65535, ny))
        return _INPUT(
            type=0,
            u=_INPUT_U(
                mi=_MOUSEINPUT(
                    dx=nx,
                    dy=ny,
                    mouseData=mouse_data & 0xFFFFFFFF,
                    dwFlags=flags | 0x8000 | 0x4000,  # ABSOLUTE | VIRTUALDESK
                    time=0,
                    dwExtraInfo=0,
                )
            ),
        )

    @staticmethod
    def _mouse_flag_input(flags: int, mouse_data: int = 0) -> _INPUT:
        return _INPUT(
            type=0,
            u=_INPUT_U(
                mi=_MOUSEINPUT(
                    dx=0,
                    dy=0,
                    mouseData=mouse_data & 0xFFFFFFFF,
                    dwFlags=flags,
                    time=0,
                    dwExtraInfo=0,
                )
            ),
        )

    @staticmethod
    def _key_vk_input(vk: int, *, keyup: bool = False) -> _INPUT:
        flags = 0x0002 if keyup else 0
        if vk in (0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E, 0x5B, 0x5C, 0xA3, 0xA5):
            flags |= 0x0001  # KEYEVENTF_EXTENDEDKEY
        return _INPUT(type=1, u=_INPUT_U(ki=_KEYBDINPUT(wVk=vk, wScan=0, dwFlags=flags, time=0, dwExtraInfo=0)))

    @staticmethod
    def _key_unicode_inputs(text: str) -> list[_INPUT]:
        out: list[_INPUT] = []
        raw = text.encode("utf-16-le")
        for i in range(0, len(raw), 2):
            code_unit = int.from_bytes(raw[i : i + 2], "little")
            out.append(_INPUT(type=1, u=_INPUT_U(ki=_KEYBDINPUT(wVk=0, wScan=code_unit, dwFlags=0x0004, time=0, dwExtraInfo=0))))
            out.append(_INPUT(type=1, u=_INPUT_U(ki=_KEYBDINPUT(wVk=0, wScan=code_unit, dwFlags=0x0006, time=0, dwExtraInfo=0))))
        return out

    # --- Latch Watchdog (<= 15s mandatory auto-release) ---

    def _ensure_watchdog_locked(self) -> None:
        if self._watchdog_started:
            return
        self._watchdog_started = True
        self._watchdog_stop.clear()
        threading.Thread(target=self._watchdog_loop, name="desktop-latch-watchdog", daemon=True).start()

    def _watchdog_loop(self) -> None:
        while not self._watchdog_stop.wait(timeout=self._watchdog_interval_s):
            self._sweep_expired_latches()

    def _sweep_expired_latches(self) -> int:
        now = time.monotonic()
        inputs: list[_INPUT] = []
        released = 0
        with self._latch_lock:
            exp_btns = [b for b, exp in self._held_buttons.items() if exp <= now]
            for b in exp_btns:
                self._held_buttons.pop(b, None)
                _, up_flag = _MOUSE_BTN_FLAGS[b]
                inputs.append(self._mouse_flag_input(up_flag))
                released += 1
            exp_keys = [vk for vk, (_, exp) in self._held_keys.items() if exp <= now]
            for vk in exp_keys:
                self._held_keys.pop(vk, None)
                inputs.append(self._key_vk_input(vk, keyup=True))
                released += 1
        if inputs:
            try:
                self._dispatch_inputs(inputs)
            except Exception:
                pass
        return released

    def pointer_press(
        self,
        *,
        button: str = "left",
        x: int | None = None,
        y: int | None = None,
        ttl_s: float = DEFAULT_LATCH_TTL_S,
    ) -> dict[str, Any]:
        btn = (button or "left").strip().lower()
        if btn not in _MOUSE_BTN_FLAGS:
            return {"ok": False, "error": f"invalid_button:{btn}"}
        ttl = max(0.2, min(MAX_LATCH_TTL_S, float(ttl_s)))
        down_flag, _ = _MOUSE_BTN_FLAGS[btn]
        try:
            items: list[_INPUT] = []
            if x is not None and y is not None:
                items.append(self._mouse_abs_input(int(x), int(y), 0x0001 | down_flag))
            else:
                items.append(self._mouse_flag_input(down_flag))
            self._dispatch_inputs(items)
        except Exception as exc:
            return {"ok": False, "error": f"pointer_press_failed:{exc}"}
        with self._latch_lock:
            self._held_buttons[btn] = time.monotonic() + ttl
            self._ensure_watchdog_locked()
        return {"ok": True, "action": "pointer_press", "button": btn, "ttl_s": ttl}

    def pointer_release(self, *, button: str = "left", x: int | None = None, y: int | None = None) -> dict[str, Any]:
        btn = (button or "left").strip().lower()
        if btn not in _MOUSE_BTN_FLAGS:
            return {"ok": False, "error": f"invalid_button:{btn}"}
        _, up_flag = _MOUSE_BTN_FLAGS[btn]
        with self._latch_lock:
            self._held_buttons.pop(btn, None)
        try:
            items: list[_INPUT] = []
            if x is not None and y is not None:
                items.append(self._mouse_abs_input(int(x), int(y), 0x0001 | up_flag))
            else:
                items.append(self._mouse_flag_input(up_flag))
            self._dispatch_inputs(items)
        except Exception as exc:
            return {"ok": False, "error": f"pointer_release_failed:{exc}"}
        return {"ok": True, "action": "pointer_release", "button": btn}

    def key_hold(self, *, key: str, ttl_s: float = DEFAULT_LATCH_TTL_S) -> dict[str, Any]:
        kname = (key or "").strip().lower()
        if kname not in VK_MAP:
            return {"ok": False, "error": f"unknown_key:{key}"}
        vk = VK_MAP[kname]
        ttl = max(0.2, min(MAX_LATCH_TTL_S, float(ttl_s)))
        try:
            self._dispatch_inputs([self._key_vk_input(vk, keyup=False)])
        except Exception as exc:
            return {"ok": False, "error": f"key_hold_failed:{exc}"}
        with self._latch_lock:
            self._held_keys[vk] = (kname, time.monotonic() + ttl)
            self._ensure_watchdog_locked()
        return {"ok": True, "action": "key_hold", "key": kname, "ttl_s": ttl}

    def key_release(self, *, key: str) -> dict[str, Any]:
        kname = (key or "").strip().lower()
        if kname not in VK_MAP:
            return {"ok": False, "error": f"unknown_key:{key}"}
        vk = VK_MAP[kname]
        with self._latch_lock:
            self._held_keys.pop(vk, None)
        try:
            self._dispatch_inputs([self._key_vk_input(vk, keyup=True)])
        except Exception as exc:
            return {"ok": False, "error": f"key_release_failed:{exc}"}
        return {"ok": True, "action": "key_release", "key": kname}

    def release_all_latches(self) -> dict[str, Any]:
        inputs: list[_INPUT] = []
        btns: list[str] = []
        keys: list[str] = []
        with self._latch_lock:
            for b in list(self._held_buttons.keys()):
                self._held_buttons.pop(b, None)
                btns.append(b)
                _, up_flag = _MOUSE_BTN_FLAGS[b]
                inputs.append(self._mouse_flag_input(up_flag))
            for vk, (kname, _) in list(self._held_keys.items()):
                self._held_keys.pop(vk, None)
                keys.append(kname)
                inputs.append(self._key_vk_input(vk, keyup=True))
        if inputs:
            try:
                self._dispatch_inputs(inputs)
            except Exception:
                pass
        return {"ok": True, "released_buttons": btns, "released_keys": keys}

    def active_latches(self) -> dict[str, Any]:
        with self._latch_lock:
            return {
                "buttons": list(self._held_buttons.keys()),
                "keys": [name for name, _ in self._held_keys.values()],
            }

    # --- Perception: Windows, Monitors, Resources, Ports, Processes ---

    def screen_size(self) -> dict[str, int]:
        if os.name != "nt":
            return {"width": 0, "height": 0}
        try:
            api = _get_win32()
            return {
                "width": int(api.user32.GetSystemMetrics(0)),
                "height": int(api.user32.GetSystemMetrics(1)),
                "virtual_x": int(api.user32.GetSystemMetrics(76)),
                "virtual_y": int(api.user32.GetSystemMetrics(77)),
                "virtual_width": int(api.user32.GetSystemMetrics(78)) or int(api.user32.GetSystemMetrics(0)),
                "virtual_height": int(api.user32.GetSystemMetrics(79)) or int(api.user32.GetSystemMetrics(1)),
            }
        except Exception:
            return {"width": 0, "height": 0}

    def visible_windows(self, limit: int = 25) -> tuple[str, list[dict[str, Any]]]:
        if os.name != "nt":
            return "", []
        api = _get_win32()

        def _title_of(hwnd: Any) -> str:
            n = int(api.user32.GetWindowTextLengthW(hwnd))
            if n <= 0:
                return ""
            buf = ctypes.create_unicode_buffer(n + 1)
            api.user32.GetWindowTextW(hwnd, buf, n + 1)
            return buf.value.strip()

        fg_hwnd = api.user32.GetForegroundWindow()
        fg_title = _title_of(fg_hwnd) if fg_hwnd else ""
        results: list[dict[str, Any]] = []

        def _cb(hwnd: Any, _lparam: Any) -> bool:
            if len(results) >= limit:
                return False
            if not api.user32.IsWindowVisible(hwnd):
                return True
            title = _title_of(hwnd)
            if not title:
                return True
            rect = _RECT()
            api.user32.GetWindowRect(hwnd, ctypes.byref(rect))
            pid = wt.DWORD(0)
            api.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            w = max(0, int(rect.right - rect.left))
            h = max(0, int(rect.bottom - rect.top))
            if w < 10 or h < 10:
                return True
            results.append(
                {
                    "hwnd": int(hwnd),
                    "pid": int(pid.value),
                    "title": title[:160],
                    "minimized": bool(api.user32.IsIconic(hwnd)),
                    "bounds": {"x": int(rect.left), "y": int(rect.top), "w": w, "h": h},
                    "foreground": bool(hwnd == fg_hwnd),
                }
            )
            return True

        api.user32.EnumWindows(api.ENUM_WND_PROC(_cb), 0)
        return fg_title, results

    def _window_snapshot(self) -> tuple[int, dict[int, str]]:
        if os.name != "nt":
            return 0, {}
        api = _get_win32()
        fg = int(api.user32.GetForegroundWindow() or 0)
        _, wins = self.visible_windows(limit=60)
        return fg, {w["hwnd"]: w["title"] for w in wins}

    def _compute_ui_delta(self, before: tuple[int, dict[int, str]]) -> dict[str, Any]:
        fg0, map0 = before
        fg1, map1 = self._window_snapshot()
        return {
            "opened_windows": [{"hwnd": h, "title": t} for h, t in map1.items() if h not in map0],
            "closed_windows": [{"hwnd": h, "title": t} for h, t in map0.items() if h not in map1],
            "foreground_changed": fg0 != fg1,
            "foreground_hwnd": fg1,
            "foreground_title": map1.get(fg1, ""),
        }

    def list_monitors(self) -> list[dict[str, Any]]:
        if os.name != "nt":
            return []
        api = _get_win32()
        monitors: list[dict[str, Any]] = []

        def _cb(hmon: Any, _hdc: Any, _rc: Any, _lp: Any) -> bool:
            info = _MONITORINFOEXW()
            info.cbSize = ctypes.sizeof(_MONITORINFOEXW)
            if not api.user32.GetMonitorInfoW(hmon, ctypes.byref(info)):
                return True
            dpi_x, dpi_y = wt.UINT(96), wt.UINT(96)
            if api.shcore is not None:
                try:
                    if api.shcore.GetDpiForMonitor(hmon, 0, ctypes.byref(dpi_x), ctypes.byref(dpi_y)) != 0:
                        dpi_x, dpi_y = wt.UINT(96), wt.UINT(96)
                except Exception:
                    pass
            rm, rw = info.rcMonitor, info.rcWork
            monitors.append(
                {
                    "index": len(monitors),
                    "device": info.szDevice,
                    "primary": bool(info.dwFlags & 1),
                    "dpi": int(dpi_x.value),
                    "scale_pct": int(round(int(dpi_x.value) * 100.0 / 96.0)),
                    "bounds": {"x": rm.left, "y": rm.top, "w": rm.right - rm.left, "h": rm.bottom - rm.top},
                    "work_area": {"x": rw.left, "y": rw.top, "w": rw.right - rw.left, "h": rw.bottom - rw.top},
                }
            )
            return True

        api.user32.EnumDisplayMonitors(None, None, api.ENUM_MON_PROC(_cb), 0)
        return monitors

    def get_system_resources(self) -> dict[str, Any]:
        out: dict[str, Any] = {"cpu_count": os.cpu_count() or 0}
        if os.name == "nt":
            try:
                api = _get_win32()
                ms = _MEMORYSTATUSEX()
                ms.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
                if api.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                    out["memory"] = {
                        "load_pct": int(ms.dwMemoryLoad),
                        "total_mb": int(ms.ullTotalPhys // (1024 * 1024)),
                        "available_mb": int(ms.ullAvailPhys // (1024 * 1024)),
                    }
            except Exception:
                pass
        try:
            du = shutil.disk_usage(str(Path.home()))
            out["home_disk"] = {
                "total_gb": round(du.total / (1024**3), 2),
                "free_gb": round(du.free / (1024**3), 2),
                "used_pct": round((du.used * 100.0) / max(1, du.total), 1),
            }
        except OSError:
            pass
        return out

    def list_listening_ports(self, limit: int = 40) -> list[dict[str, Any]]:
        if os.name != "nt":
            return []
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            cp = subprocess.run(
                ["netstat.exe", "-ano", "-p", "TCP"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except Exception:
            return []
        ports: list[dict[str, Any]] = []
        for line in (cp.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
                addr = parts[1]
                host, _, port_s = addr.rpartition(":")
                try:
                    port_num = int(port_s)
                    pid_num = int(parts[4])
                except ValueError:
                    continue
                ports.append({"proto": "TCP", "host": host, "port": port_num, "pid": pid_num})
                if len(ports) >= max(1, min(200, int(limit))):
                    break
        return ports

    def list_processes(self, *, filter_text: str = "", limit: int = 40) -> list[dict[str, Any]]:
        if os.name != "nt":
            return []
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            cp = subprocess.run(
                ["tasklist.exe", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except Exception:
            return []
        needle = (filter_text or "").strip().lower()
        procs: list[dict[str, Any]] = []
        reader = csv.reader(io.StringIO(cp.stdout or ""))
        for row in reader:
            if len(row) < 5:
                continue
            name = row[0].strip()
            if needle and needle not in name.lower():
                continue
            try:
                pid_num = int(row[1].strip())
            except ValueError:
                continue
            procs.append({"name": name, "pid": pid_num, "session": row[2].strip(), "mem": row[4].strip()})
            if len(procs) >= max(1, min(200, int(limit))):
                break
        return procs

    def resolve_hwnd(self, *, hwnd: int | None = None, title_contains: str | None = None) -> tuple[int, str] | None:
        if hwnd is not None and int(hwnd) > 0:
            if os.name != "nt":
                return int(hwnd), ""
            api = _get_win32()
            h = wt.HWND(int(hwnd))
            if not api.user32.IsWindow(h):
                return None
            n = int(api.user32.GetWindowTextLengthW(h))
            title = ""
            if n > 0:
                buf = ctypes.create_unicode_buffer(n + 1)
                api.user32.GetWindowTextW(h, buf, n + 1)
                title = buf.value.strip()
            return int(hwnd), title
        needle = (title_contains or "").strip().lower()
        if not needle:
            return None
        _, wins = self.visible_windows(limit=80)
        match = next((w for w in wins if needle in w["title"].lower()), None)
        if not match:
            return None
        return int(match["hwnd"]), str(match["title"])

    # --- Screenshot (Occlusion-Safe PrintWindow / Screen BitBlt -> Pure Stdlib PNG) ---

    def capture_screenshot(
        self,
        *,
        hwnd: int | None = None,
        title_contains: str | None = None,
        bbox: dict[str, Any] | list[int] | None = None,
        max_width: int = 1280,
    ) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "windows_only"}
        api = _get_win32()
        target_hwnd: int | None = None
        target_title = ""
        if hwnd is not None or (title_contains and title_contains.strip()):
            resolved = self.resolve_hwnd(hwnd=hwnd, title_contains=title_contains)
            if resolved is None:
                return {"ok": False, "error": "window_not_found"}
            target_hwnd, target_title = resolved
            if api.user32.IsIconic(wt.HWND(target_hwnd)):
                return {"ok": False, "error": "window_minimized_cannot_capture"}

        src_dc = None
        mem_dc = None
        bmp = None
        old_obj = None
        dc_owner_hwnd = wt.HWND(0)
        try:
            if target_hwnd is not None:
                r = _RECT()
                if not api.user32.GetWindowRect(wt.HWND(target_hwnd), ctypes.byref(r)):
                    return {"ok": False, "error": "get_window_rect_failed"}
                cap_w = int(r.right - r.left)
                cap_h = int(r.bottom - r.top)
                if cap_w <= 0 or cap_h <= 0:
                    return {"ok": False, "error": "empty_window_bounds"}
                dc_owner_hwnd = wt.HWND(target_hwnd)
                src_dc = api.user32.GetWindowDC(dc_owner_hwnd)
                if not src_dc:
                    return {"ok": False, "error": "get_window_dc_failed"}
                mem_dc = api.gdi32.CreateCompatibleDC(src_dc)
                bmp = api.gdi32.CreateCompatibleBitmap(src_dc, cap_w, cap_h)
                old_obj = api.gdi32.SelectObject(mem_dc, bmp)
                ok_pw = bool(api.user32.PrintWindow(wt.HWND(target_hwnd), mem_dc, 2))  # PW_RENDERFULLCONTENT
                if not ok_pw:
                    ok_pw = bool(api.user32.PrintWindow(wt.HWND(target_hwnd), mem_dc, 0))
                if not ok_pw:
                    api.gdi32.BitBlt(mem_dc, 0, 0, cap_w, cap_h, src_dc, 0, 0, 0x00CC0020)
                cap_x, cap_y = int(r.left), int(r.top)
            else:
                scr = self.screen_size()
                if isinstance(bbox, dict):
                    cap_x = int(bbox.get("x", 0))
                    cap_y = int(bbox.get("y", 0))
                    cap_w = int(bbox.get("w", scr.get("width", 0)))
                    cap_h = int(bbox.get("h", scr.get("height", 0)))
                elif isinstance(bbox, (list, tuple)) and len(bbox) == 4:
                    cap_x, cap_y, cap_w, cap_h = (int(bbox[0]), int(bbox[1]), int(bbox[2]), int(bbox[3]))
                else:
                    cap_x, cap_y = 0, 0
                    cap_w = int(scr.get("width", 0))
                    cap_h = int(scr.get("height", 0))
                if cap_w <= 0 or cap_h <= 0:
                    return {"ok": False, "error": "invalid_capture_bounds"}
                cap_w = min(cap_w, 7680)
                cap_h = min(cap_h, 4320)
                src_dc = api.user32.GetDC(None)
                if not src_dc:
                    return {"ok": False, "error": "get_screen_dc_failed"}
                mem_dc = api.gdi32.CreateCompatibleDC(src_dc)
                bmp = api.gdi32.CreateCompatibleBitmap(src_dc, cap_w, cap_h)
                old_obj = api.gdi32.SelectObject(mem_dc, bmp)
                if not api.gdi32.BitBlt(mem_dc, 0, 0, cap_w, cap_h, src_dc, cap_x, cap_y, 0x00CC0020):
                    return {"ok": False, "error": "bitblt_failed"}

            bmi = _BITMAPINFO()
            bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
            bmi.bmiHeader.biWidth = cap_w
            bmi.bmiHeader.biHeight = -cap_h  # Top-down DIB
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 32
            bmi.bmiHeader.biCompression = 0  # BI_RGB

            buf = ctypes.create_string_buffer(cap_w * cap_h * 4)
            lines = int(api.gdi32.GetDIBits(mem_dc, bmp, 0, cap_h, buf, ctypes.byref(bmi), 0))
            if lines <= 0:
                return {"ok": False, "error": "get_dibits_failed"}
            raw_bgra = buf.raw
        finally:
            if mem_dc and old_obj:
                api.gdi32.SelectObject(mem_dc, old_obj)
            if bmp:
                api.gdi32.DeleteObject(bmp)
            if mem_dc:
                api.gdi32.DeleteDC(mem_dc)
            if src_dc:
                api.user32.ReleaseDC(dc_owner_hwnd if target_hwnd is not None else None, src_dc)

        mw = max(160, min(2560, int(max_width or 1280)))
        png_bytes, out_w, out_h = encode_bgra_to_png(raw_bgra, cap_w, cap_h, max_width=mw)
        while len(png_bytes) > MAX_PNG_MCP_BYTES and mw > 320:
            mw = max(320, mw // 2)
            png_bytes, out_w, out_h = encode_bgra_to_png(raw_bgra, cap_w, cap_h, max_width=mw, compress_level=9)

        epoch = self.next_obs_epoch()
        return {
            "ok": True,
            "format": "png",
            "obs_epoch": epoch,
            "hwnd": target_hwnd,
            "title": target_title,
            "bounds": {"x": cap_x, "y": cap_y, "w": cap_w, "h": cap_h},
            "width": out_w,
            "height": out_h,
            "orig_width": cap_w,
            "orig_height": cap_h,
            "size_bytes": len(png_bytes),
            "sha256": hashlib.sha256(png_bytes).hexdigest(),
            "image_b64": base64.b64encode(png_bytes).decode("ascii"),
            "untrusted_ui_content": True,
        }

    # --- Lightweight On-Demand .NET UIA Tree ---

    def dump_uia_tree(
        self,
        *,
        hwnd: int | None = None,
        title_contains: str | None = None,
        max_depth: int = 4,
        max_nodes: int = 120,
        timeout_s: float = 10.0,
    ) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "windows_only"}
        target_hwnd = 0
        target_title = ""
        if hwnd is not None or (title_contains and title_contains.strip()):
            resolved = self.resolve_hwnd(hwnd=hwnd, title_contains=title_contains)
            if resolved is None:
                return {"ok": False, "error": "window_not_found"}
            target_hwnd, target_title = resolved
        else:
            api = _get_win32()
            target_hwnd = int(api.user32.GetForegroundWindow() or 0)

        md = max(1, min(8, int(max_depth or 4)))
        mn = max(10, min(300, int(max_nodes or 120)))
        t_lim = max(2.0, min(20.0, float(timeout_s or 10.0)))
        script = _UIA_ONE_SHOT_PS.format(hwnd=int(target_hwnd), max_depth=md, max_nodes=mn)
        ps_exe = shutil.which("powershell") or "powershell.exe"
        res = run_shell_bounded(
            [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            cwd=None,
            timeout_s=t_lim,
        )
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error") or res.get("stderr") or "uia_failed"}
        raw = str(res.get("stdout") or "").strip()
        if not raw:
            return {"ok": False, "error": "uia_empty_output"}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {"ok": False, "error": f"uia_invalid_json:{exc}"}
        if isinstance(parsed, dict) and "__error__" in parsed:
            return {"ok": False, "error": f"uia_error:{parsed['__error__']}"}
        nodes = parsed if isinstance(parsed, list) else [parsed]
        return {
            "ok": True,
            "obs_epoch": self.next_obs_epoch(),
            "hwnd": target_hwnd,
            "title": target_title,
            "count": len(nodes),
            "nodes": nodes,
            "untrusted_ui_content": True,
        }

    # --- Actions: Focus, Mouse, Keyboard, Clipboard, Wait ---

    def focus_window(self, *, title_contains: str | None = None, hwnd: int | None = None) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "windows_only"}
        resolved = self.resolve_hwnd(hwnd=hwnd, title_contains=title_contains)
        if resolved is None:
            if not (title_contains and title_contains.strip()) and hwnd is None:
                return {"ok": False, "error": "title_contains_required"}
            return {"ok": False, "error": f"window_not_found:{title_contains or hwnd}"}
        target, title = resolved
        api = _get_win32()
        h = wt.HWND(target)
        if api.user32.IsIconic(h):
            api.user32.ShowWindow(h, 9)  # SW_RESTORE
        if int(api.user32.GetForegroundWindow() or 0) != target:
            if not (api.user32.SetForegroundWindow(h) and int(api.user32.GetForegroundWindow() or 0) == target):
                fg = api.user32.GetForegroundWindow()
                cur_tid = int(api.kernel32.GetCurrentThreadId() or 0)
                dummy_pid = wt.DWORD(0)
                fg_tid = int(api.user32.GetWindowThreadProcessId(fg, ctypes.byref(dummy_pid)) or 0) if fg else 0
                attached = False
                try:
                    if fg_tid and cur_tid and fg_tid != cur_tid:
                        attached = bool(api.user32.AttachThreadInput(cur_tid, fg_tid, True))
                    api.user32.BringWindowToTop(h)
                    api.user32.SetForegroundWindow(h)
                finally:
                    if attached:
                        api.user32.AttachThreadInput(cur_tid, fg_tid, False)
        pid = wt.DWORD(0)
        api.user32.GetWindowThreadProcessId(h, ctypes.byref(pid))
        return {
            "ok": True,
            "focused": title,
            "hwnd": target,
            "pid": int(pid.value),
            "is_foreground": int(api.user32.GetForegroundWindow() or 0) == target,
        }

    def mouse_action(self, args: dict[str, Any]) -> dict[str, Any]:
        op = str(args.get("op") or args.get("mouse_action") or "click").strip().lower()
        button = str(args.get("button") or "left").strip().lower()
        if button not in _MOUSE_BTN_FLAGS:
            return {"ok": False, "error": f"invalid_button:{button}"}
        before = self._window_snapshot() if os.name == "nt" else (0, {})
        try:
            if op == "move":
                x, y = int(args["x"]), int(args["y"])
                self._dispatch_inputs([self._mouse_abs_input(x, y, 0x0001)])
            elif op in ("click", "double_click", "right_click", "middle_click"):
                x, y = int(args["x"]), int(args["y"])
                btn = "right" if op == "right_click" else ("middle" if op == "middle_click" else button)
                dn, up = _MOUSE_BTN_FLAGS[btn]
                clicks = 2 if op == "double_click" else max(1, min(3, int(args.get("clicks") or 1)))
                items: list[_INPUT] = [self._mouse_abs_input(x, y, 0x0001)]
                for _ in range(clicks):
                    items.append(self._mouse_flag_input(dn))
                    items.append(self._mouse_flag_input(up))
                self._dispatch_inputs(items)
            elif op == "drag":
                x1, y1 = int(args["x"]), int(args["y"])
                x2, y2 = int(args["to_x"]), int(args["to_y"])
                steps = max(2, min(40, int(args.get("steps") or 12)))
                dn, up = _MOUSE_BTN_FLAGS[button]
                self._dispatch_inputs([self._mouse_abs_input(x1, y1, 0x0001 | dn)])
                try:
                    for i in range(1, steps + 1):
                        cx = int(round(x1 + (x2 - x1) * (i / steps)))
                        cy = int(round(y1 + (y2 - y1) * (i / steps)))
                        self._dispatch_inputs([self._mouse_abs_input(cx, cy, 0x0001)])
                        time.sleep(0.01)
                finally:
                    self._dispatch_inputs([self._mouse_abs_input(x2, y2, 0x0001 | up)])
            elif op == "wheel":
                delta = int(args.get("delta", -120))
                items = []
                if args.get("x") is not None and args.get("y") is not None:
                    items.append(self._mouse_abs_input(int(args["x"]), int(args["y"]), 0x0001))
                items.append(self._mouse_flag_input(0x0800, mouse_data=delta))
                self._dispatch_inputs(items)
            else:
                return {"ok": False, "error": f"unknown_mouse_op:{op}"}
        except KeyError as exc:
            return {"ok": False, "error": f"missing_mouse_param:{exc}"}
        except Exception as exc:
            return {"ok": False, "error": f"mouse_failed:{exc}"}
        res: dict[str, Any] = {"ok": True, "action": "mouse", "op": op}
        if os.name == "nt":
            res["ui_delta"] = self._compute_ui_delta(before)
        return res

    def keyboard_action(self, args: dict[str, Any]) -> dict[str, Any]:
        before = self._window_snapshot() if os.name == "nt" else (0, {})
        text = args.get("text")
        hotkey = args.get("hotkey") or args.get("keys")
        try:
            if hotkey is not None and str(hotkey).strip():
                vks = parse_hotkey(str(hotkey))
                items = [self._key_vk_input(vk, keyup=False) for vk in vks] + [
                    self._key_vk_input(vk, keyup=True) for vk in reversed(vks)
                ]
                self._dispatch_inputs(items)
                out: dict[str, Any] = {"ok": True, "action": "keyboard", "hotkey": str(hotkey)}
            elif text is not None:
                s = str(text)
                if len(s) > 4000:
                    return {"ok": False, "error": "keyboard_text_too_long:max=4000"}
                self._dispatch_inputs(self._key_unicode_inputs(s))
                out = {"ok": True, "action": "keyboard", "chars_sent": len(s)}
            else:
                return {"ok": False, "error": "text_or_hotkey_required"}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:
            return {"ok": False, "error": f"keyboard_failed:{exc}"}
        if os.name == "nt":
            out["ui_delta"] = self._compute_ui_delta(before)
        return out

    def _open_clipboard(self, api: _Win32Api, attempts: int = 10, delay: float = 0.025) -> None:
        err = 0
        for _ in range(attempts):
            if api.user32.OpenClipboard(None):
                return
            err = ctypes.get_last_error()
            time.sleep(delay)
        raise RuntimeError(f"open_clipboard_failed:winerr={err}")

    def clipboard_get(self) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "windows_only"}
        api = _get_win32()
        with self._clip_lock:
            try:
                self._open_clipboard(api)
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
            try:
                if not api.user32.IsClipboardFormatAvailable(13):
                    return {"ok": True, "text": "", "truncated": False, "untrusted_ui_content": True}
                h = api.user32.GetClipboardData(13)
                if not h:
                    return {"ok": True, "text": "", "truncated": False, "untrusted_ui_content": True}
                ptr = api.kernel32.GlobalLock(h)
                if not ptr:
                    return {"ok": True, "text": "", "truncated": False, "untrusted_ui_content": True}
                try:
                    val = ctypes.wstring_at(ptr)
                finally:
                    api.kernel32.GlobalUnlock(h)
            finally:
                api.user32.CloseClipboard()
        truncated = len(val) > 32000
        return {"ok": True, "text": val[:32000], "truncated": truncated, "untrusted_ui_content": True}

    def clipboard_set(self, text: str) -> dict[str, Any]:
        if os.name != "nt":
            return {"ok": False, "error": "windows_only"}
        api = _get_win32()
        s = str(text)
        if len(s) > 256_000:
            return {"ok": False, "error": "clipboard_text_too_long:max=256000"}
        data = s.encode("utf-16-le") + b"\x00\x00"
        with self._clip_lock:
            try:
                self._open_clipboard(api)
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
            try:
                if not api.user32.EmptyClipboard():
                    return {"ok": False, "error": f"empty_clipboard_failed:winerr={ctypes.get_last_error()}"}
                hmem = api.kernel32.GlobalAlloc(0x0002, len(data))
                if not hmem:
                    return {"ok": False, "error": f"global_alloc_failed:winerr={ctypes.get_last_error()}"}
                owned = True
                try:
                    ptr = api.kernel32.GlobalLock(hmem)
                    if not ptr:
                        return {"ok": False, "error": f"global_lock_failed:winerr={ctypes.get_last_error()}"}
                    try:
                        ctypes.memmove(ptr, data, len(data))
                    finally:
                        api.kernel32.GlobalUnlock(hmem)
                    if not api.user32.SetClipboardData(13, hmem):
                        return {"ok": False, "error": f"set_clipboard_failed:winerr={ctypes.get_last_error()}"}
                    owned = False
                finally:
                    if owned:
                        api.kernel32.GlobalFree(hmem)
            finally:
                api.user32.CloseClipboard()
        return {"ok": True, "chars_written": len(s)}

    def wait_window(self, *, title_contains: str, timeout_s: float = 10.0) -> dict[str, Any]:
        needle = (title_contains or "").strip().lower()
        if not needle:
            return {"ok": False, "error": "title_contains_required"}
        deadline = time.monotonic() + max(0.2, min(30.0, float(timeout_s or 10.0)))
        while time.monotonic() <= deadline:
            _, wins = self.visible_windows(limit=80)
            hit = next((w for w in wins if needle in w["title"].lower()), None)
            if hit is not None:
                return {"ok": True, "found": True, "window": hit}
            time.sleep(0.2)
        return {"ok": False, "found": False, "error": f"wait_window_timeout:{title_contains}"}
