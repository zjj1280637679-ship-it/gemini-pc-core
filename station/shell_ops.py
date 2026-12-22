"""Silver Headless Shell Operations: Job-Object Process Tree & Async Task Manager (`M27`).

Design invariants:
- 100% Python 3.10+ standard library + isolated `ctypes.WinDLL("kernel32")` (zero pip deps).
- Shared Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and bounded `_RingBuf`
  reused orthogonally by both `ShellTaskManager` (`M27`) and `AgyCliManager` (`M29`).
- Synchronous `run_sync()` redirects to temp files to avoid inherited-pipe EOF deadlocks;
  asynchronous `start_async()` streams stdout/stderr into bounded ring buffers with incremental
  `since_offset` / `since_stderr_offset` polling and automatic runtime watchdog cleanup.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections import deque
from typing import Any

DEFAULT_RING_CAP_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_TASKS = 16
DEFAULT_ASYNC_MAX_RUNTIME_S = 3600.0
MAX_ASYNC_RUNTIME_S = 14400.0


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


def create_kill_on_close_job(proc_handle: int) -> int | None:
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


def close_handle(handle: int | None) -> None:
    if os.name != "nt" or not handle:
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
        k32.CloseHandle.restype = ctypes.wintypes.BOOL
        k32.CloseHandle(ctypes.wintypes.HANDLE(handle))
    except Exception:
        pass


def kill_process_tree(proc: subprocess.Popen[Any] | None, job_handle: int | None = None) -> None:
    """Force-terminate a process and all descendants using Job Object + taskkill fallback."""
    if job_handle:
        close_handle(job_handle)
    if proc is None:
        return
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if os.name == "nt" and proc.pid > 0:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except Exception:
            pass
    try:
        if proc.poll() is None:
            proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


class RingBuffer:
    """Bounded UTF-8 ring buffer with monotonic character offsets for incremental polling."""

    def __init__(self, cap: int = DEFAULT_RING_CAP_BYTES) -> None:
        self.cap = max(0, int(cap))
        self._q: deque[tuple[str, int]] = deque()
        self._size = 0
        self.dropped = False
        self.total_chars = 0
        self.base_offset = 0

    def append(self, text: str) -> None:
        if not text:
            return
        self.total_chars += len(text)
        if self.cap <= 0:
            self._q.append((text, 0))
            return
        raw = text.encode("utf-8", "replace")
        if len(raw) > self.cap:
            tail = raw[-self.cap :]
            cut = 0
            while cut < min(4, len(tail)) and (tail[cut] & 0xC0) == 0x80:
                cut += 1
            text = tail[cut:].decode("utf-8", "replace")
            raw = text.encode("utf-8", "replace")
            self._q.clear()
            self._size = 0
            self.dropped = True
            self.base_offset = self.total_chars - len(text)
        self._q.append((text, len(raw)))
        self._size += len(raw)
        while self._size > self.cap and len(self._q) > 1:
            old_txt, old_sz = self._q.popleft()
            self._size -= old_sz
            self.base_offset += len(old_txt)
            self.dropped = True

    def text(self) -> str:
        return "".join(chunk for chunk, _ in self._q)

    def slice_from(self, offset: int) -> tuple[str, int, bool]:
        off = max(0, int(offset))
        dropped_before = off < self.base_offset
        if off >= self.total_chars:
            return "", self.total_chars, dropped_before
        full = self.text()
        rel = max(0, off - self.base_offset)
        return full[rel:], self.total_chars, dropped_before


def trim_text(text: str, max_chars: int) -> tuple[str, bool]:
    lim = max(256, int(max_chars))
    if len(text) <= lim:
        return text, False
    return text[-lim:], True


def run_shell_bounded(argv: list[str], *, cwd: str | None, timeout_s: float) -> dict[str, Any]:
    """Run a shell command with temp-file redirection + Win32 Job Object tree kill on timeout."""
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
                job_handle = create_kill_on_close_job(int(getattr(proc, "_handle", 0) or 0))
            try:
                rc = proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                kill_process_tree(proc, job_handle)
                job_handle = None
                return {"ok": False, "error": f"shell_timeout:{timeout_s}s"}

        if job_handle:
            close_handle(job_handle)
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
            close_handle(job_handle)
        for p_tmp in (out_path, err_path):
            if p_tmp:
                try:
                    if os.path.exists(p_tmp):
                        os.unlink(p_tmp)
                except OSError:
                    pass


class _AsyncShellTask:
    """Single background shell process with bounded stdout/stderr ring buffers & Job Object."""

    def __init__(
        self,
        *,
        task_id: str,
        command: str,
        cwd: str,
        proc: subprocess.Popen[str],
        job_handle: int | None,
        max_runtime_s: float,
    ) -> None:
        self.task_id = task_id
        self.command = command
        self.cwd = cwd
        self.proc = proc
        self._job_handle = job_handle
        self.max_runtime_s = max_runtime_s
        self.started_at = time.time()
        self.started_mono = time.monotonic()
        self.finished_at: float | None = None
        self.killed = False
        self.timed_out = False
        self._lock = threading.Lock()
        self._out = RingBuffer()
        self._err = RingBuffer()

        threading.Thread(
            target=self._pump,
            args=(proc.stdout, self._out),
            name=f"sh-out-{task_id}",
            daemon=True,
        ).start()
        threading.Thread(
            target=self._pump,
            args=(proc.stderr, self._err),
            name=f"sh-err-{task_id}",
            daemon=True,
        ).start()
        threading.Thread(
            target=self._watch_exit,
            name=f"sh-wait-{task_id}",
            daemon=True,
        ).start()

    def _pump(self, pipe: Any, buf: RingBuffer) -> None:
        if pipe is None:
            return
        try:
            while True:
                chunk = pipe.readline(65536)
                if not chunk:
                    break
                with self._lock:
                    buf.append(chunk)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    def _watch_exit(self) -> None:
        try:
            self.proc.wait(timeout=self.max_runtime_s)
        except subprocess.TimeoutExpired:
            self.timed_out = True
            self.kill()
        except Exception:
            pass
        finally:
            with self._lock:
                if self.finished_at is None:
                    self.finished_at = time.time()
                jh = self._job_handle
                self._job_handle = None
            if jh:
                close_handle(jh)

    def kill(self) -> bool:
        with self._lock:
            was_running = self.proc.poll() is None
            jh = self._job_handle
            self._job_handle = None
            self.killed = True
        kill_process_tree(self.proc, jh)
        with self._lock:
            if self.finished_at is None:
                self.finished_at = time.time()
        return was_running

    def is_running(self) -> bool:
        return self.proc.poll() is None

    def summary(self) -> dict[str, Any]:
        rc = self.proc.poll()
        return {
            "task_id": self.task_id,
            "pid": int(self.proc.pid),
            "cwd": self.cwd,
            "command_preview": self.command[:160],
            "status": "running" if rc is None else ("timed_out" if self.timed_out else ("killed" if self.killed else "finished")),
            "exit_code": rc,
            "elapsed_sec": round((self.finished_at or time.time()) - self.started_at, 2),
        }

    def snapshot(
        self,
        *,
        since_offset: int | None = None,
        since_stderr_offset: int | None = None,
        max_chars: int = 24000,
    ) -> dict[str, Any]:
        with self._lock:
            full_out = self._out.text()
            full_err = self._err.text()
            out_dropped = self._out.dropped
            err_dropped = self._err.dropped
            next_out_off = self._out.total_chars
            next_err_off = self._err.total_chars
            delta_out: str | None = None
            delta_err: str | None = None
            delta_out_dropped = False
            delta_err_dropped = False
            if since_offset is not None or since_stderr_offset is not None:
                o_off = int(since_offset) if since_offset is not None else 0
                e_off = int(since_stderr_offset) if since_stderr_offset is not None else 0
                delta_out, next_out_off, delta_out_dropped = self._out.slice_from(o_off)
                delta_err, next_err_off, delta_err_dropped = self._err.slice_from(e_off)

        rc = self.proc.poll()
        status = "running" if rc is None else ("timed_out" if self.timed_out else ("killed" if self.killed else "finished"))
        out_trimmed, out_trunc = trim_text(full_out, max_chars)
        err_trimmed, err_trunc = trim_text(full_err, min(max_chars, 8000))
        res: dict[str, Any] = {
            "ok": True,
            "task_id": self.task_id,
            "pid": int(self.proc.pid),
            "cwd": self.cwd,
            "status": status,
            "exit_code": rc,
            "elapsed_sec": round((self.finished_at or time.time()) - self.started_at, 2),
            "stdout": out_trimmed,
            "stderr": err_trimmed,
            "stdout_truncated": out_trunc or out_dropped,
            "stderr_truncated": err_trunc or err_dropped,
            "next_stdout_offset": next_out_off,
            "next_stderr_offset": next_err_off,
        }
        if delta_out is not None:
            d_out, _ = trim_text(delta_out, max_chars)
            d_err, _ = trim_text(delta_err or "", min(max_chars, 8000))
            res["stdout_delta"] = d_out
            res["stderr_delta"] = d_err
            res["delta_dropped_before"] = bool(delta_out_dropped or delta_err_dropped)
        return res


class ShellTaskManager:
    """Manages synchronous and asynchronous PowerShell commands with Job-Object isolation."""

    def __init__(self, *, max_tasks: int = DEFAULT_MAX_TASKS) -> None:
        self.max_tasks = max(2, int(max_tasks))
        self._lock = threading.Lock()
        self._tasks: dict[str, _AsyncShellTask] = {}

    @staticmethod
    def _build_ps_argv(command: str) -> list[str]:
        ps_exe = shutil.which("powershell") or "powershell.exe"
        preamble = (
            "$ProgressPreference='SilentlyContinue';"
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
            "$OutputEncoding=[System.Text.Encoding]::UTF8;"
        )
        return [
            ps_exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            preamble + command,
        ]

    def run_sync(self, command: str, *, cwd: str, timeout_s: float = 20.0) -> dict[str, Any]:
        cmd = (command or "").strip()
        if not cmd:
            return {"ok": False, "error": "command_required"}
        t_clamped = max(1.0, min(60.0, float(timeout_s)))
        ps_exe = shutil.which("powershell") or "powershell.exe"
        return run_shell_bounded(
            [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd],
            cwd=cwd,
            timeout_s=t_clamped,
        )

    def _evict_finished_locked(self) -> None:
        while len(self._tasks) >= self.max_tasks:
            finished = [
                (tid, t.finished_at or t.started_at)
                for tid, t in self._tasks.items()
                if not t.is_running()
            ]
            if not finished:
                break
            finished.sort(key=lambda pair: pair[1])
            self._tasks.pop(finished[0][0], None)

    def start_async(
        self,
        command: str,
        *,
        cwd: str,
        max_runtime_s: float = DEFAULT_ASYNC_MAX_RUNTIME_S,
    ) -> dict[str, Any]:
        cmd = (command or "").strip()
        if not cmd:
            return {"ok": False, "error": "command_required"}
        runtime_cap = max(5.0, min(MAX_ASYNC_RUNTIME_S, float(max_runtime_s)))
        with self._lock:
            self._evict_finished_locked()
            running_count = sum(1 for t in self._tasks.values() if t.is_running())
            if running_count >= self.max_tasks:
                return {"ok": False, "error": f"too_many_running_shell_tasks:max={self.max_tasks}"}

        argv = self._build_ps_argv(cmd)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                argv,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creationflags,
            )
        except Exception as exc:
            return {"ok": False, "error": f"async_shell_spawn_failed:{type(exc).__name__}:{exc}"}

        job_handle = create_kill_on_close_job(int(getattr(proc, "_handle", 0) or 0)) if os.name == "nt" else None
        tid = "sh_" + uuid.uuid4().hex[:10]
        task = _AsyncShellTask(
            task_id=tid,
            command=cmd,
            cwd=cwd,
            proc=proc,
            job_handle=job_handle,
            max_runtime_s=runtime_cap,
        )
        with self._lock:
            self._tasks[tid] = task
        return {
            "ok": True,
            "mode": "async",
            "task_id": tid,
            "pid": int(proc.pid),
            "cwd": cwd,
            "status": "running",
            "max_runtime_s": runtime_cap,
        }

    def poll(
        self,
        task_id: str,
        *,
        since_offset: int | None = None,
        since_stderr_offset: int | None = None,
        max_bytes: int = 24000,
    ) -> dict[str, Any]:
        tid = (task_id or "").strip()
        if not tid:
            return {"ok": False, "error": "task_id_required"}
        with self._lock:
            task = self._tasks.get(tid)
        if task is None:
            return {"ok": False, "error": f"task_not_found:{tid}"}
        return task.snapshot(
            since_offset=since_offset,
            since_stderr_offset=since_stderr_offset,
            max_chars=max(512, min(65536, int(max_bytes))),
        )

    def list_tasks(self) -> dict[str, Any]:
        with self._lock:
            tasks = [t.summary() for t in self._tasks.values()]
        tasks.sort(key=lambda item: item["task_id"])
        active = sum(1 for t in tasks if t["status"] == "running")
        return {"ok": True, "count": len(tasks), "active_count": active, "tasks": tasks}

    def kill(self, task_id: str) -> dict[str, Any]:
        tid = (task_id or "").strip()
        if not tid:
            return {"ok": False, "error": "task_id_required"}
        with self._lock:
            task = self._tasks.get(tid)
        if task is None:
            return {"ok": False, "error": f"task_not_found:{tid}"}
        was_running = task.kill()
        return {"ok": True, "task_id": tid, "was_running": was_running, "status": "killed"}

    def kill_all(self) -> int:
        with self._lock:
            items = list(self._tasks.values())
        killed = 0
        for task in items:
            if task.kill():
                killed += 1
        return killed
