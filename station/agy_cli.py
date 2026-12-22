"""Gold PC Control Route: Async Local Antigravity CLI (`agy`) Delegation (`M29`).

Design invariants:
- Connects cloud Gemini to the user's locally installed Antigravity CLI (`agy.exe`),
  automatically unlocking local Antigravity plugins (Rust CUA, browser bridge, MCP, skills)
  without duplicating or re-implementing them inside Gemini PC Core.
- 100% pure Python stdlib; reuses `station.shell_ops` (`M27`) Job Object & `RingBuffer`.
- Non-blocking async execution (`start` -> `poll` -> `cancel` / `list` / `status`) over
  `agy -p --output-format stream-json`, with incremental NDJSON event parsing and
  `conversation_id` capture for multi-turn continuation (`--conversation`).
- Safety discipline: `--dangerously-skip-permissions` is HARD-BLOCKED unless explicitly
  enabled via hot-tuning (`station.agy_allow_skip_permissions = True`, default `False`).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Callable

from station.shell_ops import (
    RingBuffer,
    close_handle,
    create_kill_on_close_job,
    kill_process_tree,
    trim_text,
)

ALLOWED_AGY_MODES: tuple[str, ...] = ("accept-edits", "auto", "plan")
ALLOWED_AGY_EFFORTS: tuple[str, ...] = ("low", "medium", "high", "xhigh", "max")
DEFAULT_MAX_AGY_TASKS = 8
MAX_EVENTS_PER_TASK = 120


def find_agy_binary(override: str | None = None) -> str | None:
    """Locate the locally installed Antigravity CLI (`agy` / `agy.exe`)."""
    if override and str(override).strip():
        cand = Path(str(override).strip())
        if cand.is_file():
            return str(cand)
        return None
    which_hit = shutil.which("agy")
    if which_hit and Path(which_hit).is_file():
        return which_hit
    local_app = os.environ.get("LOCALAPPDATA") or ""
    home = str(Path.home())
    candidates = [
        Path(local_app) / "agy" / "bin" / "agy.exe" if local_app else None,
        Path(home) / ".local" / "bin" / "agy.exe",
        Path(home) / ".local" / "bin" / "agy",
    ]
    for cand in candidates:
        if cand is not None and cand.is_file():
            return str(cand)
    return None


def _extract_event_summary(obj: Any) -> tuple[str | None, str | None, dict[str, Any] | None]:
    """Extract (conversation_id, assistant_text, compact_event) from one stream-json NDJSON object."""
    if not isinstance(obj, dict):
        return None, None, None
    conv_id: str | None = None
    for k in ("conversation_id", "conversationId", "session_id", "sessionId"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            conv_id = v.strip()
            break
    if conv_id is None and isinstance(obj.get("metadata"), dict):
        for k in ("conversation_id", "conversationId", "session_id"):
            v = obj["metadata"].get(k)
            if isinstance(v, str) and v.strip():
                conv_id = v.strip()
                break

    ev_type = str(obj.get("type") or obj.get("event") or obj.get("role") or "event")[:64]
    text_piece: str | None = None
    for k in ("result", "text", "content", "delta", "message"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            text_piece = v
            break
        if isinstance(v, dict):
            inner = v.get("text") or v.get("content")
            if isinstance(inner, str) and inner.strip():
                text_piece = inner
                break
        if isinstance(v, list):
            parts = [
                str(item.get("text") or "")
                for item in v
                if isinstance(item, dict) and isinstance(item.get("text"), str)
            ]
            joined = "".join(parts).strip()
            if joined:
                text_piece = joined
                break

    summary: dict[str, Any] = {"type": ev_type}
    if conv_id:
        summary["conversation_id"] = conv_id
    if obj.get("tool") or obj.get("tool_name") or obj.get("name"):
        summary["tool"] = str(obj.get("tool") or obj.get("tool_name") or obj.get("name"))[:80]
    if text_piece:
        summary["preview"] = text_piece[:300]
    if obj.get("is_error") or obj.get("error"):
        summary["error"] = str(obj.get("error") or "error")[:200]
    return conv_id, text_piece, summary


class _AgyTask:
    """Single running or finished Antigravity CLI delegation process."""

    def __init__(
        self,
        *,
        task_id: str,
        prompt: str,
        cwd: str,
        mode: str,
        timeout_s: float,
        argv: list[str],
        proc: subprocess.Popen[str],
        job_handle: int | None,
    ) -> None:
        self.task_id = task_id
        self.prompt_preview = prompt[:200]
        self.cwd = cwd
        self.mode = mode
        self.timeout_s = timeout_s
        self.argv_preview = argv[:6]
        self.proc = proc
        self._job_handle = job_handle
        self.started_at = time.time()
        self.finished_at: float | None = None
        self.cancelled = False
        self.timed_out = False
        self.conversation_id: str = ""
        self.final_text: str = ""
        self._lock = threading.Lock()
        self._out = RingBuffer()
        self._err = RingBuffer()
        self._events: deque[dict[str, Any]] = deque(maxlen=MAX_EVENTS_PER_TASK)
        self._total_events: int = 0

        threading.Thread(target=self._pump_stdout, name=f"agy-out-{task_id}", daemon=True).start()
        threading.Thread(target=self._pump_stderr, name=f"agy-err-{task_id}", daemon=True).start()
        threading.Thread(target=self._watch_exit, name=f"agy-wait-{task_id}", daemon=True).start()

    def _pump_stdout(self) -> None:
        pipe = self.proc.stdout
        if pipe is None:
            return
        try:
            while True:
                line = pipe.readline(65536)
                if not line:
                    break
                stripped = line.strip()
                parsed_obj: Any = None
                if stripped.startswith("{") and stripped.endswith("}"):
                    try:
                        parsed_obj = json.loads(stripped)
                    except json.JSONDecodeError:
                        parsed_obj = None
                with self._lock:
                    self._out.append(line)
                    if parsed_obj is not None:
                        cid, txt, ev = _extract_event_summary(parsed_obj)
                        if cid:
                            self.conversation_id = cid
                        if txt:
                            ev_type = str(parsed_obj.get("type") or "").lower()
                            if ev_type in ("result", "final", "assistant", "message") or not self.final_text:
                                self.final_text = txt[:16000]
                            elif ev_type in ("content_block_delta", "delta", "text_delta"):
                                self.final_text = (self.final_text + txt)[-16000:]
                        if ev is not None:
                            self._total_events += 1
                            ev["seq"] = self._total_events
                            self._events.append(ev)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    def _pump_stderr(self) -> None:
        pipe = self.proc.stderr
        if pipe is None:
            return
        try:
            while True:
                line = pipe.readline(65536)
                if not line:
                    break
                with self._lock:
                    self._err.append(line)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    def _watch_exit(self) -> None:
        try:
            self.proc.wait(timeout=self.timeout_s + 15.0)
        except subprocess.TimeoutExpired:
            self.timed_out = True
            self.cancel()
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

    def cancel(self) -> bool:
        with self._lock:
            was_running = self.proc.poll() is None
            jh = self._job_handle
            self._job_handle = None
            self.cancelled = True
        kill_process_tree(self.proc, jh)
        with self._lock:
            if self.finished_at is None:
                self.finished_at = time.time()
        return was_running

    def is_running(self) -> bool:
        return self.proc.poll() is None

    def _status_str(self) -> str:
        rc = self.proc.poll()
        if rc is None:
            return "running"
        if self.timed_out:
            return "timed_out"
        if self.cancelled:
            return "cancelled"
        return "completed" if rc == 0 else "failed"

    def summary(self) -> dict[str, Any]:
        with self._lock:
            cid = self.conversation_id
            ev_count = self._total_events
        return {
            "task_id": self.task_id,
            "pid": int(self.proc.pid),
            "mode": self.mode,
            "cwd": self.cwd,
            "prompt_preview": self.prompt_preview,
            "conversation_id": cid,
            "status": self._status_str(),
            "exit_code": self.proc.poll(),
            "event_count": ev_count,
            "elapsed_sec": round((self.finished_at or time.time()) - self.started_at, 2),
        }

    def snapshot(
        self,
        *,
        since_offset: int | None = None,
        since_event_seq: int | None = None,
        max_chars: int = 24000,
    ) -> dict[str, Any]:
        with self._lock:
            full_out = self._out.text()
            full_err = self._err.text()
            next_out_off = self._out.total_chars
            next_err_off = self._err.total_chars
            cid = self.conversation_id
            final_text = self.final_text
            all_events = list(self._events)
            total_events = self._total_events
            delta_out: str | None = None
            if since_offset is not None:
                delta_out, next_out_off, _ = self._out.slice_from(int(since_offset))

        if since_event_seq is not None:
            ev_list = [e for e in all_events if int(e.get("seq", 0)) > int(since_event_seq)]
        else:
            ev_list = all_events[-30:]

        out_trim, out_trunc = trim_text(full_out, max_chars)
        err_trim, err_trunc = trim_text(full_err, min(max_chars, 8000))
        res: dict[str, Any] = {
            "ok": True,
            "task_id": self.task_id,
            "pid": int(self.proc.pid),
            "mode": self.mode,
            "cwd": self.cwd,
            "status": self._status_str(),
            "exit_code": self.proc.poll(),
            "elapsed_sec": round((self.finished_at or time.time()) - self.started_at, 2),
            "conversation_id": cid,
            "final_text": final_text,
            "event_count": total_events,
            "events": ev_list,
            "next_event_seq": total_events,
            "stdout": out_trim,
            "stderr": err_trim,
            "stdout_truncated": out_trunc,
            "stderr_truncated": err_trunc,
            "next_stdout_offset": next_out_off,
            "next_stderr_offset": next_err_off,
        }
        if delta_out is not None:
            d_out, _ = trim_text(delta_out, max_chars)
            res["stdout_delta"] = d_out
        return res


class AgyCliManager:
    """Gold PC Control manager delegating complex multi-step work to local `agy` CLI."""

    def __init__(
        self,
        *,
        max_tasks: int = DEFAULT_MAX_AGY_TASKS,
        default_mode: str = "accept-edits",
        default_timeout_s: float = 300.0,
        allow_skip_permissions: bool = False,
        binary_override: str | None = None,
    ) -> None:
        self.max_tasks = max(2, int(max_tasks))
        self.default_mode = default_mode if default_mode in ALLOWED_AGY_MODES else "accept-edits"
        self.default_timeout_s = max(15.0, min(1800.0, float(default_timeout_s)))
        self.allow_skip_permissions = bool(allow_skip_permissions)
        self._binary_override = binary_override
        self._lock = threading.Lock()
        self._tasks: dict[str, _AgyTask] = {}
        self._cached_ver_bin: str = ""
        self._cached_ver_str: str = ""

    def apply_tuning(self, values: dict[str, Any]) -> None:
        with self._lock:
            if "station.agy_default_mode" in values:
                m = str(values["station.agy_default_mode"] or "").strip().lower()
                if m in ALLOWED_AGY_MODES:
                    self.default_mode = m
            if "station.agy_default_timeout_s" in values:
                self.default_timeout_s = max(15.0, min(1800.0, float(values["station.agy_default_timeout_s"])))
            if "station.agy_allow_skip_permissions" in values:
                self.allow_skip_permissions = bool(values["station.agy_allow_skip_permissions"])

    def _probe_version(self, exe: str) -> str:
        with self._lock:
            if self._cached_ver_bin == exe and self._cached_ver_str:
                return self._cached_ver_str
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        ver = ""
        try:
            cp = subprocess.run(
                [exe, "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                stdin=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            if cp.returncode == 0:
                ver = (cp.stdout or cp.stderr or "").strip().splitlines()[0][:80]
        except Exception:
            ver = ""
        with self._lock:
            self._cached_ver_bin = exe
            self._cached_ver_str = ver
        return ver

    def status(self) -> dict[str, Any]:
        exe = find_agy_binary(self._binary_override)
        ver = self._probe_version(exe) if exe else ""
        with self._lock:
            total = len(self._tasks)
            active = sum(1 for t in self._tasks.values() if t.is_running())
            d_mode = self.default_mode
            d_to = self.default_timeout_s
            allow_skip = self.allow_skip_permissions
        return {
            "ok": True,
            "installed": bool(exe),
            "binary_path": exe or "",
            "version": ver,
            "default_mode": d_mode,
            "default_timeout_s": d_to,
            "allow_skip_permissions": allow_skip,
            "active_tasks": active,
            "total_tasks": total,
        }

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

    def start(
        self,
        args: dict[str, Any],
        *,
        default_cwd: str,
        dir_validator_fn: Callable[..., Path] | None = None,
    ) -> dict[str, Any]:
        prompt = str(args.get("prompt") or "").strip()
        if not prompt:
            return {"ok": False, "error": "prompt_required"}

        exe = find_agy_binary(self._binary_override)
        if not exe:
            return {
                "ok": False,
                "error": "agy_not_installed",
                "hint": "Install Antigravity CLI (agy) or use Silver built-in tools (FileRead/FileEdit/Shell/Observe/Act).",
            }

        with self._lock:
            eff_mode = str(args.get("mode") or self.default_mode).strip().lower()
            eff_timeout = max(15.0, min(1800.0, float(args.get("timeout_s") or self.default_timeout_s)))
            allow_skip = self.allow_skip_permissions

        if eff_mode not in ALLOWED_AGY_MODES:
            return {"ok": False, "error": f"invalid_agy_mode:{eff_mode}", "allowed": list(ALLOWED_AGY_MODES)}

        skip_perms = bool(args.get("skip_permissions", False))
        if skip_perms and not allow_skip:
            return {
                "ok": False,
                "error": "skip_permissions_disabled_by_tuning",
                "hint": "Enable station.agy_allow_skip_permissions in local tuning only if explicitly desired.",
            }

        effort = str(args.get("effort") or "").strip().lower()
        if effort and effort not in ALLOWED_AGY_EFFORTS:
            return {"ok": False, "error": f"invalid_agy_effort:{effort}", "allowed": list(ALLOWED_AGY_EFFORTS)}

        raw_cwd = str(args.get("cwd") or "").strip()
        if raw_cwd:
            if dir_validator_fn is not None:
                try:
                    cwd_str = str(dir_validator_fn(raw_cwd, allow_relative=True))
                except Exception as exc:
                    return {"ok": False, "error": f"invalid_cwd:{exc}"}
            else:
                cwd_str = raw_cwd
        else:
            cwd_str = default_cwd

        add_dirs_clean: list[str] = []
        raw_add_dirs = args.get("add_dirs")
        if raw_add_dirs is not None:
            if not isinstance(raw_add_dirs, list):
                return {"ok": False, "error": "add_dirs_must_be_list"}
            for item in raw_add_dirs[:8]:
                d_s = str(item or "").strip()
                if not d_s:
                    continue
                if dir_validator_fn is not None:
                    try:
                        d_s = str(dir_validator_fn(d_s, allow_relative=True))
                    except Exception as exc:
                        return {"ok": False, "error": f"invalid_add_dir:{exc}"}
                add_dirs_clean.append(d_s)

        conv_id = str(args.get("conversation_id") or "").strip()
        model = str(args.get("model") or "").strip()
        for label, sval in (("conversation_id", conv_id), ("model", model)):
            if sval and any(ord(ch) < 32 or ord(ch) == 127 for ch in sval):
                return {"ok": False, "error": f"invalid_{label}_chars"}

        argv: list[str] = [
            exe,
            "-p",
            prompt,
            "--output-format",
            "stream-json",
            "--mode",
            eff_mode,
            "--print-timeout",
            f"{int(round(eff_timeout))}s",
        ]
        if conv_id:
            argv.extend(["--conversation", conv_id])
        elif bool(args.get("continue_last", False)):
            argv.append("-c")
        if model:
            argv.extend(["--model", model])
        if effort:
            argv.extend(["--effort", effort])
        for ad in add_dirs_clean:
            argv.extend(["--add-dir", ad])
        if bool(args.get("sandbox", False)):
            argv.append("--sandbox")
        if skip_perms:
            argv.append("--dangerously-skip-permissions")

        with self._lock:
            self._evict_finished_locked()
            active = sum(1 for t in self._tasks.values() if t.is_running())
            if active >= self.max_tasks:
                return {"ok": False, "error": f"too_many_running_agy_tasks:max={self.max_tasks}"}

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                argv,
                cwd=cwd_str,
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
            return {"ok": False, "error": f"agy_spawn_failed:{type(exc).__name__}:{exc}"}

        job_handle = create_kill_on_close_job(int(getattr(proc, "_handle", 0) or 0)) if os.name == "nt" else None
        tid = "agy_" + uuid.uuid4().hex[:10]
        task = _AgyTask(
            task_id=tid,
            prompt=prompt,
            cwd=cwd_str,
            mode=eff_mode,
            timeout_s=eff_timeout,
            argv=argv,
            proc=proc,
            job_handle=job_handle,
        )
        with self._lock:
            self._tasks[tid] = task
        return {
            "ok": True,
            "task_id": tid,
            "pid": int(proc.pid),
            "cwd": cwd_str,
            "mode": eff_mode,
            "timeout_s": eff_timeout,
            "status": "running",
        }

    def poll(
        self,
        task_id: str,
        *,
        since_offset: int | None = None,
        since_event_seq: int | None = None,
        max_bytes: int = 24000,
    ) -> dict[str, Any]:
        tid = (task_id or "").strip()
        if not tid:
            return {"ok": False, "error": "task_id_required"}
        with self._lock:
            task = self._tasks.get(tid)
        if task is None:
            return {"ok": False, "error": f"agy_task_not_found:{tid}"}
        return task.snapshot(
            since_offset=since_offset,
            since_event_seq=since_event_seq,
            max_chars=max(512, min(65536, int(max_bytes))),
        )

    def list_tasks(self) -> dict[str, Any]:
        with self._lock:
            tasks = [t.summary() for t in self._tasks.values()]
        tasks.sort(key=lambda item: item["task_id"])
        active = sum(1 for t in tasks if t["status"] == "running")
        return {"ok": True, "count": len(tasks), "active_count": active, "tasks": tasks}

    def cancel(self, task_id: str) -> dict[str, Any]:
        tid = (task_id or "").strip()
        if not tid:
            return {"ok": False, "error": "task_id_required"}
        with self._lock:
            task = self._tasks.get(tid)
        if task is None:
            return {"ok": False, "error": f"agy_task_not_found:{tid}"}
        was_running = task.cancel()
        return {"ok": True, "task_id": tid, "was_running": was_running, "status": "cancelled"}

    def cancel_all(self) -> int:
        with self._lock:
            items = list(self._tasks.values())
        cancelled = 0
        for task in items:
            if task.cancel():
                cancelled += 1
        return cancelled
