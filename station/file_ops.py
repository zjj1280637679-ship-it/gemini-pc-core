"""Silver Headless File Operations: Exact Edit, Multi-Mode Search & Atomic Rollback (`M26`).

Design invariants:
- 100% Python 3.10+ standard library (zero third-party pip dependencies).
- Reuses caller-supplied path firewall (`validator_fn`, `dir_validator_fn`, `write_check_fn`)
  on EVERY read, write, edit, search, AND rollback restoration/deletion target.
- Pre-write atomic snapshot store (`TxSnapshotStore`) with thread-local ambient transactions
  so both single `FileWrite`/`FileEdit` calls and multi-step `Batch` calls get atomic rollback.
- Preserves original file encoding (`utf-8-sig`, `utf-8`, `gb18030`) and line endings (`CRLF`/`LF`).
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import stat
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from core.config_redact import atomic_write_text

MAX_EDIT_FILE_BYTES = 4 * 1024 * 1024
MAX_GREP_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_SNAPSHOT_TXS = 20
DEFAULT_MAX_SNAPSHOT_FILE_BYTES = 4 * 1024 * 1024

_NOISY_SEARCH_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
        "target",
    }
)

_SYMBOL_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    ".js": (
        ("class", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?class\s+([A-Za-z_$][\w$]*)")),
        ("function", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)")),
        ("const_fn", re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>")),
    ),
    ".ts": (
        ("class", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
        ("interface", re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)")),
        ("type", re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*=")),
        ("function", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)")),
        ("const_fn", re.compile(r"^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?\(")),
    ),
    ".rs": (
        ("fn", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)")),
        ("struct", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_]\w*)")),
        ("enum", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_]\w*)")),
        ("trait", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Za-z_]\w*)")),
        ("impl", re.compile(r"^\s*impl(?:<[^>]*>)?\s+([A-Za-z_][\w:<>\s,]*?)(?:\s*\{|\s+where\b)")),
    ),
    ".go": (
        ("func", re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(")),
        ("type", re.compile(r"^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b")),
    ),
    ".ps1": (
        ("function", re.compile(r"^\s*(?:function|filter)\s+([A-Za-z_][\w\-:]*)")),
        ("class", re.compile(r"^\s*class\s+([A-Za-z_]\w*)")),
    ),
    ".cs": (
        ("class", re.compile(r"^\s*(?:public|private|internal|protected|static|sealed|abstract|partial|\s)+class\s+([A-Za-z_]\w*)")),
        ("interface", re.compile(r"^\s*(?:public|private|internal|protected|partial|\s)+interface\s+([A-Za-z_]\w*)")),
        ("struct", re.compile(r"^\s*(?:public|private|internal|protected|readonly|partial|\s)+struct\s+([A-Za-z_]\w*)")),
    ),
}
_SYMBOL_PATTERNS[".jsx"] = _SYMBOL_PATTERNS[".js"]
_SYMBOL_PATTERNS[".mjs"] = _SYMBOL_PATTERNS[".js"]
_SYMBOL_PATTERNS[".cjs"] = _SYMBOL_PATTERNS[".js"]
_SYMBOL_PATTERNS[".tsx"] = _SYMBOL_PATTERNS[".ts"]


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".gpc_edit_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        last_err: OSError | None = None
        for attempt in range(6):
            try:
                os.replace(tmp_name, target)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.02 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _decode_preserving_encoding(raw: bytes) -> tuple[str, str]:
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "strict"), "utf-8-sig"
    try:
        return raw.decode("utf-8", "strict"), "utf-8"
    except UnicodeDecodeError:
        pass
    for enc in ("gb18030", "cp1252"):
        try:
            return raw.decode(enc, "strict"), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace"), "utf-8"


def _detect_newline(text: str) -> str:
    crlf = text.count("\r\n")
    lf_only = text.count("\n") - crlf
    if crlf > 0 and crlf >= lf_only:
        return "\r\n"
    return "\n"


def _normalize_newlines_for_file(s: str, target_nl: str) -> str:
    normalized = s.replace("\r\n", "\n").replace("\r", "\n")
    if target_nl == "\r\n":
        return normalized.replace("\n", "\r\n")
    return normalized


class _TxSession:
    """Single atomic file transaction capturing pre-write backups for rollback."""

    def __init__(self, store: TxSnapshotStore, label: str) -> None:
        self.store = store
        ts = time.strftime("%Y%m%d_%H%M%S")
        self.tx_id = f"tx_{ts}_{uuid.uuid4().hex[:6]}"
        self.label = str(label or "write")[:80]
        self.created_at = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.tx_dir = store.history_dir / self.tx_id
        self.entries: dict[str, dict[str, Any]] = {}
        self.committed = False
        self.rolled_back = False

    def snapshot_before_write(self, p: Path) -> None:
        norm = os.path.normcase(os.path.abspath(str(p)))
        with self.store._lock:
            if norm in self.entries:
                return
            if p.exists():
                if not p.is_file():
                    raise ValueError(f"not_regular_file:{p}")
                sz = int(p.stat().st_size)
                if sz <= self.store.max_file_bytes:
                    self.tx_dir.mkdir(parents=True, exist_ok=True)
                    safe_name = re.sub(r"[^A-Za-z0-9._\-]", "_", p.name)[:64] or "file"
                    bak_name = f"{len(self.entries):03d}_{safe_name}.bak"
                    shutil.copy2(p, self.tx_dir / bak_name)
                    self.entries[norm] = {
                        "path": str(p.resolve()),
                        "existed": True,
                        "backup": bak_name,
                        "orig_bytes": sz,
                    }
                else:
                    self.entries[norm] = {
                        "path": str(p.resolve()),
                        "existed": True,
                        "backup": None,
                        "orig_bytes": sz,
                        "unbacked_large": True,
                    }
            else:
                self.entries[norm] = {
                    "path": str(p.resolve()),
                    "existed": False,
                    "backup": None,
                    "orig_bytes": 0,
                }

    @property
    def touched_files(self) -> list[str]:
        return [e["path"] for e in self.entries.values()]

    def commit(self) -> str | None:
        with self.store._lock:
            if not self.entries or self.rolled_back:
                if self.tx_dir.exists():
                    shutil.rmtree(self.tx_dir, ignore_errors=True)
                return None
            self.tx_dir.mkdir(parents=True, exist_ok=True)
            manifest = {
                "tx_id": self.tx_id,
                "label": self.label,
                "created_at": self.created_at,
                "files": list(self.entries.values()),
            }
            atomic_write_text(
                self.tx_dir / "manifest.json",
                json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            )
            self.committed = True
            self.store._prune_locked()
            return self.tx_id

    def rollback(
        self,
        *,
        validator_fn: Callable[..., Path],
        write_check_fn: Callable[[Path], None],
    ) -> dict[str, Any]:
        with self.store._lock:
            res = self.store._apply_entries_rollback_locked(
                tx_id=self.tx_id,
                tx_dir=self.tx_dir,
                entries=list(self.entries.values()),
                label=self.label,
                validator_fn=validator_fn,
                write_check_fn=write_check_fn,
            )
            self.rolled_back = True
            return res


class TxSnapshotStore:
    """Bounded pre-write snapshot store with path-firewall-verified atomic rollback."""

    def __init__(
        self,
        history_dir: Path | str,
        *,
        max_txs: int = DEFAULT_MAX_SNAPSHOT_TXS,
        max_file_bytes: int = DEFAULT_MAX_SNAPSHOT_FILE_BYTES,
    ) -> None:
        self.history_dir = Path(history_dir)
        self.max_txs = max(1, int(max_txs))
        self.max_file_bytes = max(65536, int(max_file_bytes))
        self._lock = threading.RLock()
        self._tls = threading.local()

    @contextmanager
    def ambient_tx(self, label: str) -> Iterator[tuple[_TxSession, bool]]:
        cur = getattr(self._tls, "session", None)
        if cur is not None:
            yield cur, False
            return
        tx = _TxSession(self, label)
        self._tls.session = tx
        try:
            yield tx, True
        finally:
            self._tls.session = None

    def _prune_locked(self) -> None:
        if not self.history_dir.is_dir():
            return
        dirs = sorted(
            [d for d in self.history_dir.iterdir() if d.is_dir() and (d / "manifest.json").is_file()],
            key=lambda d: d.name,
        )
        while len(dirs) > self.max_txs:
            old = dirs.pop(0)
            shutil.rmtree(old, ignore_errors=True)

    def _apply_entries_rollback_locked(
        self,
        *,
        tx_id: str,
        tx_dir: Path,
        entries: list[dict[str, Any]],
        label: str,
        validator_fn: Callable[..., Path],
        write_check_fn: Callable[[Path], None],
    ) -> dict[str, Any]:
        restored: list[str] = []
        deleted: list[str] = []
        skipped: list[str] = []
        for entry in reversed(entries):
            raw_target = str(entry.get("path") or "")
            try:
                target = validator_fn(raw_target, must_exist=False, allow_relative=False)
                write_check_fn(target)
                if entry.get("existed"):
                    bak = entry.get("backup")
                    bak_path = (tx_dir / str(bak)) if bak else None
                    if bak_path is not None and bak_path.is_file():
                        if target.exists():
                            if target.is_dir():
                                skipped.append(f"{target} (is_directory)")
                                continue
                            if int(target.stat().st_nlink) != 1:
                                skipped.append(f"{target} (hardlink_forbidden)")
                                continue
                        data = bak_path.read_bytes()
                        _atomic_write_bytes(target, data)
                        restored.append(str(target))
                    else:
                        skipped.append(f"{target} (unbacked_or_missing_backup)")
                else:
                    if target.exists():
                        if target.is_file() and int(target.stat().st_nlink) == 1:
                            target.unlink()
                            deleted.append(str(target))
                        else:
                            skipped.append(f"{target} (not_removable_regular_file)")
            except Exception as exc:
                skipped.append(f"{raw_target} ({exc})")
        if tx_dir.exists():
            shutil.rmtree(tx_dir, ignore_errors=True)
        return {
            "ok": True,
            "rolled_back_tx_id": tx_id,
            "label": label,
            "restored": restored,
            "deleted_new": deleted,
            "skipped": skipped,
        }

    def list_txs(self) -> list[dict[str, Any]]:
        with self._lock:
            if not self.history_dir.is_dir():
                return []
            out: list[dict[str, Any]] = []
            for d in sorted(
                [x for x in self.history_dir.iterdir() if x.is_dir()],
                key=lambda x: x.name,
                reverse=True,
            ):
                mp = d / "manifest.json"
                if mp.is_file():
                    try:
                        m = json.loads(mp.read_text(encoding="utf-8"))
                        out.append(
                            {
                                "tx_id": str(m.get("tx_id") or d.name),
                                "label": str(m.get("label") or ""),
                                "created_at": str(m.get("created_at") or ""),
                                "files": [str(f.get("path") or "") for f in m.get("files", []) if isinstance(f, dict)],
                            }
                        )
                    except Exception:
                        continue
            return out

    def undo_saved_tx(
        self,
        tx_id: str | None = None,
        *,
        validator_fn: Callable[..., Path],
        write_check_fn: Callable[[Path], None],
    ) -> dict[str, Any]:
        with self._lock:
            txs = self.list_txs()
            if not txs:
                return {"ok": False, "error": "no_saved_transactions"}
            chosen = (tx_id or "").strip() or txs[0]["tx_id"]
            if not re.match(r"^tx_[0-9_]+_[a-f0-9]+$", chosen):
                return {"ok": False, "error": f"invalid_tx_id:{chosen}"}
            tx_dir = self.history_dir / chosen
            mp = tx_dir / "manifest.json"
            if not mp.is_file():
                return {"ok": False, "error": f"transaction_not_found:{chosen}"}
            try:
                m = json.loads(mp.read_text(encoding="utf-8"))
            except Exception as exc:
                return {"ok": False, "error": f"manifest_corrupt:{exc}"}
            entries = [e for e in m.get("files", []) if isinstance(e, dict)]
            return self._apply_entries_rollback_locked(
                tx_id=chosen,
                tx_dir=tx_dir,
                entries=entries,
                label=str(m.get("label") or ""),
                validator_fn=validator_fn,
                write_check_fn=write_check_fn,
            )

    def clear_txs(self) -> dict[str, Any]:
        with self._lock:
            count = len(self.list_txs())
            if self.history_dir.is_dir():
                for d in list(self.history_dir.iterdir()):
                    if d.is_dir() and d.name.startswith("tx_"):
                        shutil.rmtree(d, ignore_errors=True)
            return {"ok": True, "cleared": count}


def execute_file_edit(
    args: dict[str, Any],
    *,
    validator_fn: Callable[..., Path],
    write_check_fn: Callable[[Path], None],
    snapshot_store: TxSnapshotStore | None = None,
) -> dict[str, Any]:
    """Perform exact single or multi-block text replacement with atomic backup & write."""
    raw_p = str(args.get("path") or "").strip("\r\n")
    if not raw_p or not raw_p.strip():
        return {"ok": False, "error": "path_required"}

    raw_edits = args.get("edits")
    edit_list: list[dict[str, Any]] = []
    if isinstance(raw_edits, list) and raw_edits:
        for idx, item in enumerate(raw_edits):
            if not isinstance(item, dict):
                return {"ok": False, "error": f"invalid_edit_item:{idx}"}
            ot = item.get("old_text")
            nt = item.get("new_text")
            if not isinstance(ot, str) or not ot:
                return {"ok": False, "error": f"old_text_required:{idx}"}
            if not isinstance(nt, str):
                return {"ok": False, "error": f"new_text_must_be_string:{idx}"}
            edit_list.append({"old_text": ot, "new_text": nt, "replace_all": bool(item.get("replace_all", False))})
    else:
        ot = args.get("old_text")
        nt = args.get("new_text")
        if not isinstance(ot, str) or not ot:
            return {"ok": False, "error": "old_text_required"}
        if not isinstance(nt, str):
            return {"ok": False, "error": "new_text_must_be_string"}
        edit_list.append({"old_text": ot, "new_text": nt, "replace_all": bool(args.get("replace_all", False))})

    try:
        p = validator_fn(raw_p, must_exist=True, allow_relative=True)
        write_check_fn(p)
        st = p.stat()
        if not stat.S_ISREG(st.st_mode):
            return {"ok": False, "error": "not_regular_file"}
        if int(st.st_nlink) != 1:
            return {"ok": False, "error": "hardlink_forbidden"}
        if int(st.st_size) > MAX_EDIT_FILE_BYTES:
            return {"ok": False, "error": f"file_too_large_for_edit:max={MAX_EDIT_FILE_BYTES}"}
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    except OSError as exc:
        return {"ok": False, "error": f"edit_stat_failed:{exc}"}

    try:
        raw_bytes = p.read_bytes()
    except OSError as exc:
        return {"ok": False, "error": f"read_failed:{exc}"}

    if b"\x00" in raw_bytes[:4096]:
        return {"ok": False, "error": "binary_file_not_editable"}

    text, encoding = _decode_preserving_encoding(raw_bytes)
    file_nl = _detect_newline(text)
    updated = text
    total_replacements = 0

    for idx, ed in enumerate(edit_list):
        old_s = ed["old_text"]
        new_s = ed["new_text"]
        rep_all = ed["replace_all"]
        count = updated.count(old_s)
        if count == 0:
            norm_old = _normalize_newlines_for_file(old_s, file_nl)
            if norm_old != old_s and norm_old in updated:
                old_s = norm_old
                new_s = _normalize_newlines_for_file(new_s, file_nl)
                count = updated.count(old_s)
        if count == 0:
            return {"ok": False, "error": f"old_text_not_found:edit_index={idx}"}
        if count > 1 and not rep_all:
            return {
                "ok": False,
                "error": f"old_text_ambiguous:edit_index={idx}:matches={count}",
                "matches": count,
            }
        if rep_all:
            updated = updated.replace(old_s, new_s)
            total_replacements += count
        else:
            updated = updated.replace(old_s, new_s, 1)
            total_replacements += 1

    try:
        if encoding == "utf-8-sig":
            out_bytes = b"\xef\xbb\xbf" + updated.encode("utf-8")
        else:
            out_bytes = updated.encode(encoding)
    except UnicodeEncodeError:
        out_bytes = updated.encode("utf-8")
        encoding = "utf-8"

    tx_id: str | None = None
    try:
        if snapshot_store is not None:
            with snapshot_store.ambient_tx(f"FileEdit:{p.name}") as (tx, owned):
                tx.snapshot_before_write(p)
                _atomic_write_bytes(p, out_bytes)
                if owned:
                    tx_id = tx.commit()
                else:
                    tx_id = tx.tx_id
        else:
            _atomic_write_bytes(p, out_bytes)
    except Exception as exc:
        return {"ok": False, "error": f"edit_write_failed:{exc}"}

    return {
        "ok": True,
        "path": str(p.resolve()),
        "tx_id": tx_id,
        "edits_applied": len(edit_list),
        "replacements": total_replacements,
        "encoding": encoding,
        "newline": "CRLF" if file_nl == "\r\n" else "LF",
        "bytes_written": len(out_bytes),
    }


def execute_rollback(
    args: dict[str, Any],
    *,
    snapshot_store: TxSnapshotStore | None,
    validator_fn: Callable[..., Path],
    write_check_fn: Callable[[Path], None],
) -> dict[str, Any]:
    """List, undo, or clear pre-write atomic file snapshots."""
    if snapshot_store is None:
        return {"ok": False, "error": "snapshot_store_unavailable"}
    op = str(args.get("op") or "undo").strip().lower()
    if op == "list":
        txs = snapshot_store.list_txs()
        return {"ok": True, "count": len(txs), "transactions": txs}
    if op == "clear":
        return snapshot_store.clear_txs()
    if op == "undo":
        tx_id = args.get("tx_id")
        return snapshot_store.undo_saved_tx(
            str(tx_id) if tx_id else None,
            validator_fn=validator_fn,
            write_check_fn=write_check_fn,
        )
    return {"ok": False, "error": f"unknown_rollback_op:{op}"}


def _iter_safe_files(
    root: Path,
    *,
    pattern: str,
    recursive: bool,
    safe_entry_fn: Callable[[Path], bool],
    is_under_dir_fn: Callable[[Path, Path], bool],
    skip_noisy_dirs: bool,
    max_files: int = 2000,
) -> Iterator[Path]:
    yielded = 0
    if not recursive:
        try:
            for entry in root.glob(pattern):
                if yielded >= max_files:
                    return
                if not entry.is_file():
                    continue
                if not is_under_dir_fn(entry, root) or not safe_entry_fn(entry):
                    continue
                yielded += 1
                yield entry
        except OSError:
            return
        return

    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        cur_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dn in dirnames:
            if skip_noisy_dirs and dn in _NOISY_SEARCH_DIRS:
                continue
            cand = cur_dir / dn
            if is_under_dir_fn(cand, root) and safe_entry_fn(cand):
                kept_dirs.append(dn)
        dirnames[:] = kept_dirs
        for fn in filenames:
            if yielded >= max_files:
                return
            fp = cur_dir / fn
            if pattern != "*" and not fp.match(pattern):
                continue
            if not is_under_dir_fn(fp, root) or not safe_entry_fn(fp):
                continue
            yielded += 1
            yield fp


def _extract_python_symbols(path: Path, text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return out
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            out.append({"path": str(path), "line": int(node.lineno), "kind": "class", "name": node.name})
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append({"path": str(path), "line": int(node.lineno), "kind": "def", "name": node.name})
    out.sort(key=lambda item: item["line"])
    return out


def _extract_regex_symbols(path: Path, text: str, suffix: str) -> list[dict[str, Any]]:
    pats = _SYMBOL_PATTERNS.get(suffix)
    if not pats:
        return []
    out: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for kind, rx in pats:
            m = rx.match(line)
            if m:
                out.append({"path": str(path), "line": lineno, "kind": kind, "name": m.group(1).strip()})
                break
    return out


def execute_file_search(
    args: dict[str, Any],
    *,
    dir_validator_fn: Callable[..., Path],
    safe_entry_fn: Callable[[Path], bool],
    is_under_dir_fn: Callable[[Path, Path], bool],
) -> dict[str, Any]:
    """Multi-mode file search: legacy `files` glob + `text` content grep + `symbols` index."""
    raw_d = str(args.get("directory") or "").strip("\r\n")
    if not raw_d or not raw_d.strip():
        return {"ok": False, "error": "directory_required"}
    try:
        d = dir_validator_fn(raw_d, allow_relative=True)
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}

    pat = str(args.get("pattern") or "*").strip() or "*"
    pat_parts = re.split(r"[\\/]+", pat)
    if pat.startswith(("/", "\\")) or ":" in pat or ".." in pat_parts:
        return {"ok": False, "error": "invalid_search_pattern"}

    mode = str(args.get("mode") or "files").strip().lower()
    if mode in ("", "files", "glob"):
        rec = bool(args.get("recursive", False))
        it = d.rglob(pat) if rec else d.glob(pat)
        items: list[dict[str, Any]] = []
        try:
            for entry in it:
                if len(items) >= 100:
                    break
                if not is_under_dir_fn(entry, d):
                    continue
                if not safe_entry_fn(entry):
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
        return {"ok": True, "mode": "files", "directory": str(d.resolve()), "count": len(items), "items": items}

    if mode in ("text", "grep"):
        query = str(args.get("query") or args.get("content_pattern") or "")
        if not query:
            return {"ok": False, "error": "query_required_for_text_mode"}
        use_regex = bool(args.get("regex", False))
        case_sensitive = bool(args.get("case_sensitive", False))
        context_lines = max(0, min(3, int(args.get("context_lines") or 0)))
        max_results = max(1, min(200, int(args.get("max_results") or 50)))
        rec = bool(args.get("recursive", True))
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            rx = re.compile(query if use_regex else re.escape(query), flags)
        except re.error as exc:
            return {"ok": False, "error": f"invalid_regex:{exc}"}

        matches: list[dict[str, Any]] = []
        files_scanned = 0
        truncated = False
        for fp in _iter_safe_files(
            d,
            pattern=pat,
            recursive=rec,
            safe_entry_fn=safe_entry_fn,
            is_under_dir_fn=is_under_dir_fn,
            skip_noisy_dirs=True,
        ):
            if len(matches) >= max_results:
                truncated = True
                break
            try:
                st = fp.stat()
                if not stat.S_ISREG(st.st_mode) or int(st.st_nlink) != 1 or int(st.st_size) > MAX_GREP_FILE_BYTES:
                    continue
                raw = fp.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            files_scanned += 1
            text, _ = _decode_preserving_encoding(raw)
            lines = text.splitlines()
            for idx, line in enumerate(lines):
                if rx.search(line):
                    entry_m: dict[str, Any] = {
                        "path": str(fp),
                        "line": idx + 1,
                        "text": line[:300],
                    }
                    if context_lines > 0:
                        lo = max(0, idx - context_lines)
                        hi = min(len(lines), idx + context_lines + 1)
                        entry_m["context"] = [ln[:240] for ln in lines[lo:hi]]
                    matches.append(entry_m)
                    if len(matches) >= max_results:
                        truncated = True
                        break
        return {
            "ok": True,
            "mode": "text",
            "directory": str(d.resolve()),
            "query": query,
            "files_scanned": files_scanned,
            "count": len(matches),
            "truncated": truncated,
            "matches": matches,
        }

    if mode == "symbols":
        name_filter = str(args.get("query") or "").strip().lower()
        max_results = max(1, min(200, int(args.get("max_results") or 100)))
        rec = bool(args.get("recursive", True))
        symbols: list[dict[str, Any]] = []
        files_scanned = 0
        truncated = False
        for fp in _iter_safe_files(
            d,
            pattern=pat,
            recursive=rec,
            safe_entry_fn=safe_entry_fn,
            is_under_dir_fn=is_under_dir_fn,
            skip_noisy_dirs=True,
        ):
            if len(symbols) >= max_results:
                truncated = True
                break
            suf = fp.suffix.lower()
            if suf != ".py" and suf not in _SYMBOL_PATTERNS:
                continue
            try:
                st = fp.stat()
                if not stat.S_ISREG(st.st_mode) or int(st.st_nlink) != 1 or int(st.st_size) > MAX_GREP_FILE_BYTES:
                    continue
                raw = fp.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            files_scanned += 1
            text, _ = _decode_preserving_encoding(raw)
            found = _extract_python_symbols(fp, text) if suf == ".py" else _extract_regex_symbols(fp, text, suf)
            for sym in found:
                if name_filter and name_filter not in sym["name"].lower():
                    continue
                symbols.append(sym)
                if len(symbols) >= max_results:
                    truncated = True
                    break
        return {
            "ok": True,
            "mode": "symbols",
            "directory": str(d.resolve()),
            "files_scanned": files_scanned,
            "count": len(symbols),
            "truncated": truncated,
            "symbols": symbols,
        }

    return {"ok": False, "error": f"unknown_search_mode:{mode}"}
