"""Zero-dependency Distilled Code Library Indexer (Core PPT x 4-Quadrant x AST x Truth-Meter).

Generates `library/library.json` as a unified, LLM-context-friendly index AND clean data feed
for downstream canvas visualizers. Strictly pure Python stdlib; zero external dependencies.
"""

from __future__ import annotations

import ast
import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

LIB_DIR = Path(__file__).resolve().parent
REPO_ROOT = LIB_DIR.parent

SKIP_DIRS = {
    ".git",
    "__pycache__",
    "dist",
    "state",
    "logs",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "node_modules",
    "build",
}
ANCHOR_RE = re.compile(r"`([A-Za-z0-9_./\\-]+\.(?:py|js|ps1|html|md|toml)(?:::[A-Za-z0-9_.]+)?)`")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
FENCED_BLOCK_RE = re.compile(r"(?m)^```[^\n]*\n[\s\S]*?^```[ \t]*$")
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
HOST_PATH_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\asus\\?|[A-Za-z]:\\OneDrive\\Desktop|\.\./astrbot|astrbot，gemini|D:\\gemini-pc-core)",
    re.IGNORECASE,
)
PUBLIC_TEXT_EXTS = {".md", ".py", ".ps1", ".js", ".html", ".toml", ".yml", ".yaml", ".svg", ".cs", ".vbs", ".txt"}
PATH_LEAK_EXEMPT_FILES = {
    "verify/dual_coord_bidir_harness.py",
    "library/distill_index.py",
}


def estimate_tokens(text: str) -> int:
    """Rough bilingual token estimate (~1.8 chars/token for mixed Chinese + code)."""
    return max(1, int(round(len(text) / 1.8)))


def parse_python_module(py_path: Path, rel_posix: str) -> dict[str, Any]:
    src = py_path.read_text(encoding="utf-8", errors="replace")
    lines = src.splitlines()
    tree = ast.parse(src, filename=rel_posix)
    doc = (ast.get_docstring(tree) or "").splitlines()[0].strip() if ast.get_docstring(tree) else ""

    symbols: list[dict[str, Any]] = []
    imports: set[str] = set()

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.append(
                {
                    "qualname": node.name,
                    "kind": "function",
                    "line_start": node.lineno,
                    "line_end": getattr(node, "end_lineno", node.lineno),
                    "doc": ((ast.get_docstring(node) or "").splitlines()[0].strip() if ast.get_docstring(node) else ""),
                }
            )
        elif isinstance(node, ast.ClassDef):
            symbols.append(
                {
                    "qualname": node.name,
                    "kind": "class",
                    "line_start": node.lineno,
                    "line_end": getattr(node, "end_lineno", node.lineno),
                    "doc": ((ast.get_docstring(node) or "").splitlines()[0].strip() if ast.get_docstring(node) else ""),
                }
            )
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    symbols.append(
                        {
                            "qualname": f"{node.name}.{item.name}",
                            "kind": "method",
                            "line_start": item.lineno,
                            "line_end": getattr(item, "end_lineno", item.lineno),
                            "doc": (
                                (ast.get_docstring(item) or "").splitlines()[0].strip()
                                if ast.get_docstring(item)
                                else ""
                            ),
                        }
                    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)

    return {
        "path": rel_posix,
        "language": "python",
        "lines": len(lines),
        "summary": doc,
        "symbols": symbols,
        "raw_imports": sorted(imports),
    }


def scan_codebase(root: Path) -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, set[str]]]:
    modules: list[dict[str, Any]] = []
    py_mod_to_path: dict[str, str] = {}
    symbol_index: dict[str, set[str]] = {}

    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if rel.startswith("library/") and rel not in {"library/distill_index.py", "library/__main__.py"}:
            continue
        ext = p.suffix.lower()
        if ext == ".py":
            info = parse_python_module(p, rel)
            modules.append(info)
            mod_name = rel[:-3].replace("/", ".")
            if mod_name.endswith(".__init__"):
                mod_name = mod_name[:-9]
            py_mod_to_path[mod_name] = rel
            symbol_index[rel] = {s["qualname"] for s in info["symbols"]}
        elif ext in (".js", ".ps1", ".html", ".toml"):
            txt = p.read_text(encoding="utf-8", errors="replace")
            modules.append(
                {
                    "path": rel,
                    "language": ext.lstrip("."),
                    "lines": len(txt.splitlines()),
                    "summary": "",
                    "symbols": [],
                    "raw_imports": [],
                }
            )
            symbol_index[rel] = set()

    edges: list[dict[str, str]] = []
    for m in modules:
        if m["language"] != "python":
            continue
        seen_dst: set[str] = set()
        for imp in m["raw_imports"]:
            target = py_mod_to_path.get(imp)
            if not target:
                # Try parent package match
                parts = imp.split(".")
                if len(parts) > 1:
                    target = py_mod_to_path.get(".".join(parts[:-1]))
            if target and target != m["path"] and target not in seen_dst:
                seen_dst.add(target)
                edges.append({"from": m["path"], "to": target, "kind": "import"})
        del m["raw_imports"]

    return modules, edges, symbol_index


def parse_slide_cards(lib_dir: Path, repo_root: Path, symbol_index: dict[str, set[str]]) -> tuple[list[dict[str, Any]], list[str]]:
    cards_dir = lib_dir / "cards"
    cards: list[dict[str, Any]] = []
    broken_anchors: list[str] = []

    field_map = {
        "预期效果": "expected_outcome",
        "依赖条件": "dependencies",
        "当前分支策略": "branch_policy",
        "测谎机器指标": "machine_metrics",
    }

    for card_path in sorted(cards_dir.glob("S*.md")):
        raw = card_path.read_text(encoding="utf-8")
        lines = raw.splitlines()
        title = lines[0].lstrip("#").strip() if lines else card_path.stem
        quadrants: dict[str, str] = {}
        for ln in lines:
            for zh_key, en_key in field_map.items():
                if f"**{zh_key}" in ln and "**：" in ln:
                    quadrants[en_key] = ln.split("**：", 1)[1].strip()

        anchors: list[dict[str, Any]] = []
        for m in ANCHOR_RE.finditer(raw):
            ref = m.group(1).replace("\\", "/")
            if ref.startswith("../"):
                resolved = (repo_root / ref).resolve()
                ok = resolved.exists()
                anchors.append({"ref": ref, "exists": ok, "kind": "external_doc"})
                if not ok:
                    broken_anchors.append(f"{card_path.name} -> {ref}")
                continue
            if "::" in ref:
                fpath, sym = ref.split("::", 1)
                ok = fpath in symbol_index and sym in symbol_index[fpath]
                anchors.append({"ref": ref, "file": fpath, "symbol": sym, "exists": ok, "kind": "ast_symbol"})
                if not ok:
                    broken_anchors.append(f"{card_path.name} -> {ref}")
            else:
                ok = (repo_root / ref).exists()
                anchors.append({"ref": ref, "file": ref, "exists": ok, "kind": "repo_file"})
                if not ok:
                    broken_anchors.append(f"{card_path.name} -> {ref}")

        cards.append(
            {
                "id": card_path.stem.split("-", 1)[0],
                "slug": card_path.stem,
                "title": title,
                "card_path": f"library/cards/{card_path.name}",
                "tokens_est": estimate_tokens(raw),
                "ontology": quadrants,
                "anchors": anchors,
            }
        )
    return cards, broken_anchors


def parse_open_questions(lib_dir: Path) -> tuple[list[dict[str, Any]], int]:
    oq_path = lib_dir / "OPEN_QUESTIONS.md"
    if not oq_path.is_file():
        return [], 0
    raw = oq_path.read_text(encoding="utf-8")
    items: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for ln in raw.splitlines():
        if ln.startswith("### Q"):
            if cur:
                items.append(cur)
            qid = ln.split("·", 1)[0].replace("###", "").strip()
            cur = {"id": qid, "heading": ln.replace("###", "").strip(), "status": "open", "notes": []}
        elif cur and ln.startswith("- "):
            cur["notes"].append(ln[2:].strip())
        elif ln.startswith("## 二、"):
            if cur:
                items.append(cur)
                cur = None
    if cur:
        items.append(cur)
    return items, estimate_tokens(raw)


def probe_live_truth_meter(control_url: str = "http://127.0.0.1:18095") -> dict[str, Any]:
    """Read-only reality oscilloscope against the running local instance (zero fake-green)."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(control_url + "/health", timeout=2.0) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
            return {"reachable": True, "status": r.status, "health": data}
    except Exception as exc:
        return {"reachable": False, "error": type(exc).__name__}


def parse_ppt_soul_and_slides(ppt_path: Path, repo_root: Path, symbol_index: dict[str, set[str]]) -> tuple[dict[str, Any], dict[str, dict[str, str]], list[str]]:
    """Parse 第零幕 (4 subjective soul pillars) and 第一幕 slide summaries from LIBRARY_PPT.md."""
    raw = ppt_path.read_text(encoding="utf-8")
    soul: dict[str, list[str]] = {
        "emotional_substrate": [],
        "narrative_stance": [],
        "aesthetic_polarity": [],
        "contextual_fuel": [],
    }
    slide_meta: dict[str, dict[str, str]] = {}
    broken: list[str] = []

    sec_map = {
        "1. 情感基底": "emotional_substrate",
        "2. 叙事倾向": "narrative_stance",
        "3. 美学风格": "aesthetic_polarity",
        "4. 语境燃料": "contextual_fuel",
    }
    cur_soul: str | None = None
    cur_slide: str | None = None

    for ln in raw.splitlines():
        s = ln.strip()
        if s.startswith("### "):
            heading = s[4:].strip()
            cur_soul = None
            cur_slide = None
            for prefix, key in sec_map.items():
                if heading.startswith(prefix):
                    cur_soul = key
                    break
            if cur_soul is None and heading.startswith("Slide "):
                parts = heading.split("·", 1)
                sid = "S" + parts[0].replace("Slide", "").strip()
                cur_slide = sid
                slide_meta[sid] = {
                    "headline": parts[1].strip() if len(parts) > 1 else heading,
                    "vision": "",
                    "remedy": "",
                }
            continue
        if cur_soul and s.startswith("- "):
            soul[cur_soul].append(s[2:].strip())
        elif cur_slide and s.startswith("- "):
            if "**兑现画面**" in s and "：" in s:
                slide_meta[cur_slide]["vision"] = s.split("：", 1)[1].strip()
            elif "**解药**" in s and "：" in s:
                slide_meta[cur_slide]["remedy"] = s.split("：", 1)[1].strip()

    for m in ANCHOR_RE.finditer(raw):
        ref = m.group(1).replace("\\", "/")
        if ref.startswith("./"):
            continue
        if "::" in ref:
            fpath, sym = ref.split("::", 1)
            if not (fpath in symbol_index and sym in symbol_index[fpath]):
                broken.append(f"LIBRARY_PPT.md -> {ref}")
        else:
            if not (repo_root / ref).exists():
                broken.append(f"LIBRARY_PPT.md -> {ref}")

    return soul, slide_meta, broken


COLD_START_8_STATES: list[dict[str, Any]] = [
    {"rank": 1, "tuple": [2, 2, 2], "s_cold": 6, "label": "直连·免费·免域名", "channels": ["cloudflared_quick", "ssh_backup"], "status": "real_primary"},
    {"rank": 2, "tuple": [1, 2, 2], "s_cold": 5, "label": "需注册·免费·免域名", "channels": ["tailscale_funnel", "zrok_hosted", "ngrok_free"], "status": "real_upgrade"},
    {"rank": 3, "tuple": [2, 1, 2], "s_cold": 5, "label": "直连·付费·免域名", "channels": [], "status": "theoretical_scarce"},
    {"rank": 4, "tuple": [2, 2, 1], "s_cold": 5, "label": "直连·免费·非免域名", "channels": ["existing_reverse_proxy_url"], "status": "niche_existing_proxy"},
    {"rank": 5, "tuple": [1, 2, 1], "s_cold": 4, "label": "需注册·免费隧道·自有域名", "channels": ["cloudflared_named", "self_hosted_frp_caddy"], "status": "real_pro"},
    {"rank": 6, "tuple": [1, 1, 2], "s_cold": 4, "label": "需注册·付费·免域名", "channels": ["ngrok_paid", "pinggy_pro"], "status": "real_paid_hosted"},
    {"rank": 7, "tuple": [2, 1, 1], "s_cold": 4, "label": "直连·付费·非免域名", "channels": [], "status": "theoretical_none"},
    {"rank": 8, "tuple": [1, 1, 1], "s_cold": 3, "label": "需注册·付费·自有域名", "channels": ["custom_domain_vps_full"], "status": "real_sovereign"},
]

SIX_AXIS_CHANNEL_SCORES: list[dict[str, Any]] = [
    {"id": "cloudflared_quick", "name": "Cloudflare Quick", "cold": {"direct": 2, "free": 2, "no_domain": 2}, "upgrade": {"secure": 2, "fast": 1, "stable": 1}, "s_cold": 6, "s_upg": 4, "s_tot": 10, "implemented": True},
    {"id": "ssh_backup", "name": "Windows 内置 OpenSSH", "cold": {"direct": 2, "free": 2, "no_domain": 2}, "upgrade": {"secure": 1, "fast": 1, "stable": 1}, "s_cold": 6, "s_upg": 3, "s_tot": 9, "implemented": True},
    {"id": "tailscale_funnel", "name": "Tailscale Funnel (*.ts.net)", "cold": {"direct": 1, "free": 2, "no_domain": 2}, "upgrade": {"secure": 2, "fast": 2, "stable": 2}, "s_cold": 5, "s_upg": 6, "s_tot": 11, "implemented": True},
    {"id": "zrok_hosted", "name": "zrok 托管 (Apache 2.0)", "cold": {"direct": 1, "free": 2, "no_domain": 2}, "upgrade": {"secure": 2, "fast": 2, "stable": 2}, "s_cold": 5, "s_upg": 6, "s_tot": 11, "implemented": False},
    {"id": "ngrok_free", "name": "ngrok Free", "cold": {"direct": 1, "free": 2, "no_domain": 2}, "upgrade": {"secure": 2, "fast": 1, "stable": 1}, "s_cold": 5, "s_upg": 4, "s_tot": 9, "implemented": True},
    {"id": "cloudflared_named", "name": "Cloudflare Named Tunnel", "cold": {"direct": 1, "free": 2, "no_domain": 1}, "upgrade": {"secure": 2, "fast": 2, "stable": 2}, "s_cold": 4, "s_upg": 6, "s_tot": 10, "implemented": True},
    {"id": "custom_domain", "name": "自定义域名 + 自有反代/密钥", "cold": {"direct": 1, "free": 1, "no_domain": 1}, "upgrade": {"secure": 2, "fast": 2, "stable": 2}, "s_cold": 3, "s_upg": 6, "s_tot": 9, "implemented": True},
]


def parse_strategies_doc(lib_dir: Path) -> tuple[dict[str, Any], int]:
    st_path = lib_dir / "STRATEGIES_AND_METRICS.md"
    if not st_path.is_file():
        return {"path": None, "cold_start_8_states": [], "six_axis_scores": []}, 0
    raw = st_path.read_text(encoding="utf-8")
    return {
        "path": "library/STRATEGIES_AND_METRICS.md",
        "cold_start_axes": ["direct(2/1)", "free(2/1)", "no_domain(2/1)"],
        "upgrade_axes": ["secure(2/1)", "fast(2/1)", "stable(2/1)"],
        "cold_start_8_states": COLD_START_8_STATES,
        "six_axis_scores": SIX_AXIS_CHANNEL_SCORES,
        "counterfactual_worlds_count": 7,
        "counterfactual_worlds_source": "ingress/guidance.py::COUNTERFACTUAL_WORLDS",
    }, estimate_tokens(raw)


def parse_dependencies_doc(lib_dir: Path) -> tuple[dict[str, Any], int]:
    dep_path = lib_dir / "DEPENDENCIES.md"
    if not dep_path.is_file():
        return {"path": None, "sections": []}, 0
    raw = dep_path.read_text(encoding="utf-8")
    sections: list[str] = [ln.lstrip("#").strip() for ln in raw.splitlines() if ln.startswith("## ")]
    return {"path": "library/DEPENDENCIES.md", "sections": sections}, estimate_tokens(raw)


def parse_entropy_quadrants(
    lib_dir: Path,
    repo_root: Path,
    symbol_index: dict[str, set[str]],
) -> tuple[dict[str, Any], list[str]]:
    """Parse Coordinate System 2 (Low/High Entropy x Abstract/Concrete) and validate all AST anchors."""
    ent_dir = lib_dir / "entropy"
    specs = [
        ("E1_pitch_ppt", "E1_PITCH_PPT.md", "low_entropy", "abstract"),
        ("E2_formal_equations", "E2_FORMAL_EQUATIONS.md", "low_entropy", "concrete"),
        ("E3_pseudocode_notes", "E3_PSEUDOCODE_NOTES.md", "high_entropy", "abstract"),
        ("E4_production_code_map", "E4_PRODUCTION_CODE_MAP.md", "high_entropy", "concrete"),
    ]
    quads: dict[str, Any] = {}
    broken: list[str] = []
    for key, fname, ent_lvl, abs_lvl in specs:
        p = ent_dir / fname
        if not p.is_file():
            quads[key] = {"exists": False, "path": f"library/entropy/{fname}"}
            continue
        raw = p.read_text(encoding="utf-8")
        headings = [ln.lstrip("#").strip() for ln in raw.splitlines() if ln.startswith(("## ", "### "))]
        anchor_count = 0
        for m in ANCHOR_RE.finditer(raw):
            ref = m.group(1).replace("\\", "/")
            if ref.startswith("./"):
                continue
            anchor_count += 1
            if "::" in ref:
                fpath, sym = ref.split("::", 1)
                if not (fpath in symbol_index and sym in symbol_index[fpath]):
                    broken.append(f"entropy/{fname} -> {ref}")
            else:
                if not (repo_root / ref).exists():
                    broken.append(f"entropy/{fname} -> {ref}")
        quads[key] = {
            "exists": True,
            "path": f"library/entropy/{fname}",
            "entropy": ent_lvl,
            "abstraction": abs_lvl,
            "tokens_est": estimate_tokens(raw),
            "sections": headings,
            "verified_anchors": anchor_count,
        }
    return quads, broken


def audit_public_markdown_links(repo_root: Path) -> list[str]:
    """Verify all relative Markdown links/images resolve cleanly inside `repo_root` (0 external 404s)."""
    root_resolved = repo_root.resolve()
    broken: list[str] = []

    for md_path in sorted(repo_root.rglob("*.md")):
        if any(part in SKIP_DIRS for part in md_path.parts):
            continue
        if not md_path.is_file():
            continue
        rel_md = md_path.relative_to(repo_root).as_posix()
        raw = md_path.read_text(encoding="utf-8", errors="replace")
        # Strip fenced code blocks and inline code spans so code examples are not misread as links
        cleaned = FENCED_BLOCK_RE.sub("", raw)
        cleaned = INLINE_CODE_RE.sub("", cleaned)

        for m in MD_LINK_RE.finditer(cleaned):
            href = m.group(1).strip()
            if not href:
                continue
            if href.startswith("<") and ">" in href:
                href = href[1 : href.index(">")].strip()
            else:
                # Strip optional Markdown link title: (path/to/file.md "Title")
                href = href.split()[0].strip()
            low = href.lower()
            if low.startswith(("http://", "https://", "mailto:", "tel:", "data:")) or href.startswith("#"):
                continue
            href_no_frag = href.split("#", 1)[0].split("?", 1)[0].strip()
            if not href_no_frag:
                continue
            href_decoded = urllib.parse.unquote(href_no_frag)
            try:
                target = (md_path.parent / href_decoded).resolve()
            except OSError:
                broken.append(f"{rel_md} -> {href} (invalid_path)")
                continue
            if not target.is_relative_to(root_resolved):
                broken.append(f"{rel_md} -> {href} (escapes_repo_root)")
                continue
            if not target.exists():
                broken.append(f"{rel_md} -> {href} (missing_target)")

    return broken


def audit_public_path_leaks(repo_root: Path) -> list[str]:
    """Scan public repo text files for hardcoded host/developer or external cross-repo paths."""
    leaks: list[str] = []
    for p in sorted(repo_root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file() or p.suffix.lower() not in PUBLIC_TEXT_EXTS:
            continue
        rel = p.relative_to(repo_root).as_posix()
        if rel in PATH_LEAK_EXEMPT_FILES or rel.startswith("tests/"):
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(txt.splitlines(), 1):
            m = HOST_PATH_LEAK_RE.search(line)
            if m:
                leaks.append(f"{rel}:{lineno} -> {m.group(0)}")
    return leaks


def inspect_pyproject(repo_root: Path, expected_version: str) -> dict[str, Any]:
    """Inspect `pyproject.toml` for version alignment, zero-dependency guarantee, and CLI scripts."""
    pp = repo_root / "pyproject.toml"
    if not pp.is_file():
        return {
            "exists": False,
            "path": "pyproject.toml",
            "version": None,
            "version_matches": False,
            "zero_dependencies": False,
            "requires_python": None,
            "scripts": {},
        }
    raw_bytes = pp.read_bytes()
    if tomllib is not None:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
        proj = data.get("project") or {}
        py_ver = str(proj.get("version") or "")
        deps = proj.get("dependencies")
        scripts = dict(proj.get("scripts") or {})
        req_py = proj.get("requires-python")
        zero_deps = isinstance(deps, list) and len(deps) == 0
    else:  # pragma: no cover - Python 3.10 fallback
        raw_txt = raw_bytes.decode("utf-8", errors="replace")
        m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', raw_txt)
        m_req = re.search(r'(?m)^requires-python\s*=\s*"([^"]+)"', raw_txt)
        m_dep = re.search(r"(?m)^dependencies\s*=\s*\[\s*\]", raw_txt)
        py_ver = m_ver.group(1) if m_ver else ""
        req_py = m_req.group(1) if m_req else None
        zero_deps = m_dep is not None
        scripts = {}
    return {
        "exists": True,
        "path": "pyproject.toml",
        "version": py_ver,
        "version_matches": py_ver == expected_version,
        "zero_dependencies": zero_deps,
        "requires_python": req_py,
        "scripts": scripts,
    }


def inspect_client_sdk_version(repo_root: Path, expected_version: str) -> dict[str, Any]:
    """AST-extract `CLIENT_SDK_VERSION` from `station/gpc_client.py` and check equality with VERSION."""
    sdk_p = repo_root / "station" / "gpc_client.py"
    if not sdk_p.is_file():
        return {
            "exists": False,
            "path": "station/gpc_client.py",
            "version": None,
            "expected_version": expected_version,
            "version_matches": False,
        }
    sdk_ver: str | None = None
    try:
        tree = ast.parse(sdk_p.read_text(encoding="utf-8"), filename=str(sdk_p))
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == "CLIENT_SDK_VERSION":
                        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                            sdk_ver = node.value.value
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.target.id == "CLIENT_SDK_VERSION":
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        sdk_ver = node.value.value
    except Exception:
        sdk_ver = None
    return {
        "exists": True,
        "path": "station/gpc_client.py",
        "version": sdk_ver,
        "expected_version": expected_version,
        "version_matches": sdk_ver == expected_version,
    }


def _normalize_symbol(text: str) -> str:
    """Normalize symbol/text by removing `_`, `-`, whitespace, and `/` before case-insensitive matching."""
    return re.sub(r"[\s_\-/]+", "", text).lower()


def _parse_semver_tuple(ver_str: str) -> tuple[int, int, int] | None:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", ver_str)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _expand_prefixed_ids(text: str, prefix: str) -> set[str]:
    """Expand single IDs (`M01`, `PS02`) and ranges (`M01..M20`, `PS01-PS04`, `PS01–PS04`) into exact ID sets."""
    out: set[str] = set()
    # Match ranges like M01..M20, M01-M20, PS01–PS04
    range_re = re.compile(rf"\b{re.escape(prefix)}(\d{{2}})\s*(?:\.\.|-|–|—)\s*(?:{re.escape(prefix)})?(\d{{2}})\b")
    for m in range_re.finditer(text):
        lo, hi = int(m.group(1)), int(m.group(2))
        if lo <= hi:
            for n in range(lo, hi + 1):
                out.add(f"{prefix}{n:02d}")
    # Also match individual IDs
    single_re = re.compile(rf"\b({re.escape(prefix)}\d{{2}})\b")
    for m in single_re.finditer(text):
        out.add(m.group(1))
    return out


def _collect_py_ast_identifiers(src: str, rel_posix: str) -> list[tuple[str, int]]:
    """Collect identifier & definition names from a Python module AST for forbidden-symbol auditing."""
    out: list[tuple[str, int]] = []
    tree = ast.parse(src, filename=rel_posix)
    for node in ast.walk(tree):
        lineno = int(getattr(node, "lineno", 0) or 0)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.append((node.name, lineno))
        elif isinstance(node, ast.Name):
            out.append((node.id, lineno))
        elif isinstance(node, ast.Attribute):
            out.append((node.attr, lineno))
        elif isinstance(node, ast.arg):
            out.append((node.arg, lineno))
        elif isinstance(node, ast.alias):
            out.append((node.name, lineno))
            if node.asname:
                out.append((node.asname, lineno))
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.append((node.module, lineno))
    return out


def audit_module_registry(lib_dir: Path, repo_root: Path) -> dict[str, Any]:
    """Closed-world bijection & forbidden-symbol audit against `library/MODULE_REGISTRY.json` (F12)."""
    reg_path = lib_dir / "MODULE_REGISTRY.json"
    version_p = repo_root / "VERSION"
    expected_version = version_p.read_text(encoding="utf-8").strip() if version_p.is_file() else "unknown"

    errors: list[str] = []
    if not reg_path.is_file():
        return {
            "passed": False,
            "exists": False,
            "path": "library/MODULE_REGISTRY.json",
            "schema": None,
            "version": None,
            "expected_version": expected_version,
            "version_matches": False,
            "modules_count": 0,
            "registered_files_count": 0,
            "actual_covered_files_count": 0,
            "unregistered_files": [],
            "missing_registered_files": [],
            "forbidden_symbol_hits": [],
            "referenced_pseudocode_ids": [],
            "errors": ["missing library/MODULE_REGISTRY.json"],
        }

    try:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "passed": False,
            "exists": True,
            "path": "library/MODULE_REGISTRY.json",
            "schema": None,
            "version": None,
            "expected_version": expected_version,
            "version_matches": False,
            "modules_count": 0,
            "registered_files_count": 0,
            "actual_covered_files_count": 0,
            "unregistered_files": [],
            "missing_registered_files": [],
            "forbidden_symbol_hits": [],
            "referenced_pseudocode_ids": [],
            "errors": [f"invalid_json:{type(exc).__name__}:{exc}"],
        }

    reg_version = str(reg.get("version") or "")
    version_matches = reg_version == expected_version
    if not version_matches:
        errors.append(f"registry version {reg_version!r} != VERSION {expected_version!r}")

    covered_roots = list(reg.get("covered_roots") or [])
    root_code_exts = {str(e).lower() for e in (reg.get("root_code_exts") or [])}
    ignored_filenames = set(reg.get("ignored_filenames") or ["__init__.py"])
    forbidden_symbols = [str(s) for s in (reg.get("forbidden_symbols") or []) if str(s)]
    modules_list = list(reg.get("modules") or [])

    # 1. Enumerate actual closed-world files under covered_roots + repo root code extensions
    actual_files: set[str] = set()
    for root_name in covered_roots:
        sub_dir = repo_root / root_name
        if not sub_dir.is_dir():
            errors.append(f"covered_root missing: {root_name}")
            continue
        for p in sorted(sub_dir.rglob("*")):
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if not p.is_file() or p.name in ignored_filenames:
                continue
            actual_files.add(p.relative_to(repo_root).as_posix())

    for p in sorted(repo_root.iterdir()):
        if not p.is_file() or p.name in ignored_filenames:
            continue
        if p.suffix.lower() in root_code_exts:
            actual_files.add(p.relative_to(repo_root).as_posix())

    # 2. Validate sequential M01..Mn metadata and collect registered file set
    registered_files: set[str] = set()
    seen_ids: set[str] = set()
    all_module_ids: list[str] = []
    referenced_ps_ids: set[str] = set()
    ps_to_modules: dict[str, set[str]] = {}
    ps_to_outcomes: dict[str, set[str]] = {}
    if not modules_list:
        errors.append("modules list is empty")

    for idx, mod in enumerate(modules_list, 1):
        expected_id = f"M{idx:02d}"
        mid = str(mod.get("id") or "")
        if mid != expected_id:
            errors.append(f"module index {idx} expected id {expected_id}, got {mid!r}")
        if mid in seen_ids:
            errors.append(f"duplicate module id: {mid}")
        seen_ids.add(mid)
        if mid:
            all_module_ids.append(mid)

        if mod.get("role") != "necessary_lifecycle":
            errors.append(f"{mid}: role must be 'necessary_lifecycle', got {mod.get('role')!r}")
        if mod.get("approved_by_human") is not True:
            errors.append(f"{mid}: approved_by_human must be true")
        if str(mod.get("version") or "") != expected_version:
            errors.append(f"{mid}: version {mod.get('version')!r} != {expected_version!r}")

        outcome_refs = list(mod.get("outcome_refs") or [])
        if not outcome_refs or any(not re.fullmatch(r"S[1-5]", str(o)) for o in outcome_refs):
            errors.append(f"{mid}: invalid or empty outcome_refs {outcome_refs!r}")

        ps_refs = list(mod.get("pseudocode_refs") or [])
        if not ps_refs or any(not re.fullmatch(r"PS\d{2}", str(ps)) for ps in ps_refs):
            errors.append(f"{mid}: invalid or empty pseudocode_refs {ps_refs!r}")
        else:
            for ps in ps_refs:
                ps_s = str(ps)
                referenced_ps_ids.add(ps_s)
                ps_to_modules.setdefault(ps_s, set()).add(mid)
                ps_to_outcomes.setdefault(ps_s, set()).update(str(o) for o in outcome_refs)

        if not str(mod.get("rationale") or "").strip():
            errors.append(f"{mid}: missing rationale")

        m_files = list(mod.get("files") or [])
        if not m_files:
            errors.append(f"{mid}: files list is empty")
        for frel in m_files:
            norm = str(frel).replace("\\", "/")
            if norm in registered_files:
                errors.append(f"duplicate registered file across modules: {norm}")
            registered_files.add(norm)

    unregistered_files = sorted(actual_files - registered_files)
    missing_registered_files = sorted(registered_files - actual_files)

    # 3. Dual-layer normalized forbidden-symbol scan (Python AST + line text, stripping `_ - space /`)
    forbidden_norm = [(sym, _normalize_symbol(sym)) for sym in forbidden_symbols if _normalize_symbol(sym)]
    forbidden_hits: list[dict[str, Any]] = []
    for frel in sorted(registered_files):
        fpath = repo_root / frel
        if not fpath.is_file():
            continue
        src = fpath.read_text(encoding="utf-8", errors="replace")
        seen_file_hits: set[tuple[str, str, int]] = set()

        if fpath.suffix.lower() == ".py":
            try:
                for ident, lineno in _collect_py_ast_identifiers(src, frel):
                    ident_norm = _normalize_symbol(ident)
                    for sym, sym_norm in forbidden_norm:
                        if ident_norm == sym_norm or (len(sym_norm) >= 6 and sym_norm in ident_norm):
                            key = (sym, "ast", lineno)
                            if key not in seen_file_hits:
                                seen_file_hits.add(key)
                                forbidden_hits.append({"file": frel, "symbol": sym, "kind": "ast", "line": lineno})
            except SyntaxError as exc:
                errors.append(f"ast_parse_failed:{frel}:{exc}")

        for lineno, line in enumerate(src.splitlines(), 1):
            line_norm = _normalize_symbol(line)
            for sym, sym_norm in forbidden_norm:
                if sym_norm in line_norm:
                    key = (sym, "substring", lineno)
                    if key not in seen_file_hits:
                        seen_file_hits.add(key)
                        forbidden_hits.append({"file": frel, "symbol": sym, "kind": "substring", "line": lineno})

    passed = (
        version_matches
        and not unregistered_files
        and not missing_registered_files
        and not forbidden_hits
        and not errors
    )
    return {
        "passed": passed,
        "exists": True,
        "path": "library/MODULE_REGISTRY.json",
        "schema": reg.get("schema"),
        "version": reg_version,
        "expected_version": expected_version,
        "version_matches": version_matches,
        "modules_count": len(modules_list),
        "all_module_ids": all_module_ids,
        "registered_files_count": len(registered_files),
        "actual_covered_files_count": len(actual_files),
        "unregistered_files": unregistered_files,
        "missing_registered_files": missing_registered_files,
        "forbidden_symbol_hits": forbidden_hits,
        "referenced_pseudocode_ids": sorted(referenced_ps_ids),
        "ps_to_modules": {k: sorted(v) for k, v in sorted(ps_to_modules.items())},
        "ps_to_outcomes": {k: sorted(v) for k, v in sorted(ps_to_outcomes.items())},
        "errors": errors,
    }


def audit_pseudocode_governance(
    lib_dir: Path,
    registry: dict[str, Any],
    expected_version: str,
) -> dict[str, Any]:
    """Audit E3 pseudocode numbered sections (PS01..PS05), cross-registry set equality, and rationale ledger (F12)."""
    e3_path = lib_dir / "entropy" / "E3_PSEUDOCODE_NOTES.md"
    governance_errors: list[str] = []
    if not e3_path.is_file():
        return {
            "passed": False,
            "path": "library/entropy/E3_PSEUDOCODE_NOTES.md",
            "expected_version": expected_version,
            "sections_found": [],
            "missing_sections": list(registry.get("referenced_pseudocode_ids") or []),
            "ledger_has_current_version": False,
            "ledger_entries_for_version": 0,
            "governance_errors": ["missing library/entropy/E3_PSEUDOCODE_NOTES.md"],
        }

    raw = e3_path.read_text(encoding="utf-8")
    lines = raw.splitlines()

    # Parse all `### PSxx` sections and trailing evolution ledger
    sections: dict[str, str] = {}
    cur_id: str | None = None
    cur_buf: list[str] = []
    ledger_lines: list[str] = []
    in_ledger = False

    for ln in lines:
        m_ps = re.match(r"^###\s+(PS\d+)\b", ln.strip())
        if m_ps:
            if cur_id is not None:
                sections[cur_id] = "\n".join(cur_buf)
            cur_id = m_ps.group(1)
            cur_buf = [ln]
            in_ledger = False
            continue
        if ln.startswith("## "):
            if cur_id is not None:
                sections[cur_id] = "\n".join(cur_buf)
                cur_id = None
                cur_buf = []
            in_ledger = "台账" in ln or "Ledger" in ln or "演进" in ln
            if in_ledger:
                ledger_lines.append(ln)
            continue
        if cur_id is not None:
            cur_buf.append(ln)
        elif in_ledger:
            ledger_lines.append(ln)
    if cur_id is not None:
        sections[cur_id] = "\n".join(cur_buf)

    if not sections:
        governance_errors.append("no `### PSxx` sections found in E3_PSEUDOCODE_NOTES.md")

    required_ps = set(registry.get("referenced_pseudocode_ids") or [])
    missing_sections = sorted(ps for ps in required_ps if ps not in sections)
    if missing_sections:
        governance_errors.append(f"referenced pseudocode sections missing: {missing_sections}")

    # Parse ledger rows: map each PSxx -> set of recorded semver strings (with non-empty rationale)
    semver_re = re.compile(r"\bv(\d+\.\d+\.\d+)\b")
    outcome_re = re.compile(r"\bS[1-5]\b")
    ver_tag = f"v{expected_version}"
    ledger_ps_versions: dict[str, set[str]] = {}
    ledger_entries_current = 0
    ledger_ps_at_current: set[str] = set()

    if not ledger_lines:
        governance_errors.append("missing trailing pseudocode evolution & rationale ledger section")
    else:
        for ln in ledger_lines:
            s = ln.strip()
            if not s.startswith("|"):
                continue
            cells = [c.strip() for c in s.strip("|").split("|")]
            if len(cells) < 4:
                continue
            m_lver = semver_re.search(cells[0])
            if not m_lver:
                continue
            row_ver = f"v{m_lver.group(1)}"
            rationale_cell = cells[-1]
            if len(rationale_cell) < 8:
                governance_errors.append(f"ledger row for {row_ver} ({cells[1]}) has empty or too-short rationale")
                continue
            row_ps_ids = _expand_prefixed_ids(cells[1], "PS")
            if not row_ps_ids:
                governance_errors.append(f"ledger row for {row_ver} does not name any PSxx section: {cells[1]!r}")
                continue
            for pid in row_ps_ids:
                ledger_ps_versions.setdefault(pid, set()).add(row_ver)
                if row_ver == ver_tag:
                    ledger_ps_at_current.add(pid)
            if row_ver == ver_tag:
                ledger_entries_current += 1

    # Cross-check each PSxx header metadata: version, outcomes, modules vs MODULE_REGISTRY.json + ledger
    all_reg_modules = set(registry.get("all_module_ids") or [])
    ps_to_modules_reg = {k: set(v) for k, v in (registry.get("ps_to_modules") or {}).items()}
    ps_to_outcomes_reg = {k: set(v) for k, v in (registry.get("ps_to_outcomes") or {}).items()}

    section_versions: dict[str, str] = {}
    for ps_id, body in sorted(sections.items()):
        meta_part = body.split("```", 1)[0]
        meta_lines = meta_part.splitlines()

        ver_line = next((ln for ln in meta_lines if "version" in ln.lower()), meta_part)
        out_line = next((ln for ln in meta_lines if "outcomes" in ln.lower()), "")
        mod_line = next((ln for ln in meta_lines if "modules" in ln.lower()), "")

        m_ver = semver_re.search(ver_line)
        if not m_ver:
            governance_errors.append(f"{ps_id}: missing explicit semver (vX.Y.Z) in metadata header")
        else:
            ps_ver = f"v{m_ver.group(1)}"
            section_versions[ps_id] = ps_ver
            recorded = ledger_ps_versions.get(ps_id) or set()
            if ps_ver not in recorded:
                governance_errors.append(
                    f"{ps_id}: header version {ps_ver} has no matching non-empty rationale row in ledger (recorded={sorted(recorded)})"
                )
            elif recorded:
                max_rec = max(recorded, key=lambda v: _parse_semver_tuple(v) or (0, 0, 0))
                if (_parse_semver_tuple(ps_ver) or (0, 0, 0)) != (_parse_semver_tuple(max_rec) or (0, 0, 0)):
                    governance_errors.append(
                        f"{ps_id}: header version {ps_ver} lags behind max ledger version {max_rec}"
                    )

        # Every PS section must have a non-empty rationale row for current expected_version
        if ps_id not in ledger_ps_at_current:
            governance_errors.append(f"{ps_id}: missing non-empty rationale ledger row for {ver_tag}")

        # Outcomes cross-check
        e3_outcomes = set(outcome_re.findall(out_line))
        if not e3_outcomes:
            governance_errors.append(f"{ps_id}: missing expected outcome trace (S1-S5) in `outcomes:` metadata")
        elif ps_id in ps_to_outcomes_reg and e3_outcomes != ps_to_outcomes_reg[ps_id]:
            governance_errors.append(
                f"{ps_id}: E3 outcomes {sorted(e3_outcomes)} != MODULE_REGISTRY outcome_refs union {sorted(ps_to_outcomes_reg[ps_id])}"
            )

        # Modules cross-check (supporting ranges like M01..M20)
        e3_modules = _expand_prefixed_ids(mod_line, "M")
        if not e3_modules:
            governance_errors.append(f"{ps_id}: missing `modules:` metadata header")
        else:
            unknown_mods = sorted(e3_modules - all_reg_modules)
            if unknown_mods:
                governance_errors.append(f"{ps_id}: E3 modules references unregistered IDs {unknown_mods}")
            if ps_id in ps_to_modules_reg:
                if e3_modules != ps_to_modules_reg[ps_id]:
                    governance_errors.append(
                        f"{ps_id}: E3 modules {sorted(e3_modules)} != MODULE_REGISTRY modules {sorted(ps_to_modules_reg[ps_id])}"
                    )
            else:
                # Meta-governance section (e.g., PS05) must cover the exact closed-world set M01..Mn
                if e3_modules != all_reg_modules:
                    governance_errors.append(
                        f"{ps_id}: meta-governance E3 modules {sorted(e3_modules)} != all registered modules {sorted(all_reg_modules)}"
                    )

    ledger_ok = bool(sections) and all(pid in ledger_ps_at_current for pid in sections)
    passed = (len(sections) > 0) and not missing_sections and ledger_ok and not governance_errors
    return {
        "passed": passed,
        "path": "library/entropy/E3_PSEUDOCODE_NOTES.md",
        "expected_version": expected_version,
        "sections_found": sorted(sections.keys()),
        "section_versions": section_versions,
        "missing_sections": missing_sections,
        "ledger_has_current_version": ledger_ok,
        "ledger_entries_for_version": ledger_entries_current,
        "ledger_sections_covered_at_version": sorted(ledger_ps_at_current),
        "governance_errors": governance_errors,
    }


def build_library(control_url: str = "http://127.0.0.1:18095") -> dict[str, Any]:
    ppt_path = LIB_DIR / "LIBRARY_PPT.md"
    ppt_raw = ppt_path.read_text(encoding="utf-8")
    modules, edges, symbol_index = scan_codebase(REPO_ROOT)
    soul, slide_meta, ppt_broken = parse_ppt_soul_and_slides(ppt_path, REPO_ROOT, symbol_index)
    cards, broken_anchors = parse_slide_cards(LIB_DIR, REPO_ROOT, symbol_index)
    entropy_quads, ent_broken = parse_entropy_quadrants(LIB_DIR, REPO_ROOT, symbol_index)
    for c in cards:
        sm = slide_meta.get(c["id"], {})
        c["headline"] = sm.get("headline") or c["title"]
        c["vision"] = sm.get("vision") or ""
        c["remedy"] = sm.get("remedy") or ""
    all_broken = ppt_broken + broken_anchors + ent_broken
    broken_md_links = audit_public_markdown_links(REPO_ROOT)
    leaked_paths = audit_public_path_leaks(REPO_ROOT)
    open_qs, oq_tokens = parse_open_questions(LIB_DIR)
    deps_meta, deps_tokens = parse_dependencies_doc(LIB_DIR)
    strat_meta, strat_tokens = parse_strategies_doc(LIB_DIR)
    live_probe = probe_live_truth_meter(control_url=control_url)

    version_p = REPO_ROOT / "VERSION"
    version = version_p.read_text(encoding="utf-8").strip() if version_p.is_file() else "unknown"

    ver_report_p = LIB_DIR / "verification_report.json"
    bidir_summary: dict[str, Any] | None = None
    if ver_report_p.is_file():
        try:
            vr = json.loads(ver_report_p.read_text(encoding="utf-8"))
            vr_ver = str(vr.get("version") or "")
            bidir_summary = {
                "schema": vr.get("schema"),
                "version": vr_ver,
                "version_matches": vr_ver == version,
                "generated_at_epoch": vr.get("generated_at_epoch"),
                "overall_passed": bool(vr.get("overall_passed")),
                "sandbox_bidir_v5": vr.get("sandbox_bidir_v5"),
                "live_public_tier2_v5": vr.get("live_public_tier2_v5"),
                "terminal_expectation_v5": vr.get("terminal_expectation_v5"),
                "early_stop_gaps": (vr.get("terminal_expectation_ledger") or {}).get("early_stop_gaps") or [],
                "summary": vr.get("summary") or {},
                "report_path": "library/verification_report.json",
            }
        except Exception:
            bidir_summary = None

    packaging = inspect_pyproject(REPO_ROOT, version)
    client_sdk_meta = inspect_client_sdk_version(REPO_ROOT, version)
    module_registry = audit_module_registry(LIB_DIR, REPO_ROOT)
    pseudocode_governance = audit_pseudocode_governance(LIB_DIR, module_registry, version)

    payload = {
        "schema": "distilled-code-library/v2.0",
        "project": "Gemini PC Core",
        "version": version,
        "generated_at_epoch": int(time.time()),
        "philosophy": {
            "center": "expected_outcomes_x_executive_ppt",
            "anti_truth_machine": True,
            "non_monotonic_revisions": True,
            "coordinates": {
                "coord1_ontology": ["expected_outcome", "dependencies", "strategy_forks", "machine_metrics"],
                "coord2_entropy": ["E1_pitch_ppt", "E2_formal_equations", "E3_pseudocode_notes", "E4_production_code_map"],
            },
        },
        "context_budget": {
            "coord1_L0_ppt_tokens_est": estimate_tokens(ppt_raw),
            "coord1_dependencies_tokens_est": deps_tokens,
            "coord1_strategies_metrics_tokens_est": strat_tokens,
            "coord1_cards_total_tokens_est": sum(c["tokens_est"] for c in cards),
            "coord1_open_questions_tokens_est": oq_tokens,
            "coord2_entropy_tokens_est": {k: v.get("tokens_est", 0) for k, v in entropy_quads.items()},
            "L3_source_files_count": len(modules),
            "L3_total_code_lines": sum(m["lines"] for m in modules),
        },
        "integrity": {
            "broken_anchors_count": len(all_broken),
            "broken_anchors": all_broken,
            "broken_markdown_links_count": len(broken_md_links),
            "broken_markdown_links": broken_md_links,
            "leaked_paths_count": len(leaked_paths),
            "leaked_paths": leaked_paths,
            "pyproject_version_matches": packaging["version_matches"],
            "pyproject_zero_dependencies": packaging["zero_dependencies"],
            "client_sdk_version": client_sdk_meta["version"],
            "client_sdk_version_matches": bool(client_sdk_meta["version_matches"]),
            "module_registry_passed": bool(module_registry["passed"]),
            "pseudocode_governance_passed": bool(pseudocode_governance["passed"]),
        },
        "packaging": packaging,
        "module_registry": module_registry,
        "pseudocode_governance": pseudocode_governance,
        "live_truth_meter": live_probe,
        "bidirectional_verification": bidir_summary,
        "core_ppt_path": "library/LIBRARY_PPT.md",
        "dependencies_dossier": deps_meta,
        "strategy_matrix": strat_meta,
        "entropy_quadrants": entropy_quads,
        "soul": soul,
        "slides": cards,
        "open_questions": open_qs,
        "code_graph": {
            "modules": modules,
            "edges": edges,
        },
    }
    out_path = LIB_DIR / "library.json"
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = build_library()
    print(
        json.dumps(
            {
                "schema": res["schema"],
                "version": res["version"],
                "coord2_tokens": res["context_budget"]["coord2_entropy_tokens_est"],
                "coord2_verified_anchors": {k: v.get("verified_anchors", 0) for k, v in res["entropy_quadrants"].items()},
                "integrity": res["integrity"],
                "live_truth_meter_reachable": res["live_truth_meter"]["reachable"],
                "graph_modules": len(res["code_graph"]["modules"]),
                "graph_edges": len(res["code_graph"]["edges"]),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    integ = res["integrity"]
    bidir = res.get("bidirectional_verification") or {}
    vr_version_ok = (not bidir) or bool(bidir.get("version_matches"))
    if (
        integ["broken_anchors_count"] > 0
        or integ["broken_markdown_links_count"] > 0
        or integ["leaked_paths_count"] > 0
        or not integ["pyproject_version_matches"]
        or not integ["pyproject_zero_dependencies"]
        or not integ["client_sdk_version_matches"]
        or not integ["module_registry_passed"]
        or not integ["pseudocode_governance_passed"]
        or not vr_version_ok
    ):
        raise SystemExit(2)
