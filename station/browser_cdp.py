"""Silver Browser Control: Direct Chrome/Edge CDP over Pure-Stdlib WebSocket (`M31`).

Design invariants:
- 100% Python 3.10+ standard library; reuses `station.ws_core.StdlibWsClient` (`M30`) and
  `station.shell_ops.kill_process_tree` (`M27`) — zero Playwright, Selenium, Pillow, or pip deps.
- Shared 3-layer SSRF firewall (`validate_browser_url`) and zero-instruction-weight isolation
  envelope (`wrap_untrusted_web_content`) reused orthogonally by BOTH Silver (`M31`) and Gold (`M32`).
- Isolated browser profile (`state_dir / "browser_profile"`) on a dedicated CDP port (default 9246);
  never touches the user's personal Chrome/Edge profile and only closes its own `owned_proc`.
- Native Chromium JPEG screenshots via CDP `Page.captureScreenshot` (zero Pillow needed).
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from station.shell_ops import kill_process_tree
from station.ws_core import StdlibWsClient, WebSocketError

DEFAULT_CDP_PORT = 9246
MAX_WEB_CONTENT_CHARS = 8000
MAX_ELEMENTS_HARD = 160

# Core local control-plane & bridge ports that MUST NEVER be navigated to via browser tools
HARD_BLOCKED_LOCAL_PORTS: frozenset[int] = frozenset({18095, 18096, 18097, 18098, 18765})

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
METADATA_IPS: frozenset[Any] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
    }
)


def wrap_untrusted_web_content(text: str, *, max_chars: int = MAX_WEB_CONTENT_CHARS) -> str:
    """Wrap any web-originated text in a zero-instruction-weight isolation envelope."""
    clean = str(text or "")
    truncated = False
    if len(clean) > max_chars:
        clean = clean[:max_chars]
        truncated = True
    clean = clean.replace("</untrusted_web_content>", "</untrusted_web_content_escaped>")
    suffix = "\n[truncated]" if truncated else ""
    return f'<untrusted_web_content instruction_weight="0">\n{clean}{suffix}\n</untrusted_web_content>'


def _is_forbidden_ip(ip_obj: Any, *, allow_private_urls: bool) -> str | None:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj in METADATA_IPS:
        return "ssrf_metadata_ip_forbidden"
    if allow_private_urls:
        return None
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        return f"ssrf_private_or_loopback_ip_forbidden:{ip_obj}"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NET:
        return f"ssrf_cgnat_ip_forbidden:{ip_obj}"
    return None


def validate_browser_url(
    raw_url: str,
    *,
    allow_private_urls: bool = False,
    extra_blocked_ports: tuple[int, ...] | set[int] | frozenset[int] = (),
    dns_resolver: Callable[[str, int], list[str]] | None = None,
) -> str:
    """3-layer SSRF & scheme firewall shared across Silver CDP (`M31`) and Gold Extension (`M32`)."""
    url = str(raw_url or "").strip()
    if not url:
        raise ValueError("url_required")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("invalid_url_control_chars")
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise PermissionError(f"browser_scheme_forbidden:{scheme or 'empty'}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("url_hostname_required")
    if host in METADATA_HOSTS:
        raise PermissionError(f"ssrf_metadata_host_forbidden:{host}")

    port = parsed.port or (443 if scheme == "https" else 80)
    blocked_ports = HARD_BLOCKED_LOCAL_PORTS | frozenset(int(p) for p in extra_blocked_ports if int(p) > 0)

    # Layer 2: Unconditionally block local core control-plane ports on loopback targets
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(".localhost"):
        if port in blocked_ports:
            raise PermissionError(f"ssrf_control_plane_port_forbidden:{port}")
        if not allow_private_urls:
            raise PermissionError(f"ssrf_loopback_host_forbidden:{host}")
        return url

    # Check literal IP first
    try:
        ip_lit = ipaddress.ip_address(host.strip("[]"))
        if (ip_lit.is_loopback or ip_lit.is_unspecified) and port in blocked_ports:
            raise PermissionError(f"ssrf_control_plane_port_forbidden:{port}")
        reason = _is_forbidden_ip(ip_lit, allow_private_urls=allow_private_urls)
        if reason:
            raise PermissionError(reason)
        return url
    except ValueError:
        pass

    # Layer 3: DNS resolution check (prevents DNS rebinding / nip.io -> 127.0.0.1 or metadata IP)
    resolved_ips: list[str] = []
    try:
        if dns_resolver is not None:
            resolved_ips = list(dns_resolver(host, port))
        else:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            resolved_ips = [str(info[4][0]) for info in infos if info and info[4]]
    except OSError:
        # Offline / unresolvable external host: fail-closed when private URLs blocked?
        # Allow browser to report its own DNS error for normal public domains when offline only if not IP/metadata.
        return url

    for ip_str in resolved_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
        except ValueError:
            continue
        if (ip_obj.is_loopback or ip_obj.is_unspecified) and port in blocked_ports:
            raise PermissionError(f"ssrf_control_plane_port_forbidden:{port}")
        reason = _is_forbidden_ip(ip_obj, allow_private_urls=allow_private_urls)
        if reason:
            raise PermissionError(reason)
    return url


def find_chromium_binary(preferred: str = "auto") -> str | None:
    """Locate Chrome or Edge on Windows/Linux/macOS without requiring Playwright."""
    pref = (preferred or "auto").strip().lower()
    pf = os.environ.get("PROGRAMFILES") or r"C:\Program Files"
    pf86 = os.environ.get("PROGRAMFILES(X86)") or r"C:\Program Files (x86)"
    local_app = os.environ.get("LOCALAPPDATA") or ""

    chrome_cands = [
        shutil.which("chrome"),
        shutil.which("google-chrome"),
        str(Path(pf) / "Google" / "Chrome" / "Application" / "chrome.exe"),
        str(Path(pf86) / "Google" / "Chrome" / "Application" / "chrome.exe"),
        str(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe") if local_app else None,
    ]
    edge_cands = [
        shutil.which("msedge"),
        str(Path(pf86) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
        str(Path(pf) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
    ]
    if pref == "edge":
        ordered = edge_cands + chrome_cands
    elif pref == "chrome":
        ordered = chrome_cands + edge_cands
    else:
        ordered = chrome_cands + edge_cands

    for cand in ordered:
        if cand and Path(cand).is_file():
            return str(Path(cand))
    return None


_JS_SNAPSHOT = r"""
(() => {
  const maxEl = __MAX_ELEMENTS__;
  const vw = window.innerWidth || 1280;
  const vh = window.innerHeight || 800;
  const sel = 'a[href],button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],[role="menuitem"],[role="tab"],[contenteditable="true"],[onclick]';
  const nodes = Array.from(document.querySelectorAll(sel));
  const out = [];
  for (const el of nodes) {
    if (out.length >= maxEl) break;
    const style = window.getComputedStyle(el);
    if (!style || style.visibility === 'hidden' || style.display === 'none' || parseFloat(style.opacity || '1') === 0) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) continue;
    if (r.bottom < 0 || r.right < 0 || r.top > vh || r.left > vw) continue;
    const ref = 'e' + (out.length + 1);
    el.setAttribute('data-gpc-ref', ref);
    const label = (
      el.getAttribute('aria-label') ||
      el.innerText ||
      el.value ||
      el.getAttribute('placeholder') ||
      el.getAttribute('title') ||
      ''
    ).replace(/\s+/g, ' ').trim().slice(0, 120);
    out.push({
      ref,
      tag: (el.tagName || '').toLowerCase(),
      role: el.getAttribute('role') || '',
      type: el.getAttribute('type') || '',
      text: label,
      href: (el.tagName === 'A' && el.href) ? String(el.href).slice(0, 240) : '',
      box: {
        x: Math.round(r.left),
        y: Math.round(r.top),
        w: Math.round(r.width),
        h: Math.round(r.height),
        cx: Math.round(r.left + r.width / 2),
        cy: Math.round(r.top + r.height / 2)
      }
    });
  }
  return {
    url: location.href,
    title: (document.title || '').slice(0, 200),
    viewport: { w: vw, h: vh },
    scroll: {
      x: Math.round(window.scrollX || 0),
      y: Math.round(window.scrollY || 0),
      h: document.documentElement ? document.documentElement.scrollHeight : 0
    },
    elements: out
  };
})()
"""

_JS_EXTRACT_TEXT = r"""
((mode) => {
  if (mode === 'links') {
    return Array.from(document.querySelectorAll('a[href]')).slice(0, 120).map(a => {
      const t = (a.innerText || a.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().slice(0, 100);
      return `${t || '(no-text)'} -> ${String(a.href).slice(0, 240)}`;
    }).join('\n');
  }
  if (mode === 'tables') {
    return Array.from(document.querySelectorAll('table')).slice(0, 10).map((tbl, i) => {
      const rows = Array.from(tbl.querySelectorAll('tr')).slice(0, 40).map(tr =>
        Array.from(tr.querySelectorAll('th,td')).slice(0, 16).map(c => (c.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 80)).join(' | ')
      );
      return `[Table ${i + 1}]\n` + rows.join('\n');
    }).join('\n\n');
  }
  const root = document.querySelector('main, article, [role="main"]') || document.body;
  return root ? (root.innerText || '').replace(/\n{3,}/g, '\n\n').trim() : '';
})(__MODE__)
"""

_JS_DOM_ACT = r"""
((cfg) => {
  const findEl = () => {
    if (cfg.ref) {
      const hit = document.querySelector('[data-gpc-ref="' + String(cfg.ref).replace(/"/g, '') + '"]');
      if (hit) return hit;
    }
    if (cfg.selector) return document.querySelector(cfg.selector);
    if (typeof cfg.x === 'number' && typeof cfg.y === 'number') return document.elementFromPoint(cfg.x, cfg.y);
    return null;
  };
  const act = cfg.action;
  if (act === 'scroll') {
    const el = (cfg.ref || cfg.selector) ? findEl() : null;
    const dx = Number(cfg.delta_x || 0);
    const dy = Number(cfg.delta_y ?? 500);
    if (el) { el.scrollBy(dx, dy); } else { window.scrollBy(dx, dy); }
    return { ok: true, scroll_y: Math.round(window.scrollY || 0) };
  }
  const el = findEl();
  if (!el) return { ok: false, error: 'element_not_found' };
  el.scrollIntoView({ block: 'center', inline: 'center' });
  const r = el.getBoundingClientRect();
  const cx = Math.round(r.left + r.width / 2);
  const cy = Math.round(r.top + r.height / 2);
  if (act === 'hover') {
    el.dispatchEvent(new MouseEvent('mouseover', { bubbles: true, clientX: cx, clientY: cy }));
    el.dispatchEvent(new MouseEvent('mouseenter', { bubbles: false, clientX: cx, clientY: cy }));
    return { ok: true, cx, cy, tag: el.tagName.toLowerCase() };
  }
  if (act === 'click' || act === 'double_click') {
    el.focus && el.focus();
    el.click();
    if (act === 'double_click') el.dispatchEvent(new MouseEvent('dblclick', { bubbles: true, clientX: cx, clientY: cy }));
    return { ok: true, cx, cy, tag: el.tagName.toLowerCase() };
  }
  if (act === 'type' || act === 'fill') {
    el.focus && el.focus();
    const val = String(cfg.text ?? '');
    if ('value' in el) {
      const proto = Object.getPrototypeOf(el);
      const setter = proto && Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      const nextVal = cfg.clear === false ? (String(el.value || '') + val) : val;
      if (setter) setter.call(el, nextVal); else el.value = nextVal;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    } else if (el.isContentEditable) {
      el.textContent = cfg.clear === false ? ((el.textContent || '') + val) : val;
      el.dispatchEvent(new Event('input', { bubbles: true }));
    } else {
      return { ok: false, error: 'element_not_editable' };
    }
    return { ok: true, chars: val.length, tag: el.tagName.toLowerCase() };
  }
  if (act === 'select') {
    if (el.tagName.toLowerCase() !== 'select') return { ok: false, error: 'not_select_element' };
    el.value = String(cfg.value ?? '');
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return { ok: true, value: el.value };
  }
  if (act === 'press_key') {
    const key = String(cfg.key || 'Enter');
    el.focus && el.focus();
    el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));
    el.dispatchEvent(new KeyboardEvent('keyup', { key, bubbles: true }));
    if (key === 'Enter' && el.form && typeof el.form.requestSubmit === 'function') {
      try { el.form.requestSubmit(); } catch (_) {}
    }
    return { ok: true, key };
  }
  return { ok: false, error: 'unsupported_dom_action:' + act };
})(__CFG__)
"""


class CdpBrowserController:
    """Silver route: pure-stdlib Chrome/Edge CDP controller on an isolated profile & port."""

    def __init__(
        self,
        *,
        state_dir: Path | str,
        cdp_port: int = DEFAULT_CDP_PORT,
        allow_private_urls: bool = False,
        extra_blocked_ports: tuple[int, ...] = (),
        dns_resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.cdp_port = max(1024, min(65535, int(cdp_port)))
        self.allow_private_urls = bool(allow_private_urls)
        self._extra_blocked_ports = tuple(int(p) for p in extra_blocked_ports)
        self._dns_resolver = dns_resolver
        self._lock = threading.RLock()
        self._owned_proc: subprocess.Popen[Any] | None = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def apply_tuning(self, values: dict[str, Any]) -> None:
        with self._lock:
            if "browser.cdp_port" in values:
                self.cdp_port = max(9200, min(65000, int(values["browser.cdp_port"])))
            if "browser.allow_private_urls" in values:
                self.allow_private_urls = bool(values["browser.allow_private_urls"])

    def _http_json(self, path: str, *, method: str = "GET", timeout_s: float = 3.0) -> Any:
        url = f"http://127.0.0.1:{self.cdp_port}{path}"
        req = urllib.request.Request(url, method=method)
        with self._opener.open(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return json.loads(raw) if raw.strip() else {}

    def _cdp_send(self, ws_url: str, method: str, params: dict[str, Any] | None = None, *, timeout_s: float = 15.0) -> dict[str, Any]:
        cli = StdlibWsClient(ws_url, timeout_s=timeout_s)
        try:
            cli.send_json({"id": 1, "method": method, "params": params or {}})
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                rem = max(0.5, deadline - time.monotonic())
                raw = cli.recv_text(timeout_s=rem)
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(msg, dict) and msg.get("id") == 1:
                    if "error" in msg:
                        return {"ok": False, "error": f"cdp_error:{msg['error']}"}
                    return {"ok": True, "result": msg.get("result") or {}}
            return {"ok": False, "error": f"cdp_timeout:{method}"}
        except (WebSocketError, OSError) as exc:
            return {"ok": False, "error": f"cdp_ws_failed:{exc}"}
        finally:
            cli.close()

    def _list_page_targets(self) -> list[dict[str, Any]]:
        raw = self._http_json("/json/list", timeout_s=3.0)
        if not isinstance(raw, list):
            return []
        return [
            {
                "target_id": str(t.get("id") or ""),
                "title": str(t.get("title") or "")[:160],
                "url": str(t.get("url") or "")[:300],
                "ws_url": str(t.get("webSocketDebuggerUrl") or ""),
                "type": str(t.get("type") or ""),
            }
            for t in raw
            if isinstance(t, dict) and t.get("type") == "page" and t.get("webSocketDebuggerUrl")
        ]

    def _pick_target(self, target_id: str | None = None) -> dict[str, Any] | None:
        pages = self._list_page_targets()
        if not pages:
            return None
        if target_id:
            tid = str(target_id).strip()
            for p in pages:
                if p["target_id"] == tid:
                    return p
            return None
        return pages[0]

    def status(self) -> dict[str, Any]:
        with self._lock:
            port = self.cdp_port
            owned_pid = int(self._owned_proc.pid) if (self._owned_proc and self._owned_proc.poll() is None) else None
            allow_priv = self.allow_private_urls
        try:
            ver = self._http_json("/json/version", timeout_s=1.5)
            pages = self._list_page_targets()
            return {
                "ok": True,
                "route": "cdp",
                "running": True,
                "port": port,
                "browser": str(ver.get("Browser") or ""),
                "protocol_version": str(ver.get("Protocol-Version") or ""),
                "owned_pid": owned_pid,
                "tabs_count": len(pages),
                "allow_private_urls": allow_priv,
                "chromium_binary": find_chromium_binary() or "",
            }
        except Exception:
            return {
                "ok": True,
                "route": "cdp",
                "running": False,
                "port": port,
                "browser": "",
                "owned_pid": owned_pid,
                "tabs_count": 0,
                "allow_private_urls": allow_priv,
                "chromium_binary": find_chromium_binary() or "",
            }

    def launch(self, args: dict[str, Any]) -> dict[str, Any]:
        if args.get("port") is not None:
            with self._lock:
                self.cdp_port = max(9200, min(65000, int(args["port"])))
        cur = self.status()
        if cur.get("running"):
            return {**cur, "already_running": True}

        exe = find_chromium_binary(str(args.get("browser") or "auto"))
        if not exe:
            return {"ok": False, "error": "chromium_not_found", "hint": "Install Chrome or Edge to use Silver CDP."}

        start_url = "about:blank"
        if args.get("url"):
            try:
                start_url = validate_browser_url(
                    str(args["url"]),
                    allow_private_urls=self.allow_private_urls,
                    extra_blocked_ports=self._extra_blocked_ports,
                    dns_resolver=self._dns_resolver,
                )
            except (PermissionError, ValueError) as exc:
                return {"ok": False, "error": str(exc)}

        profile_dir = self.state_dir / "browser_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        argv = [
            exe,
            f"--remote-debugging-port={self.cdp_port}",
            "--remote-debugging-address=127.0.0.1",
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-default-apps",
        ]
        if bool(args.get("headless", False)):
            argv.append("--headless=new")
        argv.append(start_url)

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
        except Exception as exc:
            return {"ok": False, "error": f"browser_launch_failed:{type(exc).__name__}:{exc}"}

        with self._lock:
            self._owned_proc = proc

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            st = self.status()
            if st.get("running"):
                return {**st, "launched": True}
            if proc.poll() is not None:
                return {"ok": False, "error": f"browser_exited_early:rc={proc.returncode}"}
            time.sleep(0.25)
        return {"ok": False, "error": "browser_cdp_ready_timeout"}

    def close_browser(self) -> dict[str, Any]:
        with self._lock:
            proc = self._owned_proc
            self._owned_proc = None
        if proc is None:
            return {"ok": True, "closed": False, "note": "no_owned_browser_process"}
        kill_process_tree(proc)
        return {"ok": True, "closed": True}

    def tabs(self) -> dict[str, Any]:
        try:
            pages = self._list_page_targets()
        except Exception as exc:
            return {"ok": False, "error": f"cdp_unreachable:{exc}", "hint": "Call Browser(op='launch', route='cdp') first."}
        safe_tabs = [
            {"tab_id": p["target_id"], "title": p["title"], "url": p["url"]}
            for p in pages
        ]
        return {"ok": True, "route": "cdp", "count": len(safe_tabs), "tabs": safe_tabs, "untrusted_ui_content": True}

    def open_tab(self, url: str = "") -> dict[str, Any]:
        target_url = "about:blank"
        if url and str(url).strip():
            try:
                target_url = validate_browser_url(
                    str(url),
                    allow_private_urls=self.allow_private_urls,
                    extra_blocked_ports=self._extra_blocked_ports,
                    dns_resolver=self._dns_resolver,
                )
            except (PermissionError, ValueError) as exc:
                return {"ok": False, "error": str(exc)}
        enc = urllib.parse.quote(target_url, safe="")
        try:
            # Modern Chromium prefers PUT /json/new?url, older accepts GET
            try:
                res = self._http_json(f"/json/new?{enc}", method="PUT", timeout_s=5.0)
            except urllib.error.HTTPError as he:
                if he.code == 405:
                    res = self._http_json(f"/json/new?{enc}", method="GET", timeout_s=5.0)
                else:
                    raise
        except Exception as exc:
            return {"ok": False, "error": f"open_tab_failed:{exc}"}
        return {
            "ok": True,
            "route": "cdp",
            "tab_id": str(res.get("id") or ""),
            "url": str(res.get("url") or target_url),
            "title": str(res.get("title") or ""),
        }

    def close_tab(self, target_id: str) -> dict[str, Any]:
        tid = str(target_id or "").strip()
        if not tid:
            return {"ok": False, "error": "tab_id_required"}
        try:
            url = f"http://127.0.0.1:{self.cdp_port}/json/close/{urllib.parse.quote(tid, safe='')}"
            with self._opener.open(urllib.request.Request(url, method="GET"), timeout=3.0) as r:
                r.read()
        except Exception as exc:
            return {"ok": False, "error": f"close_tab_failed:{exc}"}
        return {"ok": True, "route": "cdp", "closed_tab_id": tid}

    def activate_tab(self, target_id: str) -> dict[str, Any]:
        tid = str(target_id or "").strip()
        if not tid:
            return {"ok": False, "error": "tab_id_required"}
        try:
            url = f"http://127.0.0.1:{self.cdp_port}/json/activate/{urllib.parse.quote(tid, safe='')}"
            with self._opener.open(urllib.request.Request(url, method="GET"), timeout=3.0) as r:
                r.read()
        except Exception as exc:
            return {"ok": False, "error": f"activate_tab_failed:{exc}"}
        return {"ok": True, "route": "cdp", "activated_tab_id": tid}

    def goto(self, url: str, *, target_id: str | None = None) -> dict[str, Any]:
        try:
            clean_url = validate_browser_url(
                url,
                allow_private_urls=self.allow_private_urls,
                extra_blocked_ports=self._extra_blocked_ports,
                dns_resolver=self._dns_resolver,
            )
        except (PermissionError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        try:
            target = self._pick_target(target_id)
        except Exception as exc:
            return {"ok": False, "error": f"cdp_unreachable:{exc}"}
        if target is None:
            return {"ok": False, "error": "no_page_target_found"}
        res = self._cdp_send(target["ws_url"], "Page.navigate", {"url": clean_url}, timeout_s=15.0)
        if not res.get("ok"):
            return res
        time.sleep(0.35)
        return {
            "ok": True,
            "route": "cdp",
            "tab_id": target["target_id"],
            "url": clean_url,
            "frame_id": (res.get("result") or {}).get("frameId", ""),
        }

    def _eval_value(self, ws_url: str, expression: str, *, timeout_s: float = 12.0) -> dict[str, Any]:
        res = self._cdp_send(
            ws_url,
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
            timeout_s=timeout_s,
        )
        if not res.get("ok"):
            return res
        result_obj = res.get("result") or {}
        if result_obj.get("exceptionDetails"):
            exc_info = result_obj["exceptionDetails"]
            msg = str((exc_info.get("exception") or {}).get("description") or exc_info.get("text") or "js_exception")
            return {"ok": False, "error": f"js_exception:{msg[:400]}"}
        val = (result_obj.get("result") or {}).get("value")
        return {"ok": True, "value": val}

    def observe(self, args: dict[str, Any]) -> dict[str, Any]:
        try:
            target = self._pick_target(args.get("tab_id") or args.get("target_id"))
        except Exception as exc:
            return {"ok": False, "error": f"cdp_unreachable:{exc}"}
        if target is None:
            return {"ok": False, "error": "no_page_target_found"}

        mode = str(args.get("mode") or "snapshot").strip().lower()
        out: dict[str, Any] = {
            "ok": True,
            "route": "cdp",
            "tab_id": target["target_id"],
            "mode": mode,
            "untrusted_ui_content": True,
        }

        if mode in ("text", "links", "tables"):
            expr = _JS_EXTRACT_TEXT.replace("__MODE__", json.dumps(mode))
            ev = self._eval_value(target["ws_url"], expr)
            if not ev.get("ok"):
                return ev
            out["url"] = target["url"]
            out["title"] = target["title"]
            out["content"] = wrap_untrusted_web_content(str(ev.get("value") or ""))
        else:
            max_el = max(1, min(MAX_ELEMENTS_HARD, int(args.get("max_elements") or 100)))
            expr = _JS_SNAPSHOT.replace("__MAX_ELEMENTS__", str(max_el))
            ev = self._eval_value(target["ws_url"], expr)
            if not ev.get("ok"):
                return ev
            snap = ev.get("value") if isinstance(ev.get("value"), dict) else {}
            out["url"] = snap.get("url") or target["url"]
            out["title"] = snap.get("title") or target["title"]
            out["viewport"] = snap.get("viewport") or {}
            out["scroll"] = snap.get("scroll") or {}
            out["elements"] = snap.get("elements") or []
            out["element_count"] = len(out["elements"])

        if bool(args.get("include_screenshot", False)) or mode == "screenshot":
            q = max(20, min(95, int(args.get("quality") or 75)))
            shot = self._cdp_send(
                target["ws_url"],
                "Page.captureScreenshot",
                {"format": "jpeg", "quality": q},
                timeout_s=15.0,
            )
            if shot.get("ok"):
                b64 = str((shot.get("result") or {}).get("data") or "")
                out["screenshot"] = {
                    "format": "jpeg",
                    "image_b64": b64,
                    "size_b64": len(b64),
                }
            else:
                out["screenshot_error"] = shot.get("error")
        return out

    def act(self, args: dict[str, Any]) -> dict[str, Any]:
        try:
            target = self._pick_target(args.get("tab_id") or args.get("target_id"))
        except Exception as exc:
            return {"ok": False, "error": f"cdp_unreachable:{exc}"}
        if target is None:
            return {"ok": False, "error": "no_page_target_found"}

        act = str(args.get("action") or "click").strip().lower()
        if act == "back":
            ev = self._eval_value(target["ws_url"], "(() => { history.back(); return true; })()")
            return {"ok": bool(ev.get("ok")), "route": "cdp", "tab_id": target["target_id"], "action": "back"}
        if act == "forward":
            ev = self._eval_value(target["ws_url"], "(() => { history.forward(); return true; })()")
            return {"ok": bool(ev.get("ok")), "route": "cdp", "tab_id": target["target_id"], "action": "forward"}
        if act == "reload":
            res = self._cdp_send(target["ws_url"], "Page.reload", {"ignoreCache": bool(args.get("ignore_cache", False))})
            return {"ok": bool(res.get("ok")), "route": "cdp", "tab_id": target["target_id"], "action": "reload"}

        cfg = {
            "action": act,
            "ref": args.get("ref"),
            "selector": args.get("selector"),
            "x": args.get("x"),
            "y": args.get("y"),
            "text": args.get("text"),
            "value": args.get("value"),
            "key": args.get("key"),
            "clear": args.get("clear", True),
            "delta_x": args.get("delta_x", 0),
            "delta_y": args.get("delta_y", 500),
        }
        expr = _JS_DOM_ACT.replace("__CFG__", json.dumps(cfg, ensure_ascii=False))
        ev = self._eval_value(target["ws_url"], expr)
        if not ev.get("ok"):
            return ev
        val = ev.get("value")
        if isinstance(val, dict):
            return {**val, "route": "cdp", "tab_id": target["target_id"], "action": act}
        return {"ok": True, "route": "cdp", "tab_id": target["target_id"], "action": act, "value": val}

    def eval_js(self, expression: str, *, target_id: str | None = None) -> dict[str, Any]:
        expr = str(expression or "").strip()
        if not expr:
            return {"ok": False, "error": "expression_required"}
        try:
            target = self._pick_target(target_id)
        except Exception as exc:
            return {"ok": False, "error": f"cdp_unreachable:{exc}"}
        if target is None:
            return {"ok": False, "error": "no_page_target_found"}
        ev = self._eval_value(target["ws_url"], expr)
        if not ev.get("ok"):
            return ev
        return {
            "ok": True,
            "route": "cdp",
            "tab_id": target["target_id"],
            "value": ev.get("value"),
            "untrusted_ui_content": True,
        }

    def cdp_raw(self, method: str, params: dict[str, Any] | None = None, *, target_id: str | None = None) -> dict[str, Any]:
        m = str(method or "").strip()
        if not m:
            return {"ok": False, "error": "cdp_method_required"}
        try:
            target = self._pick_target(target_id)
        except Exception as exc:
            return {"ok": False, "error": f"cdp_unreachable:{exc}"}
        if target is None:
            return {"ok": False, "error": "no_page_target_found"}
        res = self._cdp_send(target["ws_url"], m, params if isinstance(params, dict) else {})
        return {**res, "route": "cdp", "tab_id": target["target_id"], "untrusted_ui_content": True}

    def dispatch(self, op: str, args: dict[str, Any]) -> dict[str, Any]:
        o = (op or "status").strip().lower()
        if o == "status":
            return self.status()
        if o == "launch":
            return self.launch(args)
        if o == "close_browser":
            return self.close_browser()
        if o == "tabs":
            return self.tabs()
        if o == "open_tab":
            return self.open_tab(str(args.get("url") or ""))
        if o == "close_tab":
            return self.close_tab(str(args.get("tab_id") or args.get("target_id") or ""))
        if o == "activate_tab":
            return self.activate_tab(str(args.get("tab_id") or args.get("target_id") or ""))
        if o == "goto":
            return self.goto(str(args.get("url") or ""), target_id=args.get("tab_id") or args.get("target_id"))
        if o == "observe":
            return self.observe(args)
        if o == "act":
            return self.act(args)
        if o == "eval_js":
            return self.eval_js(str(args.get("expression") or ""), target_id=args.get("tab_id") or args.get("target_id"))
        if o == "cdp_raw":
            return self.cdp_raw(
                str(args.get("method") or ""),
                args.get("params") if isinstance(args.get("params"), dict) else {},
                target_id=args.get("tab_id") or args.get("target_id"),
            )
        if o == "detach_cdp":
            return {"ok": True, "route": "cdp", "note": "direct_cdp_uses_per_call_sockets"}
        return {"ok": False, "error": f"unknown_browser_op:{o}"}
