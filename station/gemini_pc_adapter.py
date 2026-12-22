"""Spec 03 (P3) Gemini Agent PC Control Station Adapter (Module M14).

Responsibilities (Necessary Lifecycle ONLY — zero heuristic tool inspection or gateway cops):
- Formally registers the local Gemini Agent PC Control upstream (default http://127.0.0.1:18765
  or built-in native Windows MCP engine) with P2 HandshakeBus via live HTTP probing ONLY.
- Holds the in-memory upstream bearer for untrusted_relay scoped-token swap.
- Exposes `get_client_sdk_bytes_and_sha256()` for authenticated `X-Core-Bootstrap: client_sdk`
  delivery of the standalone `M23` SDK (`station/gpc_client.py`).
- Decouples the clipboard **Invitation** (`build_gemini_agent_invitation`, zero code, zero
  risk-trigger phrasing, out-of-band integrity pins) from the post-auth **Skill Doc**
  (`build_gemini_agent_skill_doc`, zero raw secrets, returned only after strict Bearer auth
  via `POST /mcp` + `X-Core-Bootstrap: skill_doc`).
"""

from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

from core.decision_kernel import (
    DEVTUNNEL_HOST_SUFFIXES,
    NGROK_HOST_SUFFIXES,
    PINGGY_HOST_SUFFIXES,
    ZROK_HOST_SUFFIXES,
    EpochVector,
)
from handshake.bus import HandshakeBus

STATION_ID = "gemini-agent-pc"

DEFAULT_STATION_ROUTES = [
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/*",
    "/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
    "/oauth/*",
    "/mcp",
    "/files/*",
    "/events",
]


def get_client_sdk_bytes_and_sha256() -> tuple[bytes, str]:
    """Read `station/gpc_client.py` raw bytes and compute its SHA-256 hex digest."""
    sdk_path = Path(__file__).with_name("gpc_client.py")
    raw = sdk_path.read_bytes()
    return raw, hashlib.sha256(raw).hexdigest()


def _render_bootstrap_snippet(
    *,
    is_en: bool,
    client_sha256: str,
    renew_verify_key: str,
    endpoints_py_literal: str,
    line_epochs_literal: str,
    tuning_py_literal: str,
    user_agent_literal: str,
) -> str:
    """Render the compact SHA-256-pinned bootstrap loader (zero side-effect import, offline detection)."""
    if is_en:
        agent_id_default = json.dumps(
            "<Optional: session label, e.g. Gemini (Project Check)>",
            ensure_ascii=False,
        )
        offline_lit = json.dumps(
            "SANDBOX_NETWORK_OFFLINE: Cloud sandbox outbound network is disabled. "
            "Open Gemini on the web in a desktop browser (NOT the mobile app), enable network access in web Task Settings, then retry.",
            ensure_ascii=False,
        )
        lang_lit = '"en"'
    else:
        agent_id_default = json.dumps(
            "<可选：填写本次会话标签，如 Gemini (项目排查)>",
            ensure_ascii=False,
        )
        offline_lit = json.dumps(
            "SANDBOX_NETWORK_OFFLINE：当前云端沙盒未开启联网权限。"
            "请使用电脑浏览器打开网页版 Gemini（不要在手机 App 内操作），在网页端的「任务设置」中开启沙盒联网权限后重试。",
            ensure_ascii=False,
        )
        lang_lit = '"zh"'

    pinggy_lit = repr(tuple(PINGGY_HOST_SUFFIXES))
    ngrok_lit = repr(tuple(NGROK_HOST_SUFFIXES))
    devtunnel_lit = repr(tuple(DEVTUNNEL_HOST_SUFFIXES))
    zrok_lit = repr(tuple(ZROK_HOST_SUFFIXES))
    rk_lit = json.dumps(str(renew_verify_key or "").strip(), ensure_ascii=False)
    return f"""import hashlib, importlib.util, os, tempfile, urllib.error, urllib.request
from urllib.parse import urlsplit as _us

CLIENT_SHA256 = {json.dumps(client_sha256)}
RENEW_VERIFY_KEY = {rk_lit}
AGENT_IDENTITY = os.environ.get("GPC_AGENT_IDENTITY") or {agent_id_default}
ENDPOINTS = {endpoints_py_literal}
LINE_EPOCHS = {line_epochs_literal}
CLIENT_TUNING = {tuning_py_literal}

def _load_gpc():
    sdk_dir = "/tmp" if (os.name != "nt" and os.path.isdir("/tmp")) else tempfile.gettempdir()
    sdk_path = os.path.join(sdk_dir, "gpc_client.py")
    cur_ok = False
    if os.path.isfile(sdk_path):
        with open(sdk_path, "rb") as _fp:
            cur_ok = hashlib.sha256(_fp.read()).hexdigest() == CLIENT_SHA256
    if not cur_ok:
        ua = os.environ.get("GPC_USER_AGENT") or {user_agent_literal}
        raw, last_err, saw_remote = None, None, False
        for ep in ENDPOINTS:
            u = str(ep.get("url") or "").strip().rstrip("/")
            if not u or "<" in u:
                continue
            hdrs = {{"Authorization": f"Bearer {{ep['key']}}", "User-Agent": ua, "X-Core-Bootstrap": "client_sdk"}}
            if ep.get("edge_header") and ep.get("edge_key"):
                hdrs[str(ep["edge_header"])] = str(ep["edge_key"])
            _h_host = (_us(u).hostname or "").lower()
            if _h_host.endswith({pinggy_lit}):
                hdrs["X-Pinggy-No-Screen"] = "true"
            if _h_host.endswith({ngrok_lit}):
                hdrs["ngrok-skip-browser-warning"] = "1"
            if _h_host.endswith({devtunnel_lit}):
                hdrs["X-Tunnel-Skip-AntiPhishing-Page"] = "true"
            if _h_host.endswith({zrok_lit}):
                hdrs["skip_zrok_interstitial"] = "1"
            try:
                req = urllib.request.Request(f"{{u}}/mcp", data=b"{{}}", headers=hdrs, method="POST")
                with urllib.request.urlopen(req, timeout=15) as r:
                    cand = r.read()
                if hashlib.sha256(cand).hexdigest() != CLIENT_SHA256:
                    saw_remote, last_err = True, RuntimeError("client_sdk_sha256_mismatch")
                    continue
                raw = cand
                break
            except urllib.error.HTTPError as he:
                last_err = he
                hkeys = {{str(k).lower() for k in (he.headers.keys() if he.headers else ())}}
                if he.code in (401, 404, 405, 429) or bool(hkeys & {{"cf-ray", "x-core-route-epoch", "x-core-ingress-plane"}}):
                    saw_remote = True
            except Exception as exc:
                last_err = exc
        if raw is None:
            if not saw_remote:
                net_ok = False
                for _pu in ("https://one.one.one.one", "https://dns.google", "https://www.gstatic.com/generate_204"):
                    try:
                        with urllib.request.urlopen(urllib.request.Request(_pu, headers={{"User-Agent": ua}}, method="GET"), timeout=4) as _pr:
                            if 200 <= int(getattr(_pr, "status", 200)) < 400:
                                net_ok = True
                                break
                    except Exception:
                        continue
                if not net_ok:
                    print({offline_lit})
                    raise RuntimeError("SANDBOX_NETWORK_OFFLINE")
            raise last_err or RuntimeError("client_sdk_bootstrap_failed")
        tmp = f"{{sdk_path}}.{{os.getpid()}}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fp:
            fp.write(raw)
        os.replace(tmp, sdk_path)
    spec = importlib.util.spec_from_file_location("gpc_client", sdk_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.GpcClient(ENDPOINTS, agent_identity=AGENT_IDENTITY, line_epochs=LINE_EPOCHS, tuning=CLIENT_TUNING, renew_verify_key=RENEW_VERIFY_KEY, lang={lang_lit})

gpc = _load_gpc()
check_sandbox_network, mcp_call, upload_file, download_file = gpc.check_sandbox_network, gpc.mcp_call, gpc.upload_file, gpc.download_file
if __name__ == "__main__":
    gpc.bootstrap_connect()"""


def _collect_endpoints_spec(
    *,
    is_en: bool,
    public_url: str | None,
    key_placeholder_or_value: str,
    primary_scoped_key: str | None,
    primary_line: str | None,
    primary_slot_id: str | None,
    primary_edge_header: str | None,
    primary_edge_key: str | None,
    tls_tier: str,
    fallback_endpoints: list[dict[str, Any]] | None,
) -> tuple[str, list[dict[str, Any]], str, list[str]]:
    base = (public_url or "").strip().rstrip("/")
    default_key_ph = "<ENTER_YOUR_ACCESS_KEY>" if is_en else "<在此填入你的访问密钥>"
    raw_key = (key_placeholder_or_value or "").strip()
    if (not raw_key) or (is_en and raw_key == "<在此填入你的访问密钥>"):
        key_display = default_key_ph
    else:
        key_display = raw_key

    endpoints_spec: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    invitation_lines: list[str] = []
    printed_tokens: dict[str, str] = {}
    p_key = ""

    if base:
        seen_urls.add(base)
        p_scoped = (primary_scoped_key or "").strip()
        p_key = p_scoped if (tls_tier == "untrusted_relay" and p_scoped) else key_display
        if primary_line:
            p_line = primary_line.strip()
        elif tls_tier == "untrusted_relay" or ".lhr.life" in base.lower() or any(s in base.lower() for s in PINGGY_HOST_SUFFIXES):
            p_line = "ssh_backup"
        elif ".trycloudflare.com" in base.lower():
            p_line = "cloudflared"
        elif ".ts.net" in base.lower():
            p_line = "tailscale_funnel"
        elif ".devtunnels.ms" in base.lower():
            p_line = "devtunnel"
        elif ".zrok.io" in base.lower():
            p_line = "zrok"
        elif ".ngrok" in base.lower():
            p_line = "ngrok"
        else:
            p_line = "primary"
        p_entry: dict[str, Any] = {"url": base, "key": p_key, "role": "primary", "line": p_line, "tls_tier": tls_tier}
        if primary_slot_id:
            p_entry["slot_id"] = str(primary_slot_id)
        p_eh = str(primary_edge_header or "").strip()
        p_ek = str(primary_edge_key or "").strip()
        if p_eh:
            p_entry["edge_header"] = p_eh
            if p_ek:
                p_entry["edge_key"] = p_ek
        endpoints_spec.append(p_entry)

        extras: list[str] = []
        if any(s in base.lower() for s in PINGGY_HOST_SUFFIXES):
            extras.append("X-Pinggy-No-Screen: true")
        if any(s in base.lower() for s in NGROK_HOST_SUFFIXES):
            extras.append("ngrok-skip-browser-warning: 1")
        if any(s in base.lower() for s in DEVTUNNEL_HOST_SUFFIXES):
            extras.append("X-Tunnel-Skip-AntiPhishing-Page: true")
        if any(s in base.lower() for s in ZROK_HOST_SUFFIXES):
            extras.append("skip_zrok_interstitial: 1")
        if p_eh:
            extras.append(f"{p_eh}: {p_ek}" if p_ek else p_eh)
        extra_str = (" · " + ", ".join(extras)) if extras else ""
        if is_en:
            invitation_lines.append(f"- Primary ({p_line}): {base}/mcp | Bearer: `{p_key}`{extra_str}")
            printed_tokens[p_key] = "primary"
        else:
            invitation_lines.append(f"- 主入口（{p_line}）：{base}/mcp | 令牌：`{p_key}`{extra_str}")
            printed_tokens[p_key] = "主入口"

    for idx, ep in enumerate(fallback_endpoints or [], start=1):
        u = str(ep.get("public_url") or ep.get("url") or "").strip().rstrip("/")
        if not u or u in seen_urls:
            continue
        seen_urls.add(u)
        line_name = str(ep.get("line") or ep.get("name") or f"fallback-{idx}")
        ep_tier = str(ep.get("tls_tier") or ("untrusted_relay" if line_name == "ssh_backup" else "provider_edge"))
        ep_scoped_key = str(ep.get("scoped_key") or ep.get("key") or "").strip()
        if ep_tier == "untrusted_relay":
            ep_key = ep_scoped_key if ep_scoped_key else key_display
        elif ep_scoped_key:
            ep_key = ep_scoped_key
        else:
            ep_key = key_display
        ep_entry: dict[str, Any] = {
            "url": u,
            "key": ep_key,
            "role": line_name,
            "line": line_name,
            "tls_tier": ep_tier,
        }
        if ep.get("slot_id"):
            ep_entry["slot_id"] = str(ep["slot_id"])
        extras = []
        if any(s in u.lower() for s in PINGGY_HOST_SUFFIXES):
            extras.append("X-Pinggy-No-Screen: true")
        if any(s in u.lower() for s in NGROK_HOST_SUFFIXES):
            extras.append("ngrok-skip-browser-warning: 1")
        if any(s in u.lower() for s in DEVTUNNEL_HOST_SUFFIXES):
            extras.append("X-Tunnel-Skip-AntiPhishing-Page: true")
        if any(s in u.lower() for s in ZROK_HOST_SUFFIXES):
            extras.append("skip_zrok_interstitial: 1")
        eh_name = str(ep.get("edge_header_name") or ep.get("edge_header") or "").strip()
        eh_key = str(ep.get("edge_key") or ep.get("gateway_token") or "").strip()
        if eh_name:
            ep_entry["edge_header"] = eh_name
            if eh_key:
                ep_entry["edge_key"] = eh_key
            extras.append(f"{eh_name}: {eh_key}" if eh_key else eh_name)
        endpoints_spec.append(ep_entry)
        extra_str = (" · " + ", ".join(extras)) if extras else ""
        if ep_key in printed_tokens:
            ref_lbl = printed_tokens[ep_key]
            tok_disp = f"same token as {ref_lbl}" if is_en else f"同{ref_lbl}令牌"
        else:
            tok_disp = f"`{ep_key}`"
            printed_tokens[ep_key] = f"backup #{idx}" if is_en else f"备用 #{idx}"
        if is_en:
            invitation_lines.append(f"- Backup #{idx} ({line_name}): {u}/mcp | Bearer: {tok_disp}{extra_str}")
        else:
            invitation_lines.append(f"- 备用 #{idx}（{line_name}）：{u}/mcp | 令牌：{tok_disp}{extra_str}")

    if not invitation_lines:
        url_fallback = "https://<PENDING_PUBLIC_DOMAIN>" if is_en else "https://<待启动公网域名>"
        endpoints_spec.append({"url": url_fallback, "key": key_display, "role": "primary", "line": "primary", "tls_tier": tls_tier})
        if is_en:
            invitation_lines.append(f"- Endpoint: {url_fallback}/mcp | Bearer: `{key_display}`")
        else:
            invitation_lines.append(f"- 入口：{url_fallback}/mcp | 令牌：`{key_display}`")

    return base, endpoints_spec, key_display, invitation_lines


def _build_tuning_payload(client_tuning: dict[str, Any] | None) -> tuple[dict[str, Any], str]:
    ct = client_tuning if isinstance(client_tuning, dict) else {}
    c_user_agent = str(
        ct.get("client.user_agent")
        or "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
    ).strip()
    tuning_payload = {
        "failback_interval_s": float(ct.get("client.failback_interval_s", 60.0)),
        "mcp_timeout_s": float(ct.get("client.mcp_timeout_s", 30.0)),
        "failback_probe_timeout_s": float(ct.get("client.failback_probe_timeout_s", 8.0)),
        "network_probe_timeout_s": float(ct.get("client.network_probe_timeout_s", 4.0)),
        "upload_chunk_mb": float(ct.get("client.upload_chunk_mb", 4.0)),
        "download_timeout_s": float(ct.get("client.download_timeout_s", 60.0)),
        "user_agent": c_user_agent,
    }
    return tuning_payload, c_user_agent


def build_gemini_agent_invitation(
    *,
    public_url: str | None,
    key_placeholder_or_value: str = "<在此填入你的访问密钥>",
    primary_scoped_key: str | None = None,
    primary_line: str | None = None,
    primary_slot_id: str | None = None,
    primary_edge_header: str | None = None,
    primary_edge_key: str | None = None,
    ready_verified: bool = False,
    tls_tier: str = "provider_edge",
    station_ready: bool = False,
    fallback_endpoints: list[dict[str, Any]] | None = None,
    renew_verify_key: str = "",
    engine_label: str = "本地 Windows MCP 服务",
    lang: str = "zh",
) -> str:
    """Build a minimal, zero-code, first-person invitation card for pasting to Gemini."""
    is_en = str(lang or "zh").strip().lower() == "en"
    base, endpoints_spec, _, inv_lines = _collect_endpoints_spec(
        is_en=is_en,
        public_url=public_url,
        key_placeholder_or_value=key_placeholder_or_value,
        primary_scoped_key=primary_scoped_key,
        primary_line=primary_line,
        primary_slot_id=primary_slot_id,
        primary_edge_header=primary_edge_header,
        primary_edge_key=primary_edge_key,
        tls_tier=tls_tier,
        fallback_endpoints=fallback_endpoints,
    )
    _, client_sha256 = get_client_sdk_bytes_and_sha256()
    rk = str(renew_verify_key or "").strip()
    standby_count = max(0, len(endpoints_spec) - 1)
    entries_block = "\n".join(inv_lines)

    pin_lines = [f"- CLIENT_SHA256: `{client_sha256}`"]
    if rk:
        pin_lines.append(f"- RENEW_VERIFY_KEY: `{rk}`")
    pins_block = "\n".join(pin_lines)

    if is_en:
        if base and ready_verified and station_ready:
            state_line = (
                f"Service ready ({engine_label}, {standby_count} backup)."
                if standby_count > 0
                else f"Service ready ({engine_label}, direct single line)."
            )
        else:
            state_line = "Status: waiting for Step 2 connection in my local console."
        return (
            "Please connect to my local Windows MCP service to help with my task.\n"
            f"{state_line}\n\n"
            "Endpoints:\n"
            f"{entries_block}\n\n"
            "Integrity pins:\n"
            f"{pins_block}\n\n"
            "How to start:\n"
            "1. Send a POST request to any endpoint above with header "
            "`Authorization: Bearer <matching token>` and `X-Core-Bootstrap: skill_doc` "
            "(using a `Google-Agent` User-Agent works best) to read the full skill documentation "
            "and client helper setup.\n"
            "2. If none of the endpoints respond and `https://one.one.one.one` is also unreachable, "
            "please let me know to enable network access in Gemini web Task Settings on a desktop browser.\n"
            "3. Please omit raw tokens in your replies and keep them out of URL query parameters."
        )

    if base and ready_verified and station_ready:
        state_line = (
            f"服务已就绪（{engine_label}，备用 {standby_count} 条）。"
            if standby_count > 0
            else f"服务已就绪（{engine_label}，单线直连）。"
        )
    else:
        state_line = "状态：请先在我的本地控制台完成第 2 步连接。"
    return (
        "请连接我的本地 Windows MCP 服务，协助我处理接下来的任务。\n"
        f"{state_line}\n\n"
        "可用入口：\n"
        f"{entries_block}\n\n"
        "校验参数：\n"
        f"{pins_block}\n\n"
        "开始方式：\n"
        "1. 向以上任一入口发送 POST 请求，在请求头带上 "
        "`Authorization: Bearer <对应令牌>` 与 `X-Core-Bootstrap: skill_doc`"
        "（建议使用 `Google-Agent` User-Agent），即可获取完整技能文档与客户端接入方式。\n"
        "2. 如果所有入口都无法访问且 `https://one.one.one.one` 也无法连接，"
        "请提醒我在电脑网页版 Gemini 的「任务设置」中开启联网权限。\n"
        "3. 回复时请略去令牌原文，也不要把令牌放进 URL 查询参数。"
    )


def build_gemini_agent_skill_doc(
    *,
    initial_line_epochs: dict[str, int] | None = None,
    client_tuning: dict[str, Any] | None = None,
    engine_label: str = "本地 Windows MCP 服务",
    lang: str = "zh",
) -> str:
    """Build the post-auth skill document returned via `X-Core-Bootstrap: skill_doc` (zero raw secrets)."""
    is_en = str(lang or "zh").strip().lower() == "en"
    tuning_payload, c_user_agent = _build_tuning_payload(client_tuning)
    _, client_sha256 = get_client_sdk_bytes_and_sha256()
    line_epochs_clean = {str(k): int(v) for k, v in (initial_line_epochs or {}).items() if int(v) >= 0}
    placeholder_eps = [
        {
            "url": "<ENDPOINT_URL>",
            "key": "<MATCHING_BEARER_TOKEN>",
            "role": "primary",
            "line": "<LINE_NAME>",
            "tls_tier": "provider_edge",
        }
    ]
    snippet = _render_bootstrap_snippet(
        is_en=is_en,
        client_sha256=client_sha256,
        renew_verify_key="<RENEW_VERIFY_KEY_FROM_INVITATION>",
        endpoints_py_literal=json.dumps(placeholder_eps, ensure_ascii=False),
        line_epochs_literal=json.dumps(line_epochs_clean, ensure_ascii=False),
        tuning_py_literal=json.dumps(tuning_payload, ensure_ascii=False),
        user_agent_literal=json.dumps(c_user_agent, ensure_ascii=False),
    )

    if is_en:
        return f"""# Local Windows MCP Service — Skill Documentation
> Engine: `{engine_label}` · SDK SHA-256: `{client_sha256}` · Zero secrets embedded in this document.

## 1. Protocol & Handshake Flow
1. Send `POST <endpoint>/mcp` with `Authorization: Bearer <token>` and `Accept: application/json, text/event-stream`.
2. Call `initialize` (set `clientInfo.name` to your optional session label, e.g. `Gemini (Project Check)`).
3. Send `notifications/initialized` (empty params).
4. Call `tools/list` to inspect exact JSON schemas before invoking tools.
5. Call `tools/call` with `{{"name": "<Tool>", "arguments": {{...}}}}`.

## 2. Available Tools Summary (Silver Built-in + Gold `agy` CLI)
**Silver Built-in Tools (zero-dependency native Windows):**
- `Info`: Return service version, OS summary, and optional `include_monitors`, `include_resources`, `include_ports`, `include_processes`, `include_agy` (read-only).
- `Observe`: List visible windows with monotonic `obs_epoch`; optionally capture an occlusion-safe PNG (`include_screenshot: true`) or `.NET UIA` tree (`include_uia: true`) (read-only).
- `FileRead`: Read text files with bounded line ranges (read-only).
- `FileEdit`: Exact single or multi-block text replacement preserving encoding & CRLF/LF, returning a pre-write snapshot `tx_id`.
- `FileWrite`: Atomically write text files (defaults to user home directory) with a pre-write snapshot `tx_id`.
- `FileSearch`: Search files by glob (`mode: "files"`), regex/literal content (`mode: "text"`), or Python AST/regex symbols (`mode: "symbols"`) (read-only).
- `Rollback`: `list`, `undo` (by `tx_id` or latest), or `clear` pre-write snapshots captured by `FileWrite`, `FileEdit`, and `Batch`.
- `Shell` / `ShellTask` / `ShellTaskKill`: Run bounded sync PowerShell (`mode: "sync"`) or long background Job-Object commands (`mode: "async"`), poll incremental stdout/stderr offsets, and terminate process trees.
- `Act`: Desktop actions (`open_url`, `focus_window`, `launch_app`, `mouse`, `keyboard`, `clipboard_get`/`clipboard_set`, `wait_window`, `sleep`, and watchdog-guarded `pointer_press`/`pointer_release`/`key_hold`/`key_release`/`release_all_latches`).
- `Batch`: Execute up to 20 tool steps in 1 round-trip with optional `continue_on_error` and transactional `auto_rollback`.
- `FileTransfer`: Chunked binary transfer (`upload_init`, `upload_chunk`, `upload_complete`, `upload_abort`, `download_chunk`).

**Gold Route (Local Antigravity CLI Delegation):**
- `AgyDelegate`: Check `op: "status"`, `start` an async `agy -p --output-format stream-json` task (automatically leveraging the user's locally installed Antigravity plugins, Rust CUA, browser bridge & skills), `poll` incremental events + `conversation_id`, `list`, or `cancel`.

**Browser Control (Dual-Route: Gold MV3 Extension + Silver Direct CDP):**
- `Browser`: Unified browser control (`route: "auto" | "extension" | "cdp"`). `auto` prefers the connected MV3 extension on real Chrome/Edge (Blue Tab-Group auth, silent DOM + opt-in CDP) and falls back to Silver direct remote debugging (`op: "launch"`, isolated profile, zero extension). Supports `status`, `launch`, `close_browser`, `tabs`, `open_tab`, `close_tab`, `activate_tab`, `goto`, `observe` (`snapshot`/`text`/`links`/`tables`/`screenshot`), `act`, `eval_js`, `cdp_raw`, and `detach_cdp` with 3-layer SSRF protection.

## 3. Standalone Python Client Helper (`GpcClient` via `X-Core-Bootstrap: client_sdk`)
Fill `ENDPOINTS` and `RENEW_VERIFY_KEY` from the invitation message you received (if an endpoint uses a custom header or Pinggy, keep `edge_header`/`edge_key` in the dict):

```python
{snippet}
```

## 4. Large Files, Network Checks & Hygiene
- For binary or large files, use `upload_file(local_path, remote_path)` and `download_file(remote_path, local_path)` instead of embedding contents into JSON-RPC text.
- If `SANDBOX_NETWORK_OFFLINE` is raised, stop retrying and ask the user to enable network access in Gemini web Task Settings on a desktop browser.
- Session label (`AGENT_IDENTITY`) is optional: e.g. `Gemini (Project Check)`. Omit personal emails or credentials.
- Omit bearer tokens and raw `X-Core-Line-Renew` headers from replies and logs.
"""

    return f"""# 本地 Windows MCP 服务 · 技能文档
> 服务后端：`{engine_label}` · SDK SHA-256：`{client_sha256}` · 本文档不含任何原始密钥。

## 1. MCP 协议握手流程
1. 向 `<入口>/mcp` 发送 `POST`，携带 `Authorization: Bearer <对应令牌>` 与 `Accept: application/json, text/event-stream`。
2. 调用 `initialize`（`clientInfo.name` 可填本次会话标签，如 `Gemini (项目排查)`）。
3. 发送 `notifications/initialized`（空参数）。
4. 调用 `tools/list` 获取精确工具列表与参数定义。
5. 调用 `tools/call`，传入 `{{"name": "<工具名>", "arguments": {{...}}}}`。

## 2. 工具能力摘要（银路线内置控制 + 金路线本地 `agy` CLI 委派）
**银路线（零依赖原生 Windows 内置工具）：**
- `Info`：获取服务版本、系统概况，以及可选多屏 DPI（`include_monitors`）、CPU/内存/磁盘（`include_resources`）、监听端口（`include_ports`）、进程（`include_processes`）与本地 `agy` 状态（只读）。
- `Observe`：列举可见窗口并返回单调 `obs_epoch`；可按需开启无遮挡 PNG 截图（`include_screenshot: true`）或 `.NET UIA` 控件树（`include_uia: true`）（只读）。
- `FileRead`：按行范围读取文本文件（只读）。
- `FileEdit`：精确单处或多块文本替换，保留原编码与 CRLF/LF 换行，自动记录预写回滚快照 `tx_id`。
- `FileWrite`：原子写入文本文件（默认基准为用户家目录），自动记录预写回滚快照 `tx_id`。
- `FileSearch`：支持文件通配符（`mode: "files"`）、正文正则/字面搜索（`mode: "text"`）与符号索引（`mode: "symbols"`）（只读）。
- `Rollback`：查看（`list`）、撤销（`undo`）或清空（`clear`）由 `FileWrite`、`FileEdit`、`Batch` 自动保存的预写快照。
- `Shell` / `ShellTask` / `ShellTaskKill`：支持同步命令（`mode: "sync"`）与后台 Job Object 异步长命令（`mode: "async"`）、增量偏移轮询与整棵进程树终止。
- `Act`：桌面操作（`open_url`、`focus_window`、`launch_app`、`mouse` 鼠标点击/拖拽/滚轮、`keyboard` Unicode 文本/快捷键、`clipboard_get`/`clipboard_set`、`wait_window`、`sleep`，以及带 15s 看门狗的 `pointer_press`/`pointer_release`/`key_hold`/`key_release`/`release_all_latches`）。
- `Batch`：单次往返顺序执行最多 20 个工具步骤，支持 `continue_on_error` 与失败自动文件事务回滚 `auto_rollback`。
- `FileTransfer`：大文件/二进制分片传输（`upload_init` / `upload_chunk` / `upload_complete` / `upload_abort` / `download_chunk`）。

**金路线（连接本地 Antigravity CLI）：**
- `AgyDelegate`：查询本地 `agy` 状态（`op: "status"`）、异步委派复杂多步工程/高级桌面/浏览器任务（`op: "start"`，自动复用用户本机已安装的 Antigravity 插件与工具链）、增量轮询事件与 `conversation_id`（`op: "poll"`）、列举（`list`）或取消（`cancel`）。

**网页控制（银路线直接远程调试 CDP + 金路线专属 MV3 扩展插件）：**
- `Browser`：统一网页操控（`route: "auto" | "extension" | "cdp"`）。`auto` 在已连接专属 MV3 扩展时自动走金路线操控真实 Chrome/Edge（蓝色标签组授权、静默 DOM + 按需 CDP），未连接扩展时无缝回退银路线直接远程调试（`op: "launch"` 启动隔离配置，零扩展依赖）。支持 `status` / `launch` / `close_browser` / `tabs` / `open_tab` / `close_tab` / `activate_tab` / `goto` / `observe`（`snapshot`/`text`/`links`/`tables`/`screenshot`）/ `act` / `eval_js` / `cdp_raw` / `detach_cdp`，内置三层 SSRF 防护与零权重隔离信封。

## 3. 独立 Python 客户端接入代码（经 `X-Core-Bootstrap: client_sdk` 拉取并校验）
将收到的邀请函中的入口、令牌与 `RENEW_VERIFY_KEY` 填入下方占位符即可（若入口附带自定义头，可在字典中添加 `edge_header` / `edge_key`）：

```python
{snippet}
```

## 4. 大文件传输、联网自检与脱敏说明
- 图片、PDF、ZIP、音视频等大文件或二进制文件请直接调用 `upload_file(local_path, remote_path)` 与 `download_file(remote_path, local_path)`，勿塞进 JSON-RPC 文本。
- 若出现 `SANDBOX_NETWORK_OFFLINE`，停止重试并提醒用户在电脑网页版 Gemini 的「任务设置」开启联网权限。
- `AGENT_IDENTITY` 为可选会话标签（如 `Gemini (项目排查)`），无需填写个人邮箱或凭据。
- 回复与日志中请略去令牌原文及 `X-Core-Line-Renew` 响应头原文。
"""


def build_gemini_agent_sandbox_prompt(
    *,
    public_url: str | None,
    key_placeholder_or_value: str = "<在此填入你的访问密钥>",
    primary_scoped_key: str | None = None,
    primary_line: str | None = None,
    primary_slot_id: str | None = None,
    primary_edge_header: str | None = None,
    primary_edge_key: str | None = None,
    ready_verified: bool = False,
    tls_tier: str = "provider_edge",
    station_ready: bool = False,
    fallback_endpoints: list[dict[str, Any]] | None = None,
    initial_line_epochs: dict[str, int] | None = None,
    client_tuning: dict[str, Any] | None = None,
    renew_verify_key: str = "",
    engine_label: str = "本地 Windows MCP 服务",
    lang: str = "zh",
    mode: str = "invitation",
) -> str:
    """Unified compatibility dispatcher (`invitation` default | `skill_doc` | `full_client`)."""
    eff_mode = str(mode or "invitation").strip().lower()
    if eff_mode == "skill_doc":
        return build_gemini_agent_skill_doc(
            initial_line_epochs=initial_line_epochs,
            client_tuning=client_tuning,
            engine_label=engine_label,
            lang=lang,
        )
    if eff_mode == "full_client":
        is_en = str(lang or "zh").strip().lower() == "en"
        _, endpoints_spec, _, inv_lines = _collect_endpoints_spec(
            is_en=is_en,
            public_url=public_url,
            key_placeholder_or_value=key_placeholder_or_value,
            primary_scoped_key=primary_scoped_key,
            primary_line=primary_line,
            primary_slot_id=primary_slot_id,
            primary_edge_header=primary_edge_header,
            primary_edge_key=primary_edge_key,
            tls_tier=tls_tier,
            fallback_endpoints=fallback_endpoints,
        )
        tuning_payload, c_user_agent = _build_tuning_payload(client_tuning)
        _, client_sha256 = get_client_sdk_bytes_and_sha256()
        snippet = _render_bootstrap_snippet(
            is_en=is_en,
            client_sha256=client_sha256,
            renew_verify_key=renew_verify_key,
            endpoints_py_literal=json.dumps(endpoints_spec, ensure_ascii=False),
            line_epochs_literal=json.dumps(
                {str(k): int(v) for k, v in (initial_line_epochs or {}).items() if int(v) >= 0},
                ensure_ascii=False,
            ),
            tuning_py_literal=json.dumps(tuning_payload, ensure_ascii=False),
            user_agent_literal=json.dumps(c_user_agent, ensure_ascii=False),
        )
        entries_md = "\n".join(inv_lines)
        title = "# Local Windows MCP Service (Full Client)" if is_en else "# 本地 Windows MCP 服务（完整客户端）"
        return f"{title}\n{entries_md}\n\n```python\n{snippet}\n```\n"
    return build_gemini_agent_invitation(
        public_url=public_url,
        key_placeholder_or_value=key_placeholder_or_value,
        primary_scoped_key=primary_scoped_key,
        primary_line=primary_line,
        primary_slot_id=primary_slot_id,
        primary_edge_header=primary_edge_header,
        primary_edge_key=primary_edge_key,
        ready_verified=ready_verified,
        tls_tier=tls_tier,
        station_ready=station_ready,
        fallback_endpoints=fallback_endpoints,
        renew_verify_key=renew_verify_key,
        engine_label=engine_label,
        lang=lang,
    )


class GeminiPcStationAdapter:
    """P3 adapter connecting the local Gemini Agent PC Control upstream to P2 HandshakeBus."""

    station_id = STATION_ID

    def __init__(
        self,
        *,
        bus: HandshakeBus,
        epochs: EpochVector,
        upstream_url: str = "http://127.0.0.1:18765",
    ) -> None:
        self.bus = bus
        self.epochs = epochs
        self.upstream_url = upstream_url.rstrip("/")
        self._upstream_bearer: str | None = None
        self._last_gateway_token_meta: dict[str, Any] = {}

    def set_upstream_bearer(self, raw_bearer: str | None) -> None:
        """Keep an in-memory upstream bearer for untrusted_relay scoped-token swap."""
        val = (raw_bearer or "").strip()
        self._upstream_bearer = val or None

    def get_upstream_bearer(self) -> str | None:
        return self._upstream_bearer

    def _probe_station_metadata(self, upstream_url: str | None = None) -> tuple[bool, dict[str, Any]]:
        """Read-only HTTP probe against upstream /health & RFC 9728 metadata (zero disk snooping)."""
        target = (upstream_url or self.upstream_url).rstrip("/")
        meta: dict[str, Any] = {"upstream_url": target}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            req = urllib.request.Request(f"{target}/health", method="GET")
            with opener.open(req, timeout=1.5) as r:
                if r.status != 200:
                    return False, {"error": f"health_http_{r.status}"}
                hdata = json.loads(r.read().decode("utf-8", "replace"))
                meta["version"] = str(hdata.get("version") or "unknown")
                meta["subsystems"] = hdata.get("subsystems") or {}
        except Exception as exc:
            return False, {"error": f"health_unreachable:{type(exc).__name__}"}

        try:
            req2 = urllib.request.Request(f"{target}/.well-known/oauth-protected-resource", method="GET")
            with opener.open(req2, timeout=1.0) as r2:
                if r2.status == 200:
                    meta["oauth_protected_resource"] = True
        except Exception:
            meta["oauth_protected_resource"] = False

        return True, meta

    def register(self) -> tuple[bool, str, dict[str, Any]]:
        ok, meta = self._probe_station_metadata()
        if not ok:
            return False, str(meta.get("error") or "station_probe_failed"), meta
        tools_fp = f"gemini-pc-station:{meta.get('version', 'unknown')}"
        reg_ok, reason, res = self.bus.register_entity(
            entity_id=self.station_id,
            kind="station",
            display_name="Gemini Agent PC Control",
            upstream_url=self.upstream_url,
            health_path="/health",
            routes=list(DEFAULT_STATION_ROUTES),
            scopes=["mcp", "files", "events"],
            tools_fingerprint=tools_fp,
            metadata=meta,
        )
        if reg_ok:
            self._last_gateway_token_meta = res.get("token_meta") or {}
        return reg_ok, reason, res

    def snapshot(self) -> dict[str, Any]:
        ent = self.bus.get_ready_entity(self.station_id)
        return {
            "station_id": self.station_id,
            "upstream_url": self.upstream_url,
            "registered_ready": ent is not None,
            "has_local_upstream_bearer": self._upstream_bearer is not None,
        }
