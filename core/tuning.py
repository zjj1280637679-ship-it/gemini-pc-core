"""Data-Driven Hot-Reloadable Runtime Tuning Store (`M21` · Gemini PC Core v1.5.7).

Single source of truth (`TUNING_SCHEMA`) for 34 safe, bounded runtime policy parameters:
- Persists ONLY non-default overrides atomically to `state/runtime_tuning.json` (zero secrets!).
- Validates types (rejecting bool-as-int/float, NaN/Inf, CR/LF/control chars), min/max bounds,
  secret patterns (`scan_text_for_secrets`), and cross-parameter invariants atomically.
- Supports lightweight `mtime_ns + size` hot reload (`reload_if_changed`) without restarting
  running tunnels; malformed external edits preserve the last known-good values cleanly.
- Strictly excludes all zero-trust physical redlines (loopback binding, token auth, path
  firewall, host-key pinning, public admin 403 deny list).
"""

from __future__ import annotations

import json
import math
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from core.config_redact import atomic_write_text, scan_text_for_secrets

DEFAULT_CLIENT_USER_AGENT = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)


@dataclass(frozen=True)
class TuningParamSpec:
    key: str
    group: str
    type: str  # "float" | "int" | "str" | "bool"
    default: Any
    min: float | int | None
    max: float | int | None
    unit: str
    module: str
    hot_apply_mode: str  # "immediate" | "next_cycle" | "next_prompt"
    label_zh: str
    label_en: str
    desc_zh: str
    desc_en: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


TUNING_SCHEMA: tuple[TuningParamSpec, ...] = (
    # --- readiness (6, M05) ---
    TuningParamSpec(
        key="readiness.probe_interval_fast_s",
        group="readiness",
        type="float",
        default=4.0,
        min=1.0,
        max=30.0,
        unit="s",
        module="M05",
        hot_apply_mode="immediate",
        label_zh="快速探测间隔",
        label_en="Fast Probe Interval",
        desc_zh="通道冷启动或降级期的外网探活轮询间隔。",
        desc_en="Active probe interval while a channel is starting or degraded.",
    ),
    TuningParamSpec(
        key="readiness.probe_interval_steady_s",
        group="readiness",
        type="float",
        default=18.0,
        min=4.0,
        max=120.0,
        unit="s",
        module="M05",
        hot_apply_mode="immediate",
        label_zh="稳态探测间隔",
        label_en="Steady Probe Interval",
        desc_zh="通道进入 READY_VERIFIED 稳态后的低频心跳间隔。",
        desc_en="Low-frequency heartbeat interval once a channel reaches READY_VERIFIED.",
    ),
    TuningParamSpec(
        key="readiness.probe_timeout_s",
        group="readiness",
        type="float",
        default=3.0,
        min=1.0,
        max=15.0,
        unit="s",
        module="M05",
        hot_apply_mode="immediate",
        label_zh="单次探活超时",
        label_en="Probe Timeout",
        desc_zh="单次公网端点健康探活的 HTTP 超时上限。",
        desc_en="HTTP timeout for a single public endpoint readiness probe.",
    ),
    TuningParamSpec(
        key="readiness.hysteresis_k_ok",
        group="readiness",
        type="int",
        default=1,
        min=1,
        max=5,
        unit="count",
        module="M05",
        hot_apply_mode="immediate",
        label_zh="就绪确认次数 (k_ok)",
        label_en="Ready Confirmation Count (k_ok)",
        desc_zh="连续成功探活多少次后升为 READY_VERIFIED。",
        desc_en="Consecutive successful probes required to promote to READY_VERIFIED.",
    ),
    TuningParamSpec(
        key="readiness.hysteresis_k_fail",
        group="readiness",
        type="int",
        default=2,
        min=1,
        max=10,
        unit="count",
        module="M05",
        hot_apply_mode="immediate",
        label_zh="降级确认次数 (k_fail)",
        label_en="Degrade Failure Count (k_fail)",
        desc_zh="连续失败探活多少次后降级为 DEGRADED。",
        desc_en="Consecutive failed probes required to demote to DEGRADED.",
    ),
    TuningParamSpec(
        key="readiness.hysteresis_min_dwell_s",
        group="readiness",
        type="float",
        default=6.0,
        min=0.0,
        max=60.0,
        unit="s",
        module="M05",
        hot_apply_mode="immediate",
        label_zh="最小驻留防抖时长",
        label_en="Hysteresis Min Dwell",
        desc_zh="状态机切换后的最小防抖驻留时间，防止边缘抖动。",
        desc_en="Minimum dwell time between hysteresis state transitions to prevent flapping.",
    ),
    # --- connect (1, M15) ---
    TuningParamSpec(
        key="connect.settle_window_s",
        group="connect",
        type="float",
        default=12.0,
        min=0.0,
        max=60.0,
        unit="s",
        module="M15",
        hot_apply_mode="immediate",
        label_zh="冷启动收敛等待窗",
        label_en="Connect Settle Window",
        desc_zh="点击连接后等待更高寿命通道同步就绪的温和收敛窗口。",
        desc_en="Graceful settling window waiting for higher-lifetime channels after connect.",
    ),
    # --- ssh_backup (8, M07) ---
    TuningParamSpec(
        key="ssh_backup.slot_count",
        group="ssh_backup",
        type="int",
        default=2,
        min=1,
        max=4,
        unit="slots",
        module="M07",
        hot_apply_mode="next_cycle",
        label_zh="纯银并发槽位数",
        label_en="SSH Backup Slot Count",
        desc_zh="纯银 OpenSSH 通道并发维护的双槽/多槽数量（下次启动生效）。",
        desc_en="Number of concurrent OpenSSH backup tunnel slots (applied on next start).",
    ),
    TuningParamSpec(
        key="ssh_backup.token_ttl_s",
        group="ssh_backup",
        type="float",
        default=1800.0,
        min=120.0,
        max=7200.0,
        unit="s",
        module="M07",
        hot_apply_mode="next_cycle",
        label_zh="短期隔离令牌 TTL",
        label_en="Ephemeral Token TTL",
        desc_zh="纯银通道每槽 sshtok_* 的单调窗口有效期（下次签发/软续签生效）。",
        desc_en="Monotonic lifetime for per-slot sshtok_* tokens (applied on next mint/refresh).",
    ),
    TuningParamSpec(
        key="ssh_backup.overlap_grace_s",
        group="ssh_backup",
        type="float",
        default=45.0,
        min=5.0,
        max=300.0,
        unit="s",
        module="M07",
        hot_apply_mode="immediate",
        label_zh="换域令牌交接宽限期",
        label_en="Token Overlap Grace Window",
        desc_zh="旧槽换域或进程退出时保留旧 sshtok_* 的最小无感交接宽限期。",
        desc_en="Minimum grace window keeping retired sshtok_* valid during slot handover.",
    ),
    TuningParamSpec(
        key="ssh_backup.pinggy_proactive_rotate_s",
        group="ssh_backup",
        type="float",
        default=3000.0,
        min=300.0,
        max=3500.0,
        unit="s",
        module="M07",
        hot_apply_mode="immediate",
        label_zh="Pinggy 主动轮换周期",
        label_en="Pinggy Proactive Rotate Period",
        desc_zh="Pinggy 免费 60 分钟上限前的 Make-Before-Break 主动轮换周期。",
        desc_en="Make-Before-Break proactive rotation interval before Pinggy 60m limit.",
    ),
    TuningParamSpec(
        key="ssh_backup.lhr_proactive_rotate_s",
        group="ssh_backup",
        type="float",
        default=0.0,
        min=0.0,
        max=3600.0,
        unit="s",
        module="M07",
        hot_apply_mode="immediate",
        label_zh="localhost.run 主动轮换周期",
        label_en="localhost.run Proactive Rotate Period",
        desc_zh="0 表示纯 CloudEvents 事件驱动不主动拆活槽，正数则按周期主动轮换。",
        desc_en="0 keeps localhost.run purely CloudEvents event-driven; positive rotates periodically.",
    ),
    TuningParamSpec(
        key="ssh_backup.soft_refresh_lead_s",
        group="ssh_backup",
        type="float",
        default=300.0,
        min=30.0,
        max=900.0,
        unit="s",
        module="M07",
        hot_apply_mode="immediate",
        label_zh="令牌原地软续签提前量",
        label_en="Token Soft-Refresh Lead",
        desc_zh="令牌到期前提前原地签发新 sshtok_* 的窗口（不重启 SSH 进程）。",
        desc_en="Lead window before TTL expiry to soft-refresh sshtok_* in-place without dropping SSH.",
    ),
    TuningParamSpec(
        key="ssh_backup.reconnect_base_s",
        group="ssh_backup",
        type="float",
        default=1.5,
        min=0.5,
        max=30.0,
        unit="s",
        module="M07",
        hot_apply_mode="immediate",
        label_zh="断线重连基础退避",
        label_en="Reconnect Base Backoff",
        desc_zh="SSH 槽位意外断开后的首次重连基础退避时间。",
        desc_en="Initial backoff delay after an unexpected SSH slot disconnect.",
    ),
    TuningParamSpec(
        key="ssh_backup.reconnect_max_s",
        group="ssh_backup",
        type="float",
        default=30.0,
        min=2.0,
        max=180.0,
        unit="s",
        module="M07",
        hot_apply_mode="immediate",
        label_zh="断线重连最大退避",
        label_en="Reconnect Max Backoff",
        desc_zh="SSH 槽位指数退避重连的最大上限间隔。",
        desc_en="Maximum exponential backoff cap for SSH slot reconnects.",
    ),
    # --- proxy (3, M04) ---
    TuningParamSpec(
        key="proxy.upstream_timeout_s",
        group="proxy",
        type="float",
        default=90.0,
        min=5.0,
        max=600.0,
        unit="s",
        module="M04",
        hot_apply_mode="immediate",
        label_zh="代理转发上游超时",
        label_en="Proxy Upstream Timeout",
        desc_zh="透明隔离反代转发至本机上游服务的单次 HTTP 超时（建议 >= 75s，高于 Shell 60s 上限）。",
        desc_en="HTTP timeout for isolated proxy forwarding to the local upstream (recommended >= 75s, above Shell 60s cap).",
    ),
    TuningParamSpec(
        key="proxy.mcp_max_body_mib",
        group="proxy",
        type="float",
        default=4.0,
        min=1.0,
        max=16.0,
        unit="MiB",
        module="M04",
        hot_apply_mode="immediate",
        label_zh="/mcp 请求体上限",
        label_en="/mcp Max Body Size",
        desc_zh="POST /mcp JSON-RPC 请求体的最大允许字节数。",
        desc_en="Maximum allowed request body size for POST /mcp JSON-RPC calls.",
    ),
    TuningParamSpec(
        key="proxy.upload_max_body_mib",
        group="proxy",
        type="float",
        default=10.0,
        min=2.0,
        max=64.0,
        unit="MiB",
        module="M04",
        hot_apply_mode="immediate",
        label_zh="/files/upload 分片上限",
        label_en="/files/upload Chunk Limit",
        desc_zh="PUT /files/upload/*/chunk 单片上传请求体的最大允许字节数。",
        desc_en="Maximum allowed chunk body size for PUT /files/upload/*/chunk.",
    ),
    # --- station (5, M13) ---
    TuningParamSpec(
        key="station.idempotency_ttl_s",
        group="station",
        type="float",
        default=120.0,
        min=10.0,
        max=600.0,
        unit="s",
        module="M13",
        hot_apply_mode="immediate",
        label_zh="幂等去重缓存 TTL",
        label_en="Idempotency Cache TTL",
        desc_zh="X-Idempotency-Key 已完成响应的去重回放保留时长。",
        desc_en="Retention TTL for completed X-Idempotency-Key deduplication entries.",
    ),
    TuningParamSpec(
        key="station.idempotency_max_entries",
        group="station",
        type="int",
        default=128,
        min=16,
        max=1024,
        unit="entries",
        module="M13",
        hot_apply_mode="immediate",
        label_zh="幂等缓存最大条数",
        label_en="Idempotency Cache Capacity",
        desc_zh="内置 MCP 服务内存中保留的幂等去重条目上限。",
        desc_en="Maximum in-memory entries kept in the built-in MCP idempotency cache.",
    ),
    TuningParamSpec(
        key="station.idempotency_wait_s",
        group="station",
        type="float",
        default=15.0,
        min=1.0,
        max=60.0,
        unit="s",
        module="M13",
        hot_apply_mode="immediate",
        label_zh="在途幂等互斥等待上限",
        label_en="Idempotency In-Flight Wait",
        desc_zh="同键并发到达时等待首个在途执行完成的最长秒数（超时返 409）。",
        desc_en="Max wait time for a duplicate in-flight key before returning HTTP 409.",
    ),
    TuningParamSpec(
        key="station.file_read_max_scan_mib",
        group="station",
        type="float",
        default=4.0,
        min=1.0,
        max=32.0,
        unit="MiB",
        module="M13",
        hot_apply_mode="immediate",
        label_zh="FileRead 扫描预算上限",
        label_en="FileRead Scan Budget",
        desc_zh="内置 FileRead 流式按行扫描的最大字节预算，防大文件 OOM。",
        desc_en="Maximum streaming scan budget for built-in FileRead to prevent OOM.",
    ),
    TuningParamSpec(
        key="station.max_upload_file_mib",
        group="station",
        type="int",
        default=2048,
        min=16,
        max=8192,
        unit="MiB",
        module="M13",
        hot_apply_mode="immediate",
        label_zh="单文件上传体积上限",
        label_en="Max Single Upload Size",
        desc_zh="内置 /files/* 与 FileTransfer 引擎允许的单文件最大体积。",
        desc_en="Maximum single-file size accepted by built-in /files/* and FileTransfer.",
    ),
    TuningParamSpec(
        key="station.auto_rotate_key_on_disconnect",
        group="station",
        type="bool",
        default=True,
        min=None,
        max=None,
        unit="",
        module="M15",
        hot_apply_mode="immediate",
        label_zh="断开公网时自动更换密钥（自动挡）",
        label_en="Auto-Rotate Key on Disconnect (Auto Mode)",
        desc_zh="开启（默认自动挡）：每次点击「断开公网」后自动更换新的本机访问密钥，使旧邀请函立刻失效；关闭（手动挡）：保留当前密钥，仅在手动点击「更换密钥」时更新。",
        desc_en="Enabled (default Auto mode): automatically rotates the local access key on Disconnect so previous invitations expire immediately. Disabled (Manual mode): keeps the current key until you manually click Rotate Key.",
    ),
    TuningParamSpec(
        key="station.agy_default_mode",
        group="station",
        type="str",
        default="accept-edits",
        min=4,
        max=24,
        unit="",
        module="M29",
        hot_apply_mode="immediate",
        label_zh="Antigravity CLI 默认权限模式",
        label_en="Antigravity CLI Default Mode",
        desc_zh="金路线 AgyDelegate 调用本地 agy -p 时的默认权限模式（accept-edits / auto / plan）。",
        desc_en="Default permission mode for Gold route AgyDelegate calling local agy -p (accept-edits / auto / plan).",
    ),
    TuningParamSpec(
        key="station.agy_default_timeout_s",
        group="station",
        type="float",
        default=300.0,
        min=15.0,
        max=1800.0,
        unit="s",
        module="M29",
        hot_apply_mode="immediate",
        label_zh="Antigravity CLI 默认超时",
        label_en="Antigravity CLI Default Timeout",
        desc_zh="金路线 AgyDelegate 单次后台委派任务的默认超时上限。",
        desc_en="Default timeout ceiling for a single Gold route AgyDelegate background task.",
    ),
    TuningParamSpec(
        key="station.agy_allow_skip_permissions",
        group="station",
        type="bool",
        default=False,
        min=None,
        max=None,
        unit="",
        module="M29",
        hot_apply_mode="immediate",
        label_zh="允许 AgyDelegate 跳过本地审批",
        label_en="Allow AgyDelegate Skip Permissions",
        desc_zh="默认关闭：仅在本机显式开启后才允许 AgyDelegate 传递 --dangerously-skip-permissions。",
        desc_en="Disabled by default: must be explicitly enabled locally before AgyDelegate may pass --dangerously-skip-permissions.",
    ),
    # --- client (7, M14) ---
    TuningParamSpec(
        key="client.failback_interval_s",
        group="client",
        type="float",
        default=60.0,
        min=10.0,
        max=600.0,
        unit="s",
        module="M14",
        hot_apply_mode="next_prompt",
        label_zh="只读回切主通道间隔",
        label_en="Read-Only Failback Interval",
        desc_zh="切到备选入口后，只读调用尝试温和探活回切主通道的最小间隔。",
        desc_en="Interval before read-only calls gently probe failing back to primary.",
    ),
    TuningParamSpec(
        key="client.mcp_timeout_s",
        group="client",
        type="float",
        default=30.0,
        min=5.0,
        max=180.0,
        unit="s",
        module="M14",
        hot_apply_mode="next_prompt",
        label_zh="沙盒 MCP 默认超时",
        label_en="Sandbox MCP Timeout",
        desc_zh="云端沙盒脚本单次 POST /mcp 调用的默认超时时间。",
        desc_en="Default timeout for POST /mcp calls in the generated sandbox script.",
    ),
    TuningParamSpec(
        key="client.failback_probe_timeout_s",
        group="client",
        type="float",
        default=8.0,
        min=2.0,
        max=30.0,
        unit="s",
        module="M14",
        hot_apply_mode="next_prompt",
        label_zh="回切试探超时",
        label_en="Failback Probe Timeout",
        desc_zh="只读调用尝试回切 [0] 主入口时的短超时上限。",
        desc_en="Short timeout used when read-only calls probe failing back to index 0.",
    ),
    TuningParamSpec(
        key="client.network_probe_timeout_s",
        group="client",
        type="float",
        default=4.0,
        min=1.0,
        max=15.0,
        unit="s",
        module="M14",
        hot_apply_mode="next_prompt",
        label_zh="第 0 步联网自检超时",
        label_en="Step 0 Network Probe Timeout",
        desc_zh="沙盒启动时 check_sandbox_network() 单次探测超时。",
        desc_en="Per-request timeout for Step 0 check_sandbox_network() probes.",
    ),
    TuningParamSpec(
        key="client.upload_chunk_mb",
        group="client",
        type="float",
        default=4.0,
        min=0.25,
        max=8.0,
        unit="MiB",
        module="M14",
        hot_apply_mode="next_prompt",
        label_zh="上传分片默认大小",
        label_en="Default Upload Chunk Size",
        desc_zh="沙盒脚本 upload_file() 走原生 /files/* 时的默认单片大小。",
        desc_en="Default chunk size for native /files/* uploads in the sandbox script.",
    ),
    TuningParamSpec(
        key="client.download_timeout_s",
        group="client",
        type="float",
        default=60.0,
        min=10.0,
        max=300.0,
        unit="s",
        module="M14",
        hot_apply_mode="next_prompt",
        label_zh="文件流式传输超时",
        label_en="File Transfer Timeout",
        desc_zh="沙盒脚本 upload_file() / download_file() 单次分片或流式请求超时。",
        desc_en="Per-request timeout for sandbox upload_file() / download_file() transfers.",
    ),
    TuningParamSpec(
        key="client.user_agent",
        group="client",
        type="str",
        default=DEFAULT_CLIENT_USER_AGENT,
        min=4,
        max=240,
        unit="chars",
        module="M14",
        hot_apply_mode="next_prompt",
        label_zh="沙盒默认 User-Agent",
        label_en="Sandbox Default User-Agent",
        desc_zh="云端沙盒脚本默认发送的合规 ASCII User-Agent（可用 GPC_USER_AGENT 覆写）。",
        desc_en="Compliant ASCII User-Agent sent by the sandbox script (overridable via GPC_USER_AGENT).",
    ),
    # --- ui (3, M15) ---
    TuningParamSpec(
        key="ui.agent_entry_popup_enabled",
        group="ui",
        type="bool",
        default=True,
        min=None,
        max=None,
        unit="",
        module="M15",
        hot_apply_mode="immediate",
        label_zh="Agent 接入原生弹窗提醒",
        label_en="Agent Entry Native Popup",
        desc_zh="当云端 Agent 首次接入或超过冷却期再次活动时，在右下角弹出轻量无抢焦点主权提醒卡片。",
        desc_en="Show a lightweight non-focus-stealing bottom-right desktop popup when a cloud Agent enters or resumes after cooldown.",
    ),
    TuningParamSpec(
        key="ui.agent_entry_popup_cooldown_s",
        group="ui",
        type="float",
        default=60.0,
        min=0.0,
        max=3600.0,
        unit="s",
        module="M15",
        hot_apply_mode="immediate",
        label_zh="接入弹窗冷却间隔",
        label_en="Agent Popup Cooldown",
        desc_zh="静默超过该秒数后的下一次云端 Agent 活动才会重新触发右下角弹窗提醒。",
        desc_en="Idle seconds required before a subsequent cloud Agent request triggers a new desktop popup.",
    ),
    TuningParamSpec(
        key="ui.agent_entry_popup_duration_s",
        group="ui",
        type="float",
        default=10.0,
        min=3.0,
        max=60.0,
        unit="s",
        module="M15",
        hot_apply_mode="immediate",
        label_zh="弹窗自动消失时长",
        label_en="Popup Auto-Dismiss Duration",
        desc_zh="右下角 Agent 接入弹窗自动关闭的倒计时秒数（鼠标悬停暂停）。",
        desc_en="Auto-dismiss countdown in seconds for the bottom-right Agent entry popup (pauses on hover).",
    ),
    # --- browser (4, M31/M32) ---
    TuningParamSpec(
        key="browser.default_route",
        group="browser",
        type="str",
        default="auto",
        min=3,
        max=16,
        unit="",
        module="M31",
        hot_apply_mode="immediate",
        label_zh="网页控制默认路线",
        label_en="Browser Default Route",
        desc_zh="Browser 工具的默认执行路线（auto=有扩展优先金路线否则兜底银路线 CDP / extension / cdp）。",
        desc_en="Default route for the Browser tool (auto=prefer Gold extension when connected else Silver CDP / extension / cdp).",
    ),
    TuningParamSpec(
        key="browser.cdp_port",
        group="browser",
        type="int",
        default=9246,
        min=9200,
        max=65000,
        unit="port",
        module="M31",
        hot_apply_mode="immediate",
        label_zh="银路线隔离 CDP 调试端口",
        label_en="Silver Isolated CDP Port",
        desc_zh="银路线直接远程调试 Chrome/Edge 隔离配置所使用的回环端口。",
        desc_en="Loopback remote debugging port used by the Silver isolated Chrome/Edge profile.",
    ),
    TuningParamSpec(
        key="browser.ext_ws_port",
        group="browser",
        type="int",
        default=18098,
        min=1024,
        max=65000,
        unit="port",
        module="M32",
        hot_apply_mode="immediate",
        label_zh="金路线浏览器扩展回环 WS 端口",
        label_en="Gold Browser Extension WS Port",
        desc_zh="专属 MV3 浏览器扩展连接本机回环 WebSocket 桥接的监听端口。",
        desc_en="Loopback WebSocket port listened on for the dedicated MV3 browser extension.",
    ),
    TuningParamSpec(
        key="browser.allow_private_urls",
        group="browser",
        type="bool",
        default=False,
        min=None,
        max=None,
        unit="",
        module="M31",
        hot_apply_mode="immediate",
        label_zh="允许网页工具访问本机/内网开发地址",
        label_en="Allow Local/Private Dev URLs in Browser",
        desc_zh="默认关闭以防 SSRF；开启后允许 Browser 访问 localhost/内网调试站点（仍永久屏蔽控制面端口与云元数据 IP）。",
        desc_en="Disabled by default for SSRF safety; when enabled allows localhost/LAN dev URLs (control-plane ports and cloud metadata IPs remain permanently blocked).",
    ),
)

TUNING_SPEC_MAP: dict[str, TuningParamSpec] = {spec.key: spec for spec in TUNING_SCHEMA}
TUNING_DEFAULTS: dict[str, Any] = {spec.key: spec.default for spec in TUNING_SCHEMA}


def validate_single_param(key: str, raw_value: Any) -> Any:
    """Validate and coerce one tuning parameter against `TUNING_SPEC_MAP`."""
    spec = TUNING_SPEC_MAP.get(key)
    if spec is None:
        raise ValueError(f"unknown_tuning_key:{key}")

    if spec.type == "bool":
        if not isinstance(raw_value, bool):
            raise ValueError(f"invalid_bool_value:{key}")
        return bool(raw_value)

    if spec.type == "int":
        if isinstance(raw_value, bool) or not isinstance(raw_value, int):
            raise ValueError(f"invalid_int_value:{key}")
        val: Any = int(raw_value)
        if spec.min is not None and val < int(spec.min):
            raise ValueError(f"out_of_range:{key}:min={spec.min}")
        if spec.max is not None and val > int(spec.max):
            raise ValueError(f"out_of_range:{key}:max={spec.max}")
        return val

    if spec.type == "float":
        if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
            raise ValueError(f"invalid_float_value:{key}")
        fval = float(raw_value)
        if not math.isfinite(fval):
            raise ValueError(f"non_finite_value:{key}")
        if spec.min is not None and fval < float(spec.min):
            raise ValueError(f"out_of_range:{key}:min={spec.min}")
        if spec.max is not None and fval > float(spec.max):
            raise ValueError(f"out_of_range:{key}:max={spec.max}")
        return fval

    if spec.type == "str":
        if not isinstance(raw_value, str):
            raise ValueError(f"invalid_str_value:{key}")
        sval = raw_value.strip()
        if any(ord(ch) < 32 or ord(ch) >= 127 for ch in sval):
            raise ValueError(f"invalid_control_or_non_ascii_chars:{key}")
        if spec.min is not None and len(sval) < int(spec.min):
            raise ValueError(f"str_too_short:{key}:min={spec.min}")
        if spec.max is not None and len(sval) > int(spec.max):
            raise ValueError(f"str_too_long:{key}:max={spec.max}")
        if scan_text_for_secrets(sval):
            raise ValueError(f"secret_like_value_forbidden:{key}")
        return sval

    raise ValueError(f"unsupported_param_type:{spec.type}")


def validate_cross_invariants(values: dict[str, Any]) -> None:
    """Enforce cross-parameter consistency invariants across the merged tuning map."""
    if float(values["readiness.probe_interval_steady_s"]) < float(values["readiness.probe_interval_fast_s"]):
        raise ValueError("cross_invariant:probe_interval_steady_s_lt_fast_s")
    if float(values["ssh_backup.reconnect_max_s"]) < float(values["ssh_backup.reconnect_base_s"]):
        raise ValueError("cross_invariant:reconnect_max_s_lt_base_s")
    if float(values["proxy.upload_max_body_mib"]) < float(values["proxy.mcp_max_body_mib"]):
        raise ValueError("cross_invariant:upload_max_body_mib_lt_mcp_max_body_mib")
    if str(values.get("station.agy_default_mode") or "") not in ("accept-edits", "auto", "plan"):
        raise ValueError("cross_invariant:invalid_agy_default_mode")
    if str(values.get("browser.default_route") or "") not in ("auto", "extension", "cdp"):
        raise ValueError("cross_invariant:invalid_browser_default_route")


class RuntimeTuningStore:
    """Thread-safe, atomic, hot-reloadable store for bounded runtime tuning parameters."""

    def __init__(self, state_dir: Path | str) -> None:
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / "state" / "runtime_tuning.json"
        self._lock = threading.RLock()
        self._overrides: dict[str, Any] = {}
        self._values: dict[str, Any] = dict(TUNING_DEFAULTS)
        self._revision: int = 1
        self._updated_at_epoch: int = 0
        self._last_reload_error: str = ""
        self._last_file_sig: tuple[int, int] | None = None
        self._subscribers: list[Callable[[list[str], dict[str, Any]], Any]] = []
        self._load_initial()

    def _file_sig(self) -> tuple[int, int] | None:
        try:
            st = self.path.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def _parse_and_validate_overrides(self, raw_overrides: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        if not isinstance(raw_overrides, dict):
            raise ValueError("overrides_must_be_object")
        clean_overrides: dict[str, Any] = {}
        merged = dict(TUNING_DEFAULTS)
        for k, v in raw_overrides.items():
            if not isinstance(k, str):
                raise ValueError("tuning_key_must_be_str")
            coerced = validate_single_param(k, v)
            merged[k] = coerced
            if coerced != TUNING_DEFAULTS[k]:
                clean_overrides[k] = coerced
        validate_cross_invariants(merged)
        return clean_overrides, merged

    def _load_initial(self) -> None:
        with self._lock:
            sig = self._file_sig()
            if sig is None:
                self._last_file_sig = None
                return
            try:
                raw_text = self.path.read_text(encoding="utf-8")
                if scan_text_for_secrets(raw_text):
                    raise ValueError("secret_like_content_in_tuning_file")
                obj = json.loads(raw_text)
                if not isinstance(obj, dict):
                    raise ValueError("tuning_file_root_must_be_object")
                raw_ov = obj.get("overrides", obj.get("values", {}))
                clean_ov, merged = self._parse_and_validate_overrides(raw_ov)
                self._overrides = clean_ov
                self._values = merged
                rev = obj.get("revision")
                if isinstance(rev, int) and not isinstance(rev, bool) and rev >= 1:
                    self._revision = rev
                upd = obj.get("updated_at_epoch")
                if isinstance(upd, int) and not isinstance(upd, bool) and upd >= 0:
                    self._updated_at_epoch = upd
                self._last_reload_error = ""
            except Exception as exc:
                self._last_reload_error = str(exc)
            finally:
                self._last_file_sig = self._file_sig()

    def _persist_locked(self) -> None:
        payload = {
            "schema": "runtime-tuning/v1",
            "revision": self._revision,
            "updated_at_epoch": self._updated_at_epoch,
            "overrides": dict(sorted(self._overrides.items())),
        }
        text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        atomic_write_text(self.path, text)
        self._last_file_sig = self._file_sig()

    def subscribe(self, fn: Callable[[list[str], dict[str, Any]], Any]) -> None:
        with self._lock:
            if fn not in self._subscribers:
                self._subscribers.append(fn)

    def _notify(self, changed: list[str], values_copy: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            subs = list(self._subscribers)
        applied_summary: dict[str, Any] = {}
        for idx, fn in enumerate(subs):
            try:
                res = fn(list(changed), dict(values_copy))
                if isinstance(res, dict):
                    applied_summary.update(res)
            except Exception as exc:
                applied_summary[f"subscriber_{idx}_error"] = str(exc)
        return applied_summary

    def get(self, key: str) -> Any:
        with self._lock:
            if key not in self._values:
                raise KeyError(f"unknown_tuning_key:{key}")
            return self._values[key]

    def values(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._values)

    def client_values(self) -> dict[str, Any]:
        with self._lock:
            return {k: v for k, v in self._values.items() if k.startswith("client.")}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "ok": True,
                "revision": self._revision,
                "path": str(self.path),
                "updated_at_epoch": self._updated_at_epoch,
                "last_reload_error": self._last_reload_error,
                "values": dict(self._values),
                "overrides": dict(self._overrides),
                "schema": [spec.to_dict() for spec in TUNING_SCHEMA],
            }

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            raise ValueError("patch_must_be_object")
        raw_map = patch.get("values") if ("values" in patch and isinstance(patch["values"], dict)) else patch
        if not isinstance(raw_map, dict) or not raw_map:
            raise ValueError("empty_tuning_patch")

        with self._lock:
            cand_overrides = dict(self._overrides)
            for k, v in raw_map.items():
                if not isinstance(k, str):
                    raise ValueError("tuning_key_must_be_str")
                coerced = validate_single_param(k, v)
                if coerced == TUNING_DEFAULTS[k]:
                    cand_overrides.pop(k, None)
                else:
                    cand_overrides[k] = coerced
            clean_ov, merged = self._parse_and_validate_overrides(cand_overrides)
            changed = [k for k in TUNING_DEFAULTS if merged[k] != self._values[k]]
            if changed:
                self._overrides = clean_ov
                self._values = merged
                self._revision += 1
                self._updated_at_epoch = int(time.time())
                self._last_reload_error = ""
                self._persist_locked()
            values_copy = dict(self._values)

        applied = self._notify(changed, values_copy) if changed else {}
        return {
            "ok": True,
            "changed": changed,
            "applied": applied,
            "snapshot": self.snapshot(),
        }

    def reset(self, keys: list[str] | None = None) -> dict[str, Any]:
        with self._lock:
            cand_overrides = dict(self._overrides)
            if keys is None or len(keys) == 0:
                cand_overrides.clear()
            else:
                if not isinstance(keys, list):
                    raise ValueError("keys_must_be_list")
                for k in keys:
                    if not isinstance(k, str) or k not in TUNING_SPEC_MAP:
                        raise ValueError(f"unknown_tuning_key:{k}")
                    cand_overrides.pop(k, None)
            clean_ov, merged = self._parse_and_validate_overrides(cand_overrides)
            changed = [k for k in TUNING_DEFAULTS if merged[k] != self._values[k]]
            if changed:
                self._overrides = clean_ov
                self._values = merged
                self._revision += 1
                self._updated_at_epoch = int(time.time())
                self._last_reload_error = ""
                self._persist_locked()
            values_copy = dict(self._values)

        applied = self._notify(changed, values_copy) if changed else {}
        return {
            "ok": True,
            "changed": changed,
            "applied": applied,
            "snapshot": self.snapshot(),
        }

    def reload_if_changed(self, *, force: bool = False) -> dict[str, Any]:
        changed: list[str] = []
        reloaded = False
        with self._lock:
            sig = self._file_sig()
            if (not force) and sig == self._last_file_sig:
                return {"ok": True, "reloaded": False, "changed": [], "snapshot": self.snapshot()}
            if sig is None:
                # External deletion resets to defaults cleanly
                clean_ov, merged = {}, dict(TUNING_DEFAULTS)
                changed = [k for k in TUNING_DEFAULTS if merged[k] != self._values[k]]
                if changed:
                    self._overrides = clean_ov
                    self._values = merged
                    self._revision += 1
                    self._updated_at_epoch = int(time.time())
                    reloaded = True
                self._last_reload_error = ""
                self._last_file_sig = None
                values_copy = dict(self._values)
            else:
                try:
                    raw_text = self.path.read_text(encoding="utf-8")
                    if scan_text_for_secrets(raw_text):
                        raise ValueError("secret_like_content_in_tuning_file")
                    obj = json.loads(raw_text)
                    if not isinstance(obj, dict):
                        raise ValueError("tuning_file_root_must_be_object")
                    raw_ov = obj.get("overrides", obj.get("values", {}))
                    clean_ov, merged = self._parse_and_validate_overrides(raw_ov)
                    changed = [k for k in TUNING_DEFAULTS if merged[k] != self._values[k]]
                    if changed or force:
                        self._overrides = clean_ov
                        self._values = merged
                        if changed:
                            self._revision += 1
                            self._updated_at_epoch = int(time.time())
                        reloaded = True
                    self._last_reload_error = ""
                except Exception as exc:
                    # Keep last known-good values intact on malformed external edit!
                    self._last_reload_error = str(exc)
                    self._last_file_sig = sig
                    return {
                        "ok": True,
                        "reloaded": False,
                        "changed": [],
                        "error": self._last_reload_error,
                        "snapshot": self.snapshot(),
                    }
                finally:
                    self._last_file_sig = self._file_sig()
                values_copy = dict(self._values)

        if changed:
            self._notify(changed, values_copy)
        return {
            "ok": True,
            "reloaded": reloaded,
            "changed": changed,
            "snapshot": self.snapshot(),
        }
