"""Structured setup guidance, registration links, and local-Agent-assist prompts per ingress tier.

Pure metadata & prompt builder (zero imports from any `line_*` module so AST isolation stays intact).
"""

from __future__ import annotations

from typing import Any


from core.decision_kernel import V5

FEASIBILITY_RANK: dict[str, int] = {
    V5.T.value: 2,     # Ready to launch immediately in this world
    V5.SUSP.value: 1,  # Reachable after 1-time bootstrap/login/config
    V5.F.value: 0,     # Blocked in this world (cooldown, coexistence conflict, port/policy blocked)
}

# Canonical 7 Counterfactual Worlds (W0-W6): prevents overfitting to the author's own PC!
COUNTERFACTUAL_WORLDS: tuple[dict[str, Any], ...] = (
    {
        "id": "W0_dev_baseline",
        "title_zh": "开发者常规世界（cloudflared + ssh 均就绪、未登 Tailscale）",
        "title_en": "Standard PC (cloudflared + ssh ready, Tailscale not signed in)",
        "policy": {},
        "diags": {
            "cloudflared": {"mode": "quick", "binary_installed": True, "cooldown_remaining_s": 0},
            "ssh_backup": {"binary_installed": True, "provider": "localhost.run"},
            "tailscale_funnel": {"binary_installed": False, "logged_in": False},
            "ngrok": {"binary_installed": False, "has_authtoken": False},
            "custom_domain": {"configured": False},
        },
        "expected_top": "cloudflared",
    },
    {
        "id": "W1_clean_bare_no_cloudflared",
        "title_zh": "干净裸机无 cloudflared（仅 Windows 自带 ssh.exe）",
        "title_en": "Clean Windows PC without cloudflared (built-in ssh.exe only)",
        "policy": {},
        "diags": {
            "cloudflared": {"mode": "quick", "binary_installed": False, "cooldown_remaining_s": 0},
            "ssh_backup": {"binary_installed": True, "provider": "localhost.run"},
            "tailscale_funnel": {"binary_installed": False, "logged_in": False},
            "ngrok": {"binary_installed": False, "has_authtoken": False},
            "custom_domain": {"configured": False},
        },
        "expected_top": "ssh_backup",
    },
    {
        "id": "W2_cloudflare_429_cooldown",
        "title_zh": "Cloudflare Quick 遇 429 限流/封锁世界",
        "title_en": "Cloudflare Quick rate-limited (429 cooldown active)",
        "policy": {},
        "diags": {
            "cloudflared": {"mode": "quick", "binary_installed": True, "cooldown_remaining_s": 240},
            "ssh_backup": {"binary_installed": True, "provider": "localhost.run"},
            "tailscale_funnel": {"binary_installed": False, "logged_in": False},
            "ngrok": {"binary_installed": False, "has_authtoken": False},
            "custom_domain": {"configured": False},
        },
        "expected_top": "ssh_backup",
    },
    {
        "id": "W3_existing_tailscale_user",
        "title_zh": "已装并登录 Tailscale 的用户世界（零额外注册摩擦）",
        "title_en": "User already signed into Tailscale (zero extra signup friction)",
        "policy": {},
        "diags": {
            "cloudflared": {"mode": "quick", "binary_installed": True, "cooldown_remaining_s": 0},
            "ssh_backup": {"binary_installed": True, "provider": "localhost.run"},
            "tailscale_funnel": {"binary_installed": True, "logged_in": True, "dns_name": "pc.tailnet.ts.net"},
            "ngrok": {"binary_installed": False, "has_authtoken": False},
            "custom_domain": {"configured": False},
        },
        "expected_top": "tailscale_funnel",
    },
    {
        "id": "W4_corp_firewall_own_domain",
        "title_zh": "企业严防内网（封 22 端口 + 无 cloudflared，但已配好自有 HTTPS 反代）",
        "title_en": "Strict corporate firewall (port 22 blocked, no cloudflared, own domain configured)",
        "policy": {},
        "diags": {
            "cloudflared": {"mode": "quick", "binary_installed": False, "cooldown_remaining_s": 0},
            "ssh_backup": {"binary_installed": True, "provider": "localhost.run", "outbound_port_blocked": True},
            "tailscale_funnel": {"binary_installed": False, "logged_in": False},
            "ngrok": {"binary_installed": False, "has_authtoken": False},
            "custom_domain": {"configured": True, "public_url": "https://pc.corp.example"},
        },
        "expected_top": "custom_domain",
    },
    {
        "id": "W5_coexistence_funnel_ngrok_occupied",
        "title_zh": "多穿透共存抢占世界（他家占满 Tailscale 3 端口 + ngrok 108 冲突）",
        "title_en": "Multi-tunnel host (foreign apps occupy all Tailscale Funnel ports + ngrok 108)",
        "policy": {},
        "diags": {
            "cloudflared": {"mode": "quick", "binary_installed": True, "cooldown_remaining_s": 0},
            "ssh_backup": {"binary_installed": True, "provider": "localhost.run"},
            "tailscale_funnel": {"binary_installed": True, "logged_in": True, "all_funnel_ports_occupied": True},
            "ngrok": {"binary_installed": True, "has_authtoken": True, "coexistence_conflict": True},
            "custom_domain": {"configured": False},
        },
        "expected_top": "cloudflared",
    },
    {
        "id": "W6_strict_zero_untrusted_relay_policy",
        "title_zh": "高敏合规世界（策略禁 untrusted_relay + 无 cloudflared，已配 ngrok）",
        "title_en": "Strict compliance policy (forbid untrusted_relay, no cloudflared, ngrok configured)",
        "policy": {"forbid_untrusted_relay": True},
        "diags": {
            "cloudflared": {"mode": "quick", "binary_installed": False, "cooldown_remaining_s": 0},
            "ssh_backup": {"binary_installed": True, "provider": "localhost.run"},
            "tailscale_funnel": {"binary_installed": False, "logged_in": False},
            "ngrok": {"binary_installed": True, "has_authtoken": True},
            "custom_domain": {"configured": False},
        },
        "expected_top": "ngrok",
    },
)


def compute_line_scores(
    line_name: str,
    diag: dict[str, Any],
    *,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute BOTH intrinsic 6-axis scores AND counterfactual world-modulated effective scores.

    Separates:
    - `cold` / `upgrade`: pure machine-independent intrinsic 6-axis profile (direct/free/no_domain + secure/fast/stable).
    - `effective`: world-modulated feasibility (V5: T/SUSP/F) + effective cold-start friction
      (e.g. an already-logged-in Tailscale or pre-configured custom domain has effective_direct=2,
      while missing binaries drop to SUSP and 429/conflicts/policy-bans drop to F!).
    """
    d = diag or {}
    pol = policy or {}

    if line_name == "cloudflared":
        mode = str(d.get("mode") or "quick").lower()
        installed = bool(d.get("binary_installed", True))
        cooldown_s = int(d.get("cooldown_remaining_s") or 0)
        has_named = bool(d.get("has_named_token")) and bool(d.get("named_public_url"))
        if mode == "named":
            cold = {"direct": 1, "free": 2, "no_domain": 1, "total": 4}
            upg = {"secure": 2, "fast": 2, "stable": 2, "total": 6}
            stage = "sovereign_upgrade"
            badge_zh, badge_en = "冷 4 · 升 6/6 · 固定域", "Cold 4 · Upg 6/6 · Fixed"
            eff_direct = 2 if has_named else 1
            if cooldown_s > 0:
                feas, reason = V5.F, f"rate_limit_cooldown:{cooldown_s}s"
            elif installed and has_named:
                feas, reason = V5.T, "ready_named_configured"
            else:
                feas, reason = V5.SUSP, "needs_binary_or_named_token"
        else:
            cold = {"direct": 2, "free": 2, "no_domain": 2, "total": 6}
            upg = {"secure": 2, "fast": 1, "stable": 1, "total": 4}
            stage = "cold_start"
            badge_zh, badge_en = "冷启动 6/6 · 零注册直连", "Cold 6/6 · Zero-Signup"
            eff_direct = 2
            if cooldown_s > 0:
                feas, reason = V5.F, f"rate_limit_cooldown:{cooldown_s}s"
            elif installed:
                feas, reason = V5.T, "ready_zero_signup"
            else:
                feas, reason = V5.SUSP, "cloudflared_binary_missing"
        eff_cold = eff_direct + cold["free"] + cold["no_domain"]
        return {
            "cold": cold,
            "upgrade": upg,
            "total": cold["total"] + upg["total"],
            "stage": stage,
            "badge_zh": badge_zh,
            "badge_en": badge_en,
            "effective": {
                "feasibility_v5": feas.value,
                "feasibility_rank": FEASIBILITY_RANK[feas.value],
                "effective_direct": eff_direct,
                "effective_cold": eff_cold,
                "reason": reason,
            },
        }

    if line_name == "ssh_backup":
        installed = bool(d.get("binary_installed", True))
        port_blocked = bool(d.get("outbound_port_blocked", False))
        forbid_relay = bool(pol.get("forbid_untrusted_relay", False))
        cold = {"direct": 2, "free": 2, "no_domain": 2, "total": 6}
        upg = {"secure": 1, "fast": 1, "stable": 1, "total": 3}
        eff_direct = 2
        if forbid_relay:
            feas, reason = V5.F, "policy_forbids_untrusted_relay"
        elif port_blocked:
            feas, reason = V5.F, "outbound_ssh_port_blocked"
        elif installed:
            feas, reason = V5.T, "ready_builtin_windows_ssh"
        else:
            feas, reason = V5.SUSP, "openssh_client_missing"
        eff_cold = eff_direct + cold["free"] + cold["no_domain"]
        return {
            "cold": cold,
            "upgrade": upg,
            "total": 9,
            "stage": "cold_start",
            "badge_zh": "冷启动 6/6 · Windows 自带保底",
            "badge_en": "Cold 6/6 · Built-in Fallback",
            "effective": {
                "feasibility_v5": feas.value,
                "feasibility_rank": FEASIBILITY_RANK[feas.value],
                "effective_direct": eff_direct,
                "effective_cold": eff_cold,
                "reason": reason,
            },
        }

    if line_name == "tailscale_funnel":
        installed = bool(d.get("binary_installed", False))
        logged_in = bool(d.get("logged_in", False))
        all_ports_busy = bool(d.get("all_funnel_ports_occupied", False))
        cold = {"direct": 1, "free": 2, "no_domain": 2, "total": 5}
        upg = {"secure": 2, "fast": 2, "stable": 2, "total": 6}
        # Counterfactual W3: if Tailscale is ALREADY signed in on this PC, extra signup friction is ZERO (direct=2 -> 6+6=12!)
        eff_direct = 2 if (installed and logged_in) else 1
        if all_ports_busy:
            feas, reason = V5.F, "coexistence_all_funnel_ports_occupied"
        elif installed and logged_in:
            feas, reason = V5.T, "already_logged_in_zero_friction"
        else:
            feas, reason = V5.SUSP, "needs_install_or_google_sso"
        eff_cold = eff_direct + cold["free"] + cold["no_domain"]
        return {
            "cold": cold,
            "upgrade": upg,
            "total": 11,
            "stage": "free_upgrade",
            "recommended_upgrade": not all_ports_busy,
            "badge_zh": "冷 5 · 升 6/6 · 免费固定域 🏆",
            "badge_en": "Cold 5 · Upg 6/6 · Free Fixed 🏆",
            "effective": {
                "feasibility_v5": feas.value,
                "feasibility_rank": FEASIBILITY_RANK[feas.value],
                "effective_direct": eff_direct,
                "effective_cold": eff_cold,
                "reason": reason,
            },
        }

    if line_name == "devtunnel":
        installed = bool(d.get("binary_installed", False))
        logged_in = bool(d.get("logged_in", False))
        cold = {"direct": 1, "free": 2, "no_domain": 2, "total": 5}
        upg = {"secure": 2, "fast": 2, "stable": 2, "total": 6}
        eff_direct = 2 if (installed and logged_in) else 1
        if installed and logged_in:
            feas, reason = V5.T, "already_logged_in_devtunnel"
        else:
            feas, reason = V5.SUSP, "needs_devtunnel_install_or_login"
        eff_cold = eff_direct + cold["free"] + cold["no_domain"]
        return {
            "cold": cold,
            "upgrade": upg,
            "total": 11,
            "stage": "free_upgrade",
            "badge_zh": "注册免费 · 5 GB/月 · 微软/GitHub",
            "badge_en": "Free Signup · 5 GB/mo · MS/GitHub",
            "effective": {
                "feasibility_v5": feas.value,
                "feasibility_rank": FEASIBILITY_RANK[feas.value],
                "effective_direct": eff_direct,
                "effective_cold": eff_cold,
                "reason": reason,
            },
        }

    if line_name == "zrok":
        installed = bool(d.get("binary_installed", False))
        enabled = bool(d.get("enabled", False))
        cold = {"direct": 1, "free": 2, "no_domain": 2, "total": 5}
        upg = {"secure": 2, "fast": 2, "stable": 2, "total": 6}
        eff_direct = 2 if (installed and enabled) else 1
        if installed and enabled:
            feas, reason = V5.T, "already_enabled_zrok"
        else:
            feas, reason = V5.SUSP, "needs_zrok_install_or_enable"
        eff_cold = eff_direct + cold["free"] + cold["no_domain"]
        return {
            "cold": cold,
            "upgrade": upg,
            "total": 11,
            "stage": "free_upgrade",
            "badge_zh": "注册免费 · 5 GB/天 · 开源固定域",
            "badge_en": "Free Signup · 5 GB/day · Open Source",
            "effective": {
                "feasibility_v5": feas.value,
                "feasibility_rank": FEASIBILITY_RANK[feas.value],
                "effective_direct": eff_direct,
                "effective_cold": eff_cold,
                "reason": reason,
            },
        }

    if line_name == "ngrok":
        installed = bool(d.get("binary_installed", False))
        has_tok = bool(d.get("has_authtoken", False))
        conflict = bool(d.get("coexistence_conflict", False))
        cold = {"direct": 1, "free": 2, "no_domain": 2, "total": 5}
        upg = {"secure": 2, "fast": 1, "stable": 1, "total": 4}
        eff_direct = 2 if (installed and has_tok) else 1
        if conflict:
            feas, reason = V5.F, "coexistence_conflict_err_ngrok_108"
        elif installed and has_tok:
            feas, reason = V5.T, "ready_authtoken_configured"
        else:
            feas, reason = V5.SUSP, "needs_install_or_authtoken"
        eff_cold = eff_direct + cold["free"] + cold["no_domain"]
        return {
            "cold": cold,
            "upgrade": upg,
            "total": 9,
            "stage": "free_upgrade",
            "badge_zh": "冷 5 · 升 4/6 · 免费备选",
            "badge_en": "Cold 5 · Upg 4/6 · Backup",
            "effective": {
                "feasibility_v5": feas.value,
                "feasibility_rank": FEASIBILITY_RANK[feas.value],
                "effective_direct": eff_direct,
                "effective_cold": eff_cold,
                "reason": reason,
            },
        }

    # custom_domain
    configured = bool(d.get("configured") or d.get("public_url"))
    port_conflict = bool(d.get("port_in_use_conflict", False))
    cold = {"direct": 1, "free": 1, "no_domain": 1, "total": 3}
    upg = {"secure": 2, "fast": 2, "stable": 2, "total": 6}
    eff_direct = 2 if configured else 1
    if port_conflict:
        feas, reason = V5.F, "preferred_bind_port_in_use"
    elif configured:
        feas, reason = V5.T, "ready_custom_domain_configured"
    else:
        feas, reason = V5.SUSP, "needs_custom_https_domain"
    eff_cold = eff_direct + cold["free"] + cold["no_domain"]
    return {
        "cold": cold,
        "upgrade": upg,
        "total": 9,
        "stage": "sovereign_upgrade",
        "badge_zh": "冷 3 · 升 6/6 · 自有主权",
        "badge_en": "Cold 3 · Upg 6/6 · Sovereign",
        "effective": {
            "feasibility_v5": feas.value,
            "feasibility_rank": FEASIBILITY_RANK[feas.value],
            "effective_direct": eff_direct,
            "effective_cold": eff_cold,
            "reason": reason,
        },
    }


def rank_lines_for_world(
    world_diags: dict[str, dict[str, Any]],
    *,
    policy: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Deterministically rank all channels under ANY counterfactual world context (F10)."""
    tie_order = {
        "cloudflared": 1,
        "ssh_backup": 2,
        "tailscale_funnel": 3,
        "devtunnel": 4,
        "zrok": 5,
        "ngrok": 6,
        "custom_domain": 7,
    }
    scored: list[dict[str, Any]] = []
    for name, diag in world_diags.items():
        sc = compute_line_scores(name, diag, policy=policy)
        scored.append({"name": name, "scores": sc})
    scored.sort(
        key=lambda item: (
            -int(item["scores"]["effective"]["feasibility_rank"]),
            -int(item["scores"]["effective"]["effective_cold"]),
            -int(item["scores"]["upgrade"]["total"]),
            tie_order.get(item["name"], 99),
        )
    )
    return scored


def build_line_guidance(
    *,
    line_name: str,
    snap: dict[str, Any],
    diag: dict[str, Any],
    control_port: int,
    state_dir: str,
) -> dict[str, Any]:
    """Return bilingual setup guidance, registration links, and copyable local-Agent assist prompts."""
    ctrl_url = f"http://127.0.0.1:{control_port}"

    if line_name == "cloudflared":
        mode = str(diag.get("mode") or "quick")
        installed = bool(diag.get("binary_installed"))
        bin_path = diag.get("binary_path") or "cloudflared"
        return {
            "tier_rank": 1,
            "zero_account": True,
            "title_zh": "Cloudflare 穿透（免注册快链 / 固定域名双模式）",
            "title_en": "Cloudflare Tunnel (Zero-Account Quick / Named Custom Domain)",
            "summary_zh": "推荐主入口：Quick 模式零账号、零信用卡、开箱即用；若已绑定域名，切 Named Tunnel 即可获得永不轮换的固定 HTTPS 域名。",
            "summary_en": "Recommended primary: Quick mode needs zero account; switch to Named Tunnel for a permanent fixed HTTPS domain.",
            "signup_url": "https://one.dash.cloudflare.com/",
            "signup_label_zh": "打开 Cloudflare Zero Trust 控制台（固定域名用）",
            "signup_label_en": "Open Cloudflare Zero Trust Dashboard (Named Tunnel)",
            "install_cmd": "winget install --id Cloudflare.cloudflared -e --accept-source-agreements --accept-package-agreements",
            "steps_zh": [
                "免账号快速通道（默认）：保持模式为 Quick，直接点击「一键启动」即可拿到临时公网 HTTPS 地址（约 15–30 秒生效）。",
                "固定域名模式（可选）：在 Cloudflare Zero Trust → Networks → Tunnels 新建隧道，复制 TUNNEL_TOKEN，并配置 Public Hostname 指向下方本地端口。",
                "填入固定域名（https://...）和 TUNNEL_TOKEN，点击「保存并重启通道」，令牌仅存于本机 data/ 目录并通过环境变量注入，永不写入命令行或安装包。",
            ],
            "steps_en": [
                "Zero-account quick mode (default): keep Quick mode and click Start to get an instant trycloudflare.com HTTPS URL (~15-30s DNS warmup).",
                "Fixed domain mode (optional): create a Tunnel in Cloudflare Zero Trust -> Networks -> Tunnels, copy TUNNEL_TOKEN, and point Public Hostname to the local proxy port.",
                "Enter your fixed HTTPS domain and TUNNEL_TOKEN, then click Save & Restart. Token stays local-only and is injected via environment variable.",
            ],
            "agent_assist_prompt_zh": (
                f"请帮我配置本机 Gemini PC Core 的 Cloudflare 公网穿透通道（控制面 {ctrl_url}，数据目录 {state_dir}）：\n"
                f"1. 检查 cloudflared 是否已安装（当前检测：{'已安装 ' + str(bin_path) if installed else '未检测到'}）；若未安装，请用 `winget install --id Cloudflare.cloudflared -e` 安装。\n"
                f"2. 先核对当前运行态（`curl http://127.0.0.1:{control_port}/health`），确认 Quick 免注册模式能否拿到 `ready_verified=True` 公网 HTTPS 地址。\n"
                f"3. 如果我要切固定域名（Named Tunnel），请引导我在 Cloudflare Zero Trust 控制台创建隧道并把 TUNNEL_TOKEN 通过控制台页面（{ctrl_url}）安全填入，严禁把真实 Token 写进源码或聊天记录。\n"
                f"4. 切记不要干扰同机其他穿透程序正在运行的 cloudflared 进程（本程序已强制 `--metrics 127.0.0.1:0` 隔离）。"
            ),
            "agent_assist_prompt_en": (
                f"Please help configure the Cloudflare ingress channel for my local Gemini PC Core (control plane {ctrl_url}, data dir {state_dir}):\n"
                f"1. Verify cloudflared installation (detected: {bin_path if installed else 'missing'}); if missing, install via `winget install --id Cloudflare.cloudflared -e`.\n"
                f"2. Verify local health (`http://127.0.0.1:{control_port}/health`) and confirm Quick mode reaches `ready_verified=True`.\n"
                f"3. If I switch to Named Tunnel, guide me to set Public Hostname in Cloudflare Zero Trust and enter TUNNEL_TOKEN in the local UI ({ctrl_url}) without exposing secrets in code or logs."
            ),
        }

    if line_name == "ssh_backup":
        prov = str(diag.get("provider") or "auto")
        pinned = bool(diag.get("known_hosts_pinned"))
        installed = bool(diag.get("binary_installed"))
        return {
            "tier_rank": 2,
            "zero_account": True,
            "title_zh": "本机免账号 SSH 兜底穿透（Windows 内置 OpenSSH · 443/22 帕累托双源）",
            "title_en": "Zero-Account Local OpenSSH Fallback (Built-in SSH · 443/22 Pareto Dual-Source)",
            "summary_zh": "零外部客户端、零账号注册！直接利用 Windows 自带 ssh.exe，默认开启帕累托自动路由（slot_0 走 a.pinggy.io:443 60分钟长效过墙，slot_1 走 localhost.run:22 实时 CloudEvents），单源被墙自动降级，全程钉死主机公钥并签发每槽独立短期隔离令牌。",
            "summary_en": "Zero third-party binaries or signup! Built-in Windows ssh.exe defaults to Pareto auto-routing (slot_0 a.pinggy.io:443 60m + slot_1 localhost.run:22 CloudEvents), auto-failing over if one port is blocked, with strict host-key pinning and per-slot ephemeral tokens.",
            "signup_url": "https://localhost.run/docs/",
            "signup_label_zh": "查看 Pinggy / localhost.run 零注册说明",
            "signup_label_en": "View Pinggy / localhost.run Docs",
            "install_cmd": "Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0",
            "steps_zh": [
                "默认采用「自动帕累托路由（auto）」：443 端口 Pinggy（60 分钟长效，抗 22 端口封锁）⇄ 22 端口 localhost.run（同 IP 双并发 + CloudEvents），也可在下方手动锁定单一中继源。",
                "点击下方「一键钉选主机公钥并启动」：逐源独立钉选真实主机指纹写入 data/state/ssh_known_hosts（若 ssh-keyscan 遇 OpenSSH 9.5 KEX 限制自动以零转发握手安全提取），全部转发隧道 100% 强制 StrictHostKeyChecking=yes。",
                "该通道归类为 untrusted_relay，每个槽位独立签发短期隔离令牌（sshtok_...，永不透传主密钥给中继商），并通过 X-Core-Line-Renew 同级带内自动续租。",
            ],
            "steps_en": [
                "Defaults to Auto Pareto Routing (auto): a.pinggy.io:443 (60m lifetime, bypasses port-22 blocks) <-> localhost.run:22 (dual-slot CloudEvents); you may also manually pin a single provider below.",
                "Click 'One-Click Pin Host Key & Start': pins real host keys per source into data/state/ssh_known_hosts (with zero-forward handshake fallback for OpenSSH 9.5 KEX); all forwarding tunnels enforce StrictHostKeyChecking=yes.",
                "Classified as untrusted_relay: mints per-slot ephemeral scoped tokens (sshtok_...) so your primary key never touches the relay, with same-tier in-band renewal.",
            ],
            "agent_assist_prompt_zh": (
                f"请帮我一键打通 Gemini PC Core 的「本机免账号 OpenSSH 帕累托兜底穿透通道」（控制面 {ctrl_url}，数据目录 {state_dir}）：\n"
                f"1. 检查 Windows 内置 `ssh.exe` 与 `ssh-keyscan.exe`（当前检测：ssh={'已就绪' if installed else '缺失'}，known_hosts={'已钉选' if pinned else '待钉选'}，路由模式 `{prov}`）。\n"
                f"2. 在 {ctrl_url} 控制台点击 SSH 兜底通道的「一键钉选主机公钥并启动」，默认 `auto` 会同时钉选 `a.pinggy.io:443` 与 `localhost.run:22`（单源被墙不阻断另一源）。\n"
                f"3. 严禁把转发隧道的 `StrictHostKeyChecking` 改成 `no`；确认 `ssh_backup` 拿到公网 HTTPS 地址并成为主入口的热备兜底通道。"
            ),
            "agent_assist_prompt_en": (
                f"Please help enable the zero-account OpenSSH Pareto fallback tunnel in Gemini PC Core (control plane {ctrl_url}, data dir {state_dir}):\n"
                f"1. Check Windows built-in `ssh.exe` and `ssh-keyscan.exe` (detected: ssh={installed}, pinned={pinned}, provider={prov}).\n"
                f"2. Trigger 'One-Click Pin Host Key & Start' in {ctrl_url}; default `auto` pins both `a.pinggy.io:443` and `localhost.run:22` independently.\n"
                f"3. Never disable `StrictHostKeyChecking` on forwarding tunnels; verify `ssh_backup` reaches `READY_VERIFIED` as a hot standby."
            ),
        }

    if line_name == "tailscale_funnel":
        installed = bool(diag.get("binary_installed"))
        logged_in = bool(diag.get("logged_in"))
        dns_name = diag.get("dns_name") or "<node>.<tailnet>.ts.net"
        hp = int(diag.get("https_port") or 443)
        return {
            "tier_rank": 3,
            "zero_account": False,
            "title_zh": "Tailscale Funnel（Google 一键登录 · 免费永久 *.ts.net 固定域名）",
            "title_en": "Tailscale Funnel (Google SSO · Free Permanent *.ts.net Domain)",
            "summary_zh": "免费注册单线直连首选：用已有 Google 账号免费登录即可获得永久不变的 HTTPS 域名，无浏览器拦截页。既然能完成注册登录，说明网络天然通畅，启用后直接单线连接，不叠加多余路由。",
            "summary_en": "Recommended free-signup direct route: sign in once with Google for a permanent Let's Encrypt *.ts.net HTTPS domain with zero browser warning. Connects as a single stable line with no extra routing.",
            "signup_url": "https://login.tailscale.com/start",
            "signup_label_zh": "用 Google 账号登录 Tailscale（免费个人版）",
            "signup_label_en": "Sign in to Tailscale with Google (Free Personal)",
            "install_cmd": "winget install --id Tailscale.Tailscale -e --accept-source-agreements --accept-package-agreements",
            "steps_zh": [
                "安装 Tailscale 客户端（下方一键复制 winget 命令），打开后直接用你已有的 Google 账号一键登录（个人版 $0 永久免费，不要信用卡）。",
                "在 Tailscale 管理台（DNS 页面）开启 MagicDNS 与 HTTPS Certificates，并按提示开启 Funnel 权限（允许 443/8443/10000 端口对外）。",
                f"回到本控制台，选择对外端口（默认 {hp}），点击「保存并启动」即可获得永久固定的 https://{dns_name}，重启电脑也不换网址。",
            ],
            "steps_en": [
                "Install Tailscale (copy the winget command below) and sign in with your existing Google account (Personal Free tier, no credit card).",
                "Enable MagicDNS, HTTPS Certificates, and Funnel in the Tailscale Admin console.",
                f"Return here, pick HTTPS port (default {hp}), and click Save & Start to expose your permanent https://{dns_name}.",
            ],
            "agent_assist_prompt_zh": (
                f"请帮我把 Gemini PC Core 升级接入「Tailscale Funnel 免费永久固定域名」（控制面 {ctrl_url}，数据目录 {state_dir}）：\n"
                f"1. 检查本机 `tailscale.exe`（当前：{'已安装' if installed else '未安装'}，登录状态：{'已登录 ' + str(dns_name) if logged_in else '未登录'}）；若未安装，执行 `winget install --id Tailscale.Tailscale -e`。\n"
                f"2. 若未登录，执行 `tailscale up` 并让我用已有 Google 账号在浏览器点确认登录；随后用 `tailscale status --json` 核对分配到的 `*.ts.net` 域名。\n"
                f"3. 若控制台提示 Funnel 未启用，请引导我在 Tailscale Admin 打开 Funnel 开关；再回到 {ctrl_url} 启动 `tailscale_funnel`，验证公网 `https://{dns_name}/health` 返回 200。"
            ),
            "agent_assist_prompt_en": (
                f"Please help upgrade my Gemini PC Core to Tailscale Funnel permanent free HTTPS (control plane {ctrl_url}, data dir {state_dir}):\n"
                f"1. Check `tailscale.exe` (installed={installed}, logged_in={logged_in}, dns={dns_name}); install via `winget install --id Tailscale.Tailscale -e` if absent.\n"
                f"2. Run `tailscale up` so I can sign in with Google SSO, verify `*.ts.net` via `tailscale status --json`, ensure Funnel is enabled, then start `tailscale_funnel` in {ctrl_url}."
            ),
        }

    if line_name == "devtunnel":
        installed = bool(diag.get("binary_installed"))
        logged_in = bool(diag.get("logged_in"))
        bin_path = diag.get("binary_path") or "devtunnel"
        tid = diag.get("tunnel_id") or ""
        bp = int(diag.get("bind_port") or 18097)
        return {
            "tier_rank": 4,
            "zero_account": False,
            "title_zh": "Microsoft Dev Tunnels（微软/GitHub 登录 · 5 GB/月持久固定域）",
            "title_en": "Microsoft Dev Tunnels (Microsoft/GitHub Login · 5 GB/mo Persistent URL)",
            "summary_zh": "Windows 原生生态的免费注册单线通道：独立单文件 CLI（无需 VS Code、无需 VPN 驱动、免信用卡），免费提供 5 GB/月流量与最多 10 条持久域名（活跃即续），单线直连不叠加多余路由。",
            "summary_en": "Windows-native free-signup direct route: standalone CLI (no VS Code, no VPN driver, no credit card) with 5 GB/month free bandwidth and up to 10 persistent URLs. Connects as a single stable line with no extra routing.",
            "signup_url": "https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/get-started",
            "signup_label_zh": "查看 Microsoft Dev Tunnels 官方入门文档",
            "signup_label_en": "Open Microsoft Dev Tunnels Guide",
            "install_cmd": "winget install Microsoft.devtunnel && devtunnel user login",
            "steps_zh": [
                "安装独立 CLI（复制下方命令，或从官方直链下载 `devtunnel.exe`），无需安装 VS Code。",
                "在终端执行 `devtunnel user login`（或 `devtunnel user login -g` 使用 GitHub 登录），完成一次免费授权（免信用卡）。",
                f"回到本控制台，可留空 Tunnel ID 直接启动，或填入自定义 Tunnel ID（如 `gemini-pc`，配对固定本地端口 {bp}）获得重启不变的持久 `*.devtunnels.ms` 地址；本程序已自动附带反钓鱼跳过头。",
            ],
            "steps_en": [
                "Install the standalone `devtunnel` CLI using the command below (no VS Code required).",
                "Run `devtunnel user login` (or `devtunnel user login -g` for GitHub) once in PowerShell (free, no credit card).",
                f"Return here and optionally set a persistent Tunnel ID (e.g. `gemini-pc` on local port {bp}) for a stable `*.devtunnels.ms` URL across restarts; anti-phishing header bypass is handled automatically.",
            ],
            "agent_assist_prompt_zh": (
                f"请帮我配置本机 Gemini PC Core 的 Microsoft Dev Tunnels 单线通道（控制面 {ctrl_url}，数据目录 {state_dir}）：\n"
                f"1. 检查 `devtunnel.exe`（当前：{'已安装 ' + str(bin_path) if installed else '未安装'}，登录状态：{'已登录' if logged_in else '未登录'}）；若未安装，执行 `winget install Microsoft.devtunnel`。\n"
                f"2. 若未登录，执行 `devtunnel user login`（或 `-g` 用 GitHub）引导我在浏览器完成授权，并用 `devtunnel user show --json` 核验。\n"
                f"3. 回到 {ctrl_url} 的 Microsoft Dev Tunnels 卡片（可选填 Tunnel ID `{tid or 'gemini-pc'}`），点击「保存并启动」即可单线直连。"
            ),
            "agent_assist_prompt_en": (
                f"Please help configure Microsoft Dev Tunnels in Gemini PC Core (control plane {ctrl_url}, data dir {state_dir}):\n"
                f"1. Verify `devtunnel.exe` (installed={installed}, logged_in={logged_in}); install via `winget install Microsoft.devtunnel` if missing.\n"
                f"2. Run `devtunnel user login` (or `-g` for GitHub) so I can sign in once, then verify with `devtunnel user show --json`.\n"
                f"3. Start `devtunnel` from {ctrl_url} (optionally with persistent Tunnel ID `{tid or 'gemini-pc'}`) as a single direct line."
            ),
        }

    if line_name == "zrok":
        installed = bool(diag.get("binary_installed"))
        enabled = bool(diag.get("enabled"))
        bin_path = diag.get("binary_path") or "zrok"
        major = int(diag.get("cli_major_version") or 1)
        sn = diag.get("share_name") or ""
        return {
            "tier_rank": 5,
            "zero_account": False,
            "title_zh": "zrok（OpenZiti 开源 · 5 GB/天免费大流量固定域）",
            "title_en": "zrok (OpenZiti Open Source · 5 GB/day Free High-Quota Fixed Domain)",
            "summary_zh": "最适合大文件传输的免费注册单线通道：邮箱注册免信用卡，提供高达 5 GB/天（约 150 GB/月）免费额度与永久固定共享域；本程序同时兼容 zrok v1/v2 并自动附带插屏跳过头，单线直连不叠加多余路由。",
            "summary_en": "Best free-signup route for large file transfers: email signup (no credit card), generous 5 GB/day (~150 GB/mo) free bandwidth, and persistent reserved shares. Supports both zrok v1 and v2 with automatic interstitial bypass and zero extra routing.",
            "signup_url": "https://api-v1.zrok.io/",
            "signup_label_zh": "打开 zrok 免费账号控制台（免信用卡）",
            "signup_label_en": "Open zrok Console (Free, No Credit Card)",
            "install_cmd": "winget install OpenZiti.zrok",
            "steps_zh": [
                "在 zrok 控制台用邮箱免费注册账号（免信用卡），获取你的 Enable Token。",
                "安装 zrok（复制下方 winget 命令），在终端运行一次 `zrok enable <你的 Enable Token>` 完成本机环境激活。",
                "可选固定域名：zrok v1 可先运行 `zrok reserve public http://127.0.0.1:18095 --unique-name <名称>`，zrok v2 可用 `zrok2 create name <名称>`，再将名称填入下方即可长期固定 URL（留空也会自动分配可用 `*.zrok.io` 地址）。",
            ],
            "steps_en": [
                "Sign up for a free zrok account with email (no credit card) and copy your Enable Token.",
                "Install zrok via winget below and run `zrok enable <your_token>` once in PowerShell.",
                "Optional fixed domain: reserve a share name (`zrok reserve public ...` on v1 or `zrok2 create name ...` on v2) and enter it below, or leave blank for an instant `*.zrok.io` public share.",
            ],
            "agent_assist_prompt_zh": (
                f"请帮我配置本机 Gemini PC Core 的 zrok 单线大流量通道（控制面 {ctrl_url}，数据目录 {state_dir}）：\n"
                f"1. 检查 `zrok` / `zrok2`（当前：{'已安装 ' + str(bin_path) + ' (v' + str(major) + ')' if installed else '未安装'}，环境状态：{'已激活' if enabled else '待激活'}）；若未安装请执行 `winget install OpenZiti.zrok`。\n"
                f"2. 若环境未激活，引导我从 zrok 控制台复制 Enable Token 并在本地终端执行 `zrok enable`（不要在聊天中回显 Token 原文）。\n"
                f"3. 可选创建固定名称（当前：`{sn or '未设置，使用即时公网共享'}`），回到 {ctrl_url} 点击「保存并启动」单线直连。"
            ),
            "agent_assist_prompt_en": (
                f"Please help configure zrok in Gemini PC Core (control plane {ctrl_url}, data dir {state_dir}):\n"
                f"1. Verify `zrok`/`zrok2` (installed={installed}, major=v{major}, enabled={enabled}); install via `winget install OpenZiti.zrok` if absent.\n"
                f"2. If not enabled, guide me to run `zrok enable <token>` locally without printing the token in chat.\n"
                f"3. Optionally enter a reserved share name in {ctrl_url} and start `zrok` as a single direct line."
            ),
        }

    if line_name == "ngrok":
        installed = bool(diag.get("binary_installed"))
        bin_path = diag.get("binary_path") or "ngrok"
        return {
            "tier_rank": 6,
            "zero_account": False,
            "title_zh": "ngrok 免费版（免费静态固定域名 · 单线直连）",
            "title_en": "ngrok Free (Free Static Domain · Single Direct Line)",
            "summary_zh": "ngrok 免费账号自带 1 个永久静态域名（*.ngrok-free.app/.dev），客户端与探活均自动跳过浏览器警告页；启用后直接单线直连，不叠加多余路由。注意免费版每月额度为 1 GB 流量、20,000 次请求（最多 3 个并发 Agent），更适合轻度操控。",
            "summary_en": "Free ngrok accounts include 1 permanent static domain (*.ngrok-free.app/.dev) with browser-warning bypass handled automatically. Connects as a single stable line with no extra routing (free quota: 1 GB/month, 20,000 requests/month, up to 3 concurrent agents).",
            "signup_url": "https://dashboard.ngrok.com/get-started/your-authtoken",
            "signup_label_zh": "去 ngrok 官网获取 Authtoken 与免费静态域名",
            "signup_label_en": "Open ngrok Dashboard (Authtoken & Static Domain)",
            "install_cmd": "winget install --id Ngrok.Ngrok -e --accept-source-agreements --accept-package-agreements",
            "steps_zh": [
                "登录 ngrok Dashboard（支持 Google 一键登录），在 Your Authtoken 页复制你的 Authtoken。",
                "在 Cloud Edge → Domains 免费领取 1 个静态域名（例如 xxx.ngrok-free.dev），避免每次重启换网址。",
                "在下方表单填入 Authtoken 与静态域名（可选），点击「保存并启动」；Authtoken 仅以环境变量 NGROK_AUTHTOKEN 传给子进程，绝不暴露在进程命令行或安装包中。",
            ],
            "steps_en": [
                "Sign in to ngrok Dashboard (Google SSO supported) and copy your Authtoken.",
                "Claim 1 free static domain under Cloud Edge -> Domains (e.g. xxx.ngrok-free.dev).",
                "Enter your Authtoken and optional static domain below, then click Save & Start. Authtoken is passed strictly via NGROK_AUTHTOKEN env var.",
            ],
            "agent_assist_prompt_zh": (
                f"请帮我配置 Gemini PC Core 的 ngrok 兜底穿透通道（控制面 {ctrl_url}，数据目录 {state_dir}）：\n"
                f"1. 检查本机 `ngrok.exe`（当前检测：{'已安装 ' + str(bin_path) if installed else '未安装'}）；若未安装请执行 `winget install --id Ngrok.Ngrok -e`。\n"
                f"2. 注意先检查本机是否已有旧软件占用同一个免费 ngrok 账号会话（免费版限制 1 个并发会话，避免触发 ERR_NGROK_108 互踢）。\n"
                f"3. 引导我在 {ctrl_url} 的 ngrok 卡片中填入 Authtoken 和免费静态域名并点击「保存并启动」，不要在终端命令行明文打印 Authtoken。\n"
                f"4. 启动后验证公网 `/health` 返回 200 且该入口自动进入 Gemini Agent 多入口兜底清单。"
            ),
            "agent_assist_prompt_en": (
                f"Please help configure the ngrok fallback channel in Gemini PC Core (control plane {ctrl_url}, data dir {state_dir}):\n"
                f"1. Verify `ngrok.exe` (detected: {bin_path if installed else 'missing'}); install via `winget install --id Ngrok.Ngrok -e` if absent.\n"
                f"2. Check for existing ngrok processes using the same free account (to avoid ERR_NGROK_108).\n"
                f"3. Guide me to save my Authtoken and optional static domain in {ctrl_url} without printing secrets, then verify public `/health` 200."
            ),
        }

    # custom_domain
    bind_port = int(diag.get("bind_port") or snap.get("bind_port") or 18096)
    hname = str(diag.get("header_name") or "X-Gateway-Token")
    return {
        "tier_rank": 7,
        "zero_account": False,
        "title_zh": "自定义域名（自有 VPS / Frp / Caddy / Nginx / 网关密钥管理）",
        "title_en": "Custom Domain (Own VPS / Frp / Caddy / Nginx + Gateway Token)",
        "summary_zh": "最高自主权（tls_tier=self）：将你自己的 HTTPS 域名反向代理到下方固定的本机回环端口，并可选开启独立网关访问密钥（自定义 Header 鉴权 + 一键生成强随机密钥）。",
        "summary_en": "Full sovereignty (tls_tier=self): point your own HTTPS reverse proxy (Caddy/Nginx/Frp/VPS) to the stable loopback port below, with optional custom gateway header token.",
        "signup_url": "https://caddyserver.com/docs/quick-starts/reverse-proxy",
        "signup_label_zh": "查看 Caddy / Frp 反向代理配置文档",
        "signup_label_en": "View Caddy / Frp Reverse Proxy Docs",
        "install_cmd": f"caddy reverse-proxy --from pc.example.com --to http://127.0.0.1:{bind_port}",
        "steps_zh": [
            f"在下方填入你的自定义 HTTPS 域名（如 https://pc.yourdomain.com）以及本机固定监听端口（默认 {bind_port}，重启不漂移，方便 Frp / Caddy / Nginx 长期指向）。",
            f"如需在业务密钥之外再加一层边缘网关令牌，把鉴权模式切到「附加网关 Header 密钥」，点「一键生成强密钥」，在反向代理或调用端附带请求头 `{hname}: <密钥>`（入站验签后自动剥离，不透传给上游）。",
            f"将你的反向代理 / Frp 转发目标指向 `http://127.0.0.1:{bind_port}`（请务必关闭缓冲以支持 SSE 流式输出），点击「保存并启用」，系统会主动从公网实探 `/health` 验真绿灯。",
        ],
        "steps_en": [
            f"Enter your custom HTTPS domain (e.g. https://pc.yourdomain.com) and a stable local loopback port (default {bind_port}, stays fixed across restarts for Frp/Caddy/Nginx).",
            f"Optional edge defense-in-depth: switch Auth Mode to 'Custom Header Token', click 'Generate Strong Token', and pass `{hname}: <token>` at your proxy or client (stripped before upstream).",
            f"Point your reverse proxy / Frp upstream to `http://127.0.0.1:{bind_port}` (disable response buffering for SSE), then click Save & Enable to run active public `/health` verification.",
        ],
        "agent_assist_prompt_zh": (
            f"请帮我配置 Gemini PC Core 的「自定义域名」穿透与密钥管理（控制面 {ctrl_url}，本机固定回环转发端口 `127.0.0.1:{bind_port}`）：\n"
            f"1. 帮我根据我的服务器/代理环境（Frp / Caddy / Nginx / Cloudflare Worker / Tailscale Funnel）生成指向 `http://127.0.0.1:{bind_port}` 的反向代理配置（注意：开启 HTTPS、透传 `Host`/`X-Forwarded-Proto`、禁用 `proxy_buffering` 以保障 `/events` 与 `/mcp` SSE 流式不卡顿）。\n"
            f"2. 在 {ctrl_url} 的自定义域名卡片中填入 `https://<我的域名>`、端口 `{bind_port}`，并按需开启 `{hname}` 网关密钥管理（点击「一键生成强密钥」后把密钥仅写入反代或安全配置，严禁写进仓库代码）。\n"
            f"3. 保存并启用后，实测公网 `https://<我的域名>/health` 返回 200 且 `/admin` 返回 403。"
        ),
        "agent_assist_prompt_en": (
            f"Please help configure my Custom Domain ingress & token setup for Gemini PC Core (control plane {ctrl_url}, stable local loopback target `127.0.0.1:{bind_port}`):\n"
            f"1. Generate a reverse proxy config (Caddy / Nginx / Frp) forwarding HTTPS traffic to `http://127.0.0.1:{bind_port}` with `proxy_buffering off` for SSE streaming.\n"
            f"2. Save my `https://<domain>` and optional `{hname}` gateway token in {ctrl_url} (never commit secrets to git).\n"
            f"3. Verify public `https://<domain>/health` returns 200 and `/admin` returns 403."
        ),
    }
