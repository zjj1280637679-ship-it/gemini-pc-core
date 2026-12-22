# Slide 2 护栏卡 · 高纯单质四层穿透、纯银双槽自续租与透明配比

> 返回中心：[LIBRARY_PPT.md](../LIBRARY_PPT.md) · 所属支柱：`P1 公网穿透`

- **预期效果（主观×抽象）**：每条穿透单质各自提纯、绝不拿单质 B 遮掩单质 A 短命；零依赖 OS 原生 OpenSSH（纯银）独立具备双槽重叠与带内同级续租能力；上层只做透明配比，前端第 ③ 步诚实提示四态新鲜度（已复制过时/部分就绪/刚轮换/全作废重连中），且任意通道卡均支持自检、注册引导与 Agent 代配。
- **依赖条件（客观×具象）**：Windows 出站 HTTPS/SSH（`cloudflared.exe` / 内置 `ssh.exe` + `ssh-keyscan.exe` / `ngrok.exe` / 自有反代）；`localhost.run` 需无 `-N` 并带 `-- --output json` 输出 CloudEvents v1.0（`notice` / `removed` / `registered`），实测同 IP 支持双并发独立子域且繁忙期可短至 ~9.1s 保进程换域（63ms 下发新域）；免费 ngrok 单账号限 1 个并发会话。
- **当前分支策略（主观×具象 · 可推翻）**：`SshBackupLine` 内部维护 `slot_0` + 错峰 `slot_1`（冷预热 `stagger_s=2.0s` + 半周期主动 Make-Before-Break 轮换 + `overlap_grace_s=45s` 旧令牌交接窗），`IsolatedProxyListener` 仅在 `/mcp 200` 下发同通道同信任级 `X-Core-Line-Renew` 供沙盒原地合并蛙跳；上层 `overview()` 暴露 `prompt_freshness`（含 `endpoints_signature`）驱动前端四态诚实展示。
- **测谎机器指标（客观×抽象）**：物理消融 `cloudflared` 后 100% 纯银双槽在连续 `removed` 换域下零人工重贴自动蛙跳 200；`X-Core-Line-Renew` 仅含本线 `sshtok_*` 且主密钥零泄漏；旧令牌过 `overlap_grace_s` 后硬撤销；`prompt_freshness.endpoints_signature` 轮换必变且前端四态中英齐全、`node --check ui/app.js` 退出 `0`。
- **熵度下钻锚点**：
  - 低熵具象（契约）：`library/entropy/E2_FORMAL_EQUATIONS.md`（`F1` 六轴排位 · `F6` 高纯单质反杂糅 · `F13` 纯银双槽自续租）
  - 高熵抽象（轨迹）：`docs/changes/2026-12-20-core-v02-fallback-and-guidance.md`
  - 高熵具象（源码）：`server.py::CoreRuntime.start_fallback_cascade`, `ingress/line_custom_domain.py::CustomDomainLine`, `ingress/line_ssh_backup.py::SshBackupLine`, `ingress/proxy_listener.py::IsolatedProxyListener`, `ingress/guidance.py::build_line_guidance`, `ui/app.js`
