# CHANGELOG — Gemini PC Core

## [1.9.2] - 2026-12-22

### Fixed & Hardened
- **彻底封堵大请求体审计日志漏记绕过（`ingress/proxy_listener.py`、`server.py`、`ui/app.js`）**：
  - **移除 `16 KiB` 解析上限**：取消公网代理对 `/mcp` 与 `/files/upload/init` 审计解析的 `len(body) <= 16384` 限制（请求体已由传输层严格限制在配置上限内），彻底杜绝通过在命令后填充大量空格或提交超大 `FileWrite` 使调用从审计日志中静默消失的问题，并在超 16 KiB 摘要末尾标注实际字节数。
  - **Fail-Closed 兜底记录**：任何已鉴权的非发现类 `POST /mcp` 请求——包括畸形/非 JSON 请求体、缺少 `method` 的对象以及 JSON-RPC 2.0 批数组——一律写入本地审计日志（标记为 `mcp_unparsed` 或 `BatchRPC(N)` 并附脱敏前缀与大小），绝不静默跳过，也不再被上一条请求的 `rpc_method` 污染。
  - **15 工具完整摘要与 `Batch` 展开 + `504` 超时补记**：扩展摘要提取覆盖全部 15 个内置工具（含 `FileEdit`、`Rollback`、`ShellTask`、`AgyDelegate`、`Browser` 等），自动展开 `Batch` 内层步骤防止藏匿 `Shell`/`FileWrite`，并在请求已发往本机后遭遇代理超时（HTTP `504`）时依然补记审计记录（标注 `timeout:504`）。

## [1.9.1] - 2026-12-22

### Fixed
- **安装器同步拷贝 MV3 浏览器扩展目录（`installer/install.ps1`）**：将 `browser_extension` 补入安装脚本拷贝列表，确保运行 `GeminiPCCore_Setup.exe` 安装/升级后 `%LOCALAPPDATA%\GeminiPCCore\app\browser_extension` 开箱就绪，可直接加载至 Chrome / Edge。

## [1.9.0] - 2026-12-22

### Added & Improved
- **补全网页控制双轨支柱（银路线直接远程调试 CDP + 金路线专属 MV3 浏览器扩展，零第三方 `pip` 依赖）**：
  - **共享纯标准库 RFC 6455 WebSocket 内核（`station/ws_core.py` · `M30`）**：单一纯标准库实现完整 RFC 6455 帧编解码、回环客户端（供银路线 CDP）与回环防跨站服务端（校验 `127.0.0.1` + 回环 `Host` + 扩展 `Origin`，供金路线扩展桥接），零重复实现。
  - **银路线 · 直接 CDP 远程调试（`station/browser_cdp.py` · `M31`）**：零扩展直连 Chrome/Edge 隔离配置与独立端口（默认 `9246`），支持启动/关闭独立浏览器、标签页管理、语义快照（`e1`/`e2` 句柄）、正文/链接/表格抽取、原生 JPEG 截图、DOM 交互、JS 执行与原始 CDP；内置三层 SSRF 防护（禁用危险协议、云元数据 IP、控制面端口与默认拦截内网/回环）及零权重 `<untrusted_web_content>` 隔离信封。
  - **金路线 · 专属轻量 MV3 浏览器扩展（`station/browser_ext_bridge.py` · `M32` + `browser_extension/` · `M33`）**：无需重启浏览器或命令行开调试端口，直接操控用户真实已登录 Chrome/Edge；默认「蓝色标签组（`Gemini Core`）」精准授权 + 静默 DOM 模式（无调试器黄条），按需开启全标签模式与 CDP 深度调试，并提供一键「暂停远程操控」按钮尊重人类优先权；采用独立持久化本地配对令牌（与公网主密钥正交解耦，一键断连换主密钥不会踢掉本机扩展）。
  - **统一第 15 工具 `Browser` 与 CLI/热调/打包集成**：`route="auto"` 在已连接扩展时优先走金路线、未连接时无缝兜底银路线；新增 `python run_core.py browser-token [--rotate]`、本地回环 `/api/browser/extension`（公网代理硬拒 `403`）、`browser` 热调分组 4 项参数（总计 41 项 / 8 分组）及安装包内置 `browser_extension/` 目录。

## [1.8.0] - 2026-12-22

### Added & Improved
- **补全电脑控制双轨体系（内置零依赖兜底层 + 本地 Antigravity CLI 进阶委派，共 14 个 MCP 工具）**：
  - **文件精确编辑、多模式检索与事务回滚（`station/file_ops.py` · `M26`）**：新增 `FileEdit`（单处/多块精确替换，自动保留 UTF-8/UTF-8-BOM/GB18030 编码与 CRLF/LF 换行）、`FileSearch` 升级支持 `mode="files"`（通配符）、`mode="text"`（正则/字面正文搜索）与 `mode="symbols"`（Python AST 与多语言符号索引），以及预写原子快照与 `Rollback`（`list` / `undo` / `clear`，回滚目标同样经路径防火墙与写保护复核）。
  - **共享 Job Object 与异步长命令池（`station/shell_ops.py` · `M27`）**：`Shell` 支持 `mode="sync"` 与 `mode="async"` 后台任务，配套 `ShellTask`（按 `since_offset` / `since_stderr_offset` 增量轮询与任务列表）与 `ShellTaskKill`（Job Object 整棵进程树终止）。
  - **原生 Windows 视觉、UIA 与键鼠看门狗（`station/desktop_ops.py` · `M28`）**：`Info` 支持按需查询多屏 DPI、CPU/内存/磁盘、TCP 监听端口、进程与本地 `agy` 状态；`Observe` 返回单调 `obs_epoch` 并支持零 `pip` 纯标准库 PNG 截图（`PrintWindow` 无遮挡单窗或屏幕区域裁剪，自动控体积在 4 MiB 限额内）与按需 `.NET UIA` 控件树；`Act` 补齐鼠标点击/拖拽/滚轮、Unicode 文本与组合键、剪贴板读写、窗口等待，以及带 15 秒自动释放看门狗的按住/松开锁存（公网断连与退出时同步全量释放）。
  - **单往返事务批处理（`Batch`）**：支持一次调用顺序执行最多 20 个步骤，并支持失败自动文件事务回滚（`auto_rollback`）。
  - **进阶路线：本地 Antigravity CLI 异步委派（`station/agy_cli.py` · `M29`）**：新增 `AgyDelegate`（`status` / `start` / `poll` / `list` / `cancel`），通过 `agy -p --output-format stream-json` 异步调用本机已安装的 Antigravity CLI，直接复用用户本机已安装的插件、桌面控制与浏览器能力而不重复造轮子；默认禁用 `--dangerously-skip-permissions`，仅允许在本机热调参数中显式开启。
  - **热调与拓扑扩展**：运行期热调参数扩至 37 项（新增 `station.agy_default_mode` / `station.agy_default_timeout_s` / `station.agy_allow_skip_permissions`），`ApiHub` 同步注册 `M26–M29` 模块节点与契约边；客户端 SDK 同步升至 `1.8.0` 并将只读查询操作纳入安全切线集合。

## [1.7.0] - 2026-12-22

### Added & Improved
- **补齐「注册 + 免费」第一梯队全套 4 条正交单线直连通道（新增 Microsoft Dev Tunnels 与 zrok，均零冗余路由）**：
  - **Microsoft Dev Tunnels（`ingress/line_devtunnel.py` · `M24`）**：支持独立 `devtunnel.exe` CLI（微软或 GitHub 免费登录，免信用卡、免 VS Code、免 VPN 驱动，5 GB/月与最多 10 条持久 `*.devtunnels.ms` 域名），支持可选持久 `tunnel_id` + 固定本机代理端口（默认 `18097`），自动过滤 `-inspect.` 辅助地址并在探活/客户端/邀请函中按域名附带 `X-Tunnel-Skip-AntiPhishing-Page: true`。
  - **OpenZiti zrok（`ingress/line_zrok.py` · `M25`）**：支持邮箱免费注册、5 GB/天（约 150 GB/月）大流量免费额度，无缝兼容 `zrok` v1 保留共享（`--override-endpoint`）与 `zrok2` v2 命名共享（`-n`），零密钥落盘并在探活/客户端/邀请函中按域名附带 `skip_zrok_interstitial: 1` 兼容云端 `Google-Agent`。
  - **统一单线直连与文案纠偏**：将 `devtunnel` 与 `zrok` 接入 `server.py` 单线直连检测与控制台配置抽屉（同样绝不叠加临时隧道或第三方中继），并同步更新 `ngrok` 免费版最新配额说明（1 GB/月、20,000 请求/月、最多 3 个并发 Agent）。

## [1.6.0] - 2026-12-22

### Added & Improved
- **正式支持「注册 + 免费」稳定固定域通道（Tailscale Funnel 与 ngrok 免费版 · 单线直连，不叠加冗余路由）**：
  - **去同义反复直连策略（`server.py`）**：已注册通道由用户完成注册即已完成选路；点击「连接」或运行 `python run_core.py connect` 时，若检测到已登录的 `Tailscale Funnel`、已配置的 `ngrok`、`Cloudflare Named` 或自定义域名，直接单线启动该固定通道并跳过收集等待，绝不叠加随机临时隧道或第三方 SSH 中继。自动兜底仅保留给免注册临时路径。
  - **Tailscale Funnel 实机加固（`ingress/line_tailscale_funnel.py`、`ingress/readiness.py`）**：自动捕获官方登录链接（`auth_url`）与一键开通 Funnel 链接（`funnel_enable_url`）并在控制台抽屉直接提供按钮；Windows 停止通道时先核对 `127.0.0.1:<local_port>` 归属再显式关闭对应 Funnel 端口（绝不误关同机其他应用端口）；修复 DoH+SNI 探活硬编码 `443` 端口问题以原生支持 `:8443` / `:10000`。
  - **ngrok 免费版实机加固（`ingress/line_ngrok.py`、`ingress/readiness.py`、`station/gpc_client.py`、`station/gemini_pc_adapter.py`）**：补齐 WinGet 安装路径发现与本机 `ngrok.yml` 凭据只读提示，细化常见错误提示（缺少/无效 Authtoken、静态域名已被占用），并在探活、云端客户端与邀请函中自动仅对 ngrok 域名附加跳过浏览器提示页请求头。
  - **控制台与文档朴素化（`ui/index.html`、`ui/app.js`、`ingress/guidance.py`、`README.md`、`README.zh-CN.md`、`assets/architecture_hero.svg`）**：将通道列表清晰分为「免注册 · 免费直连」与「注册且免费 · 稳定固定域（单线直连，无需路由）」两组，去除晦涩评分标签，并在使用注册稳定通道时不再提示「补齐热备」。

## [1.5.9] - 2026-12-22

### Improved
- **正式发布页与下载入口**：在 [README.md](./README.md) 与 [README.zh-CN.md](./README.zh-CN.md) 顶部新增正式版徽章、GitHub Releases 入口与 `GeminiPCCore_Setup.exe` / `SHA256SUMS.txt` 直链；升级 Release 发布模板，明确说明 4 个下载附件的用途与三步使用方法。
- **首页视觉与仓库门面整理**：重绘 `assets/architecture_hero.svg`（去除旧版本字样与内部术语），同步更新 `docs/INDEX.md`、`CONTRIBUTING.md` 与 Issue/PR 模板，使外部访客 30 秒内清晰了解安装与用法。

## [1.5.8] - 2026-12-22

### Fixed
- **桌面快捷方式与系统托盘免手动解锁（`installer/open_panel.ps1`）**：修复启动器解析 `state/cli_session.token` JSON 时字段名对齐为 `token`，确保通过桌面图标或系统托盘打开本地控制台时无缝完成一次性票据授权，无需手动粘贴会话码。

## [1.5.7] - 2026-12-22

### Fixed & Hardened
- **Windows 8.3 短路径双边对称校验（`station/builtin_win_control.py`）**：在目录保护初始化与比较两侧对称展开 Windows 长路径，修复用户名超过 8 字符（如 GitHub Actions `runneradmin` / `RUNNER~1`）时保护目录匹配失效的真实安全缺陷，并同步补齐反方向 8.3 回归单测。
- **全量本地操作审计日志（与弹窗冷却解耦）**：右下角桌面提醒继续保持防打扰冷却，同时将每一次工具调用（`Shell` / `FileWrite` / `FileRead` / `FileTransfer` / `Act` 等）与文件传输均记录至本地操作日志（附脱敏简短摘要），方便事后追溯；控制台与 `run_core.py agent-log` 同步展示。
- **内置访问密钥自动轮换（默认自动挡）+ 手动更换（高级手动挡）**：新增 `station.auto_rotate_key_on_disconnect`（默认开启，点击「断开公网」后自动更换新的本机访问密钥并清空旧会话），高级区域新增手动「更换密钥」按钮与 `python run_core.py rotate-key`。
- **外部未鉴权上游闭拒保护（`ingress/proxy_listener.py`）**：切换至外部引擎且外部服务本身未做鉴权时，公网代理拒绝任意 `Authorization` 头穿透，强制要求合法网关凭据。
- **本地控制面多用户隔离（零首页明文会话令牌）**：未鉴权 `GET /` 不再向 HTML 注入本机会话令牌；桌面快捷方式、托盘与 `python run_core.py open` 改用 30 秒单次引导票据换取 `HttpOnly; SameSite=Strict` 会话 Cookie，直接访问首页时显示本地解锁提示。
- **快速关停与 CI 稳定性修复**：回环 HTTP 服务 `serve_forever` 轮询间隔收紧至 `50 ms`，显著加快一键断开响应并消除低配 CI 虚拟机超时抖动；修复双槽去重单测非原子快照竞态。
- **文档清理与事实对齐**：重写 `README.md`、`README.zh-CN.md`、`SECURITY.md` 与 GitHub Release 模板，改为清晰平实的日常说明，去除晦涩术语，如实说明当前聚焦免注册免费直连路线，并修正开机自启、默认命令与安装包体积描述；版本附件统一改为由 GitHub Actions 全绿自动发布。

## [1.5.6] - 2026-12-22

### Added（安装脚本、卸载脚本及单文件安装器全链路双语化）
- **`installer/install.ps1` 与 `installer/uninstall.ps1`（`M19`）**：统一新增 `-Lang auto|zh|en` 与三级 `Resolve-EffectiveLang`（显式 `-Lang` → `ingress_prefs.json` `ui.lang` → Windows `CultureInfo.CurrentUICulture`），完整中英文双语字典；显式 `-Lang zh|en` 原子合并写入 `ui.lang` 联动控制台与托盘；`uninstall.ps1 -Gui` 升级为暖米/赤陶 WinForms 双语对话框（右上角实时 `EN / 中文` 切换 + 保留数据/彻底清除/取消）。
- **`build_installer.ps1`（`M20`）**：`Install_GeminiPCCore.ps1` 新增 `-Lang` 透传；原生 `GeminiPCCoreSetup.cs` 支持 `-Lang`/`--lang` 自动对齐系统语言，进度窗右上角新增轻量实时 `EN / 中文` 切换按钮（零额外向导弹窗或强制点击，切换后同步持久化 `ui.lang`）。
- **版本同步**：`CLIENT_SDK_VERSION` 同步升至 `1.5.6`。

## [1.5.5] - 2026-12-22

### Changed & Hardened（剪贴板「邀请函」与鉴权后「技能文档」彻底解耦）
- **双阶段解耦（`station/gemini_pc_adapter.py` · `M14` + `server.py` · `M15`）**：拆出 `build_gemini_agent_invitation()`（默认 `/api/prompt` 输出 ~18–24 行零代码、零风控敏感词第一人称纯文本邀请函，保留密钥占位符与带外 `CLIENT_SHA256` / 仅连接态 `RENEW_VERIFY_KEY`，附 `prompt_stage="invitation"` 与 `skill_doc_bootstrap`）和 `build_gemini_agent_skill_doc()`（鉴权后零原始密钥完整 Markdown 技能文档，含 8 工具摘要、非敏感参数与 `GpcClient` SHA-256 加载器）。
- **两阶段纯头鉴权路由（`ingress/proxy_listener.py` · `M04`）**：第 6b 步合并支持 `X-Core-Bootstrap: client_sdk | skill_doc`（共享严格 `401` 与 `external`-only 回退），`skill_doc` 按 `X-Core-Lang`/`Accept-Language` 返回零密钥 `200 text/markdown` + `nosniff` + `no-store` + `X-Core-Client-SHA256`。
- **界面文案与版本同步**：`CLIENT_SDK_VERSION` 升至 `1.5.5`；`ui/app.js` Step 3 复制按钮更新为「复制邀请函给 Gemini / Copy Invitation for Gemini」；`docs/priors/` `02`/`04` 同步沉淀双阶段解耦先验。

## [1.5.4] - 2026-12-22

### Hardened（S5 裸机冷安装原子验活加固 + 方法论 Part 7 与先验库升级）
- **`Ensure-Python310Plus` 官方 SHA-256 与事务替换（`installer/install.ps1` · `M19`）**：钉死 `python-3.12.8-embed-amd64.zip` 官方 SPDX SBOM SHA-256（`8d3f33be9eb810f23c102f08475af2854e50484b8e4e06275e937be61ce3d2fb`），解压 `$stageDir` 并修补 `python*._pth` 后先实跑校验版本 `>= 3.10.0`，通过后再事务式备份替换 `$pyDir`（失败回滚 + `finally` 全清）。
- **`cloudflared` `.tmp.exe` 与带缓存 `--version` 验活（`installer/install.ps1` · `M19` + `ingress/line_cloudflared.py` · `M06`）**：新增 `Test-CloudflaredExecutable`（长度 `>64 KiB` 且实跑 `--version` 退 `0`），下载至唯一 `.tmp.exe` 验活通过后再覆盖；`find_cloudflared_binary()` 按 `(path, size, mtime_ns)` 缓存 `_is_valid_cloudflared_candidate()`，根治半截残片毒化 `runtime\bin` 并遮蔽系统健康二进制。
- **方法论与先验文档同步**：`CLIENT_SDK_VERSION` 同步至 `1.5.4`；升级 `docs/METHODOLOGY.md`（补 Part 7 反事实状态机 / 同类异型隔离 / 原子制品验活）、`library/cards/S5-desktop-carrier.md` 及全仓公开文档。

## [1.5.3] - 2026-12-22

### Fixed & Hardened（跨波次状态隔离、自愈单点真源、域名 SNI 探针、VERSION 单源与文档对齐）
- **跨波次 `.gpc_state` 隔离与服务端精确等值点火（`station/gpc_client.py` · `M23` + `ingress/proxy_listener.py` · `M04`）**：状态文件绑定 `(initial_urls, sha256(renew_verify_key)[:16])` 且 `_load_state()` 严用 `>`（不放宽同波次 `epoch > cur` 防重放）；服务端 `compare_ep >= renew_epoch` 收紧为严格 `compare_ep == renew_epoch`（高于真值绝不标 `synced_without_body_epoch` 假绿）。
- **自愈单点真源与退役 URL 禁回写（`station/gpc_client.py` · `M23`）**：`_endpoint_headers()` 单点解析最新 `ep`；`_set_active_after_success()` 与 `file_url` 更新严禁回写已退役 URL；`mcp_call()` 会话自愈三步累积 `renew_moved` 追随新槽（补齐 `CF-1`–`CF-7` 反事实状态机回归）。
- **多厂商域名 SNI 探针、`504 Time-out` 减半、`external`-only 回退与单源词表/版本**：`check_sandbox_network()` 与 `_load_gpc()` 探针升级为 `one.one.one.one` / `dns.google` / `gstatic.com/generate_204`；`_is_timeout_exc()` 纳管 `408`/`504`/`524`/`Time-out`；`core/config_redact.py` 导出单源 `ALL_SECRET_TOKEN_PREFIXES`（含 `rhk` 与 `core` `{24,}`）；`X-Core-Bootstrap` `boot_auth` 回退仅 `external` 模式启用；`VERSION` 单源驱动 `BUILTIN_VERSION`/`ApiHub`/`server.py`，`library/distill_index.py` 新增 AST 强检 `CLIENT_SDK_VERSION == VERSION`；`build_installer.ps1` 同步 `$secretRegex`。
- **公开文档对齐（`README.md` / `README.zh-CN.md` / `STATE.md` / `SECURITY.md`）**：统一至 `v1.5.3`（`M01–M23` / 31 文件、全层 Fail-Closed `rhk_*` HMAC、弹窗审计替代人工白名单）并落实 F8 分层契约解耦（离线 CI 诚实保持 `Tier 2 = SUSP`）。

## [1.5.2] - 2026-12-22
- **`apply_inband_renew` 全线路无条件 Fail-Closed（`station/gpc_client.py` · `M23`）**：`renew_verify_key` 为空或缺失时，无论 `untrusted_relay`/`provider_edge`/`self` 一律返回 `False` 拒绝改写路由表（零 Fail-Open 回退）。

## [1.5.1] - 2026-12-22
- **正交永不上线 `RENEW_VERIFY_KEY` (`rhk_*`) 与冷启动中立公网判别（`M03`/`M04`/`M14`/`M15`/`M23`）**：彻底废除 `sshtok_`/`gpc_` 前缀猜测，内存生成并在 `disconnect_all()` 轮换独立 `rhk_*` 验签密钥；`_load_gpc()` 全入口失败且 `not saw_remote` 时探测中立公网基线精准区分 `SANDBOX_NETWORK_OFFLINE` 与隧道故障。

## [1.5.0] - 2026-12-22
- **路线 A：提示词与独立纯标准库 SDK 彻底解耦（扩编 `M23: station/gpc_client.py`，23 模块 / 31 文件）**：已鉴权纯头引导拉取（`POST /mcp` + `X-Core-Bootstrap: client_sdk` + `CLIENT_SHA256` 校验）、按线分桶拓扑消除下标漂移、`X-Core-Line-Renew-Sig` HMAC-SHA256 验签、逐行流式 SSE 解析、`0o600` 跨进程状态缓存与单通道 30s MCP 分片折半快进。

## [1.4.0] - [1.4.2] - 2026-12-22
- **`v1.4.0`**：取消 `Act(launch_app)` 应用白名单与用户文件/目录业务黑名单（仅守 OS 物理稳定与 `state/` 自保护），改为原生右下角无抢焦点 Agent 接入弹窗 + 一键断开/关闭程序主权闭环；新增 `ui` 热调分组、Job Object 进程树强杀、发后 `504 upstream_timeout` 分流、PID 复用锁校验与便携相对路径 `.vbs`。
- **`v1.4.1`**：Agent 自报家门协议、动态自动消失时长 `ui.agent_entry_popup_duration_s`（33 项热调）、持久化 `state/agent_access_log.json`（`GET /api/agent-log` & `POST /api/agent-log/clear`、CLI `agent-log`、控制台「接入记录」标签）及 5 项去范畴错误加固。
- **`v1.4.2`**：HTTP/MCP `upload_chunk` 精确前序偏移 SHA-256 真幂等回放（`200 idempotent_replay=True` / `409 chunk_retry_mismatch`）、分片重试、3 入口高速原地 Range 续传、MCP `60s` 自适应缩片、`Mcp-Session-Id` 单次自愈与去 PII 引导。

## [1.3.0] - 2026-12-22
- **扩编 `M21` (`core/tuning.py`) 与 `M22` (`core/api_hub.py`) + 无头优先 CLI 解耦**：30 项声明式热调参数、独立 `ApiHub` 显式有向边信任格校验、`run_core.py` 全量无头子命令、`serve_ui=False` 与物理移除 `ui/` 优雅降级纯 API。

## [1.2.3] - [1.2.10] - 2026-12-21
- **寿命纠偏、变化点火、中英双语、内置 `/files/*` 与 `FileTransfer` 第 8 工具、信任格向下热备同步与幂等去重缓存**（详见 `library/entropy/E3_PSEUDOCODE_NOTES.md` 演进台账）。

## [1.2.2] - 2026-12-21

### Fixed & Added（防劣币驱逐良币 Anti-Gresham + 12s 优雅扫描收集窗 + 线上真实送达与当前入口复制计数）
- **稳定性优先排序与非打断热备（`ingress/line_ssh_backup.py` · `M07`）**：新增 `PROVIDER_STABILITY_RANK`（`a.pinggy.io` 60m \> `localhost.run` 9s–15m），`public_url()` / `current_ephemeral_token()` / `active_endpoints()` 统一按稳定性降序排列；仅当主暴露地址真正变化时才回调 `on_url_discovered` 通知 `prober` 重探，热备槽（如 9s 轮换的 `localhost.run`）换域绝不打断长稳主槽 `a.pinggy.io`。
- **按源寿命分级主动轮换（`ingress/line_ssh_backup.py`）**：`SshBackupLineConfig.proactive_rotate_s` 默认 `None`，按 provider 寿命分级（`a.pinggy.io` `2700s` = 45m、`localhost.run` `600s` = 10m；显式正值优先覆写、`0.0` 禁用），彻底避免 5 分钟一刀切处决 60 分钟良币。
- **客户端反粘滞良币晋升与 60s 温和回迁（`station/gemini_pc_adapter.py` · `M14`）**：`_apply_inband_renew()` 在同线收到更靠前的高稳新良币时主动晋升 `ACTIVE_IDX` 至首位；`mcp_call()` 在 `ACTIVE_IDX > 0` 且超过 `FAILBACK_INTERVAL_S = 60.0s` 时温和探测索引 `0` 长稳主入口一次（失败瞬切回 `ACTIVE_IDX` 零中断）。
- **`M04` 线上真实送达追踪 + 12s 优雅扫描收集窗 + 当前入口复制 `0/N` 次强语气提醒（`ingress/proxy_listener.py` + `server.py` + `ui/index.html` / `ui/app.js`）**：`IsolatedProxyListener` 仅在真实随 `/mcp 200` 下发 `X-Core-Line-Renew` 后递增 `inband_delivery_stats()`，`overview().prompt_freshness` 诚实暴露 `latest_inband_delivered`（绝不凭空宣称“已续租”）与 `settling` / `settle_remaining_s`（12s 优雅收集窗，全通道就绪即提前结束零空等）；前端第 ③ 步维护按 `endpoints_signature` 隔离的 `currentEntryCopyCount`（换域/销毁即归 `0`），对旧域销毁输出强语气提醒（区分已传输/尚未传输给代理），并将 `settling` / `partial_ready` 降噪为琥珀徽标 + 轮廓次级按钮（`.btn-outline-amber`，保留提前复制的消极自由，反猴急抢跑；诚实保持 `v1.2.2` `Tier 2 = SUSP`、`Tier 3 = SUSP` 待实装复验）。

## [1.2.1] - 2026-12-21

### Added（纯银帕累托备选族 `a.pinggy.io:443` ⇄ `localhost.run:22` 自动路由降级 · `F13 §4`）
- **异源帕累托双槽与自动路由降级（`ingress/line_ssh_backup.py` · `M07`）**：`SshBackupLineConfig.provider` 扩展为 `{"auto", "a.pinggy.io", "localhost.run"}`（默认 `"auto"`，保留手动指定单源自由）；`"auto"` 下 `slot_0` 主选 `a.pinggy.io:443`（60 分钟长效、TCP 443 抗 22 端口封锁）、`slot_1` 主选 `localhost.run:22`（同 IP 双并发 + CloudEvents 事件流），异源天然零重名碰撞；任一源未钉钥或连续建连失败时自动路由降级至帕累托族内另一存活源。
- **2026 Pinggy 域名后缀与同会话别名去重（`ingress/line_ssh_backup.py`）**：`ALLOWED_SSH_PROVIDERS["a.pinggy.io"]` 扩展支持实测 `*.run.pinggy-free.link` / `*.free.pinggy.net`（兼容旧 `*.pinggy.link`），并对 Pinggy 同进程紧随其后的第二行别名 URL 做防误判去重（不误触换域与令牌轮换）。
- **Windows OpenSSH 9.5 KEX 零转发安全钉钥回退（`ingress/line_ssh_backup.py` + `server.py`）**：`pin_host_key("auto")` 逐源独立钉选（单源被墙失败不阻断另一源）；当 Windows OpenSSH 9.5 `ssh-keyscan` 因 `sntrup761x25519-sha512@openssh.com` 返回 0 把公钥时，安全回退至**无 `-R/-L/-D` 的纯零转发单次握手**提取并原子合并主机公钥，全部承载流量的转发隧道 100% 保持 `StrictHostKeyChecking=yes`。
- **透明配比与前端透显（`ingress/guidance.py` + `ui/app.js` + `tests/test_pure_silver_purity.py`）**：控制台 `ssh_backup` 抽屉默认提供 `auto`（帕累托 443+22）并保留单源选项，各槽实时展示实际 `provider`；补齐 2026 Pinggy 别名去重、KEX 零转发钉钥边界与封 22 端口自动降级单测（诚实保持 `v1.2.1` `Tier 2 = SUSP` 与 `Tier 3 = SUSP` 待真公网实装复验）。

## [1.2.0] - 2026-12-21

### Added（高纯单质原则 · 反提前杂糅 `F6` + 纯银双槽重叠自续租 `F13` + 双向探针 `P17`）
- **纯银单质双槽异步重叠 Make-Before-Break（`ingress/line_ssh_backup.py` · `M07`）**：基于真实外网实测（`localhost.run` 支持同 IP 双并发独立子域且繁忙期可在 ~9.1s 保进程发送 CloudEvents `run.localhost.tunnel.removed` 并在 63ms 后下发 `registered`），在 `SshBackupLine` 自身边界内落地 `slot_0` + 错峰 `slot_1`（冷预热 `stagger_s=2.0s`、半周期主动轮换 `proactive_rotate_s=600.0s`、旧令牌有界交接宽限窗 `overlap_grace_s=45.0s` 到期硬撤销）与 CloudEvents v1.0 原生解析，绝不借 `cloudflared` 遮掩纯银短命缺陷。
- **单通道同信任级带内续租与沙盒双槽蛙跳（`ingress/proxy_listener.py` · `M04` + `station/gemini_pc_adapter.py` · `M14` + `server.py` · `M15`）**：`IsolatedProxyListener` 仅在已鉴权 `POST /mcp 200` 响应中注入 `X-Core-Route-Epoch` 与同通道同信任级 `X-Core-Line-Renew`（对 `untrusted_relay` 硬断言所有 key 均为 `sshtok_*` 且绝不等于主密钥，违规拒发）；沙盒 `_post_mcp()` 收到更高 `line_epoch` 自动按 `line` 原地合并最新槽位，实现物理消融 `cloudflared` 后的 100% 纯银双槽零人工重贴蛙跳续租。
- **透明配比与前端第 ③ 步四态诚实感知（`server.py` · `M15` + `ui/index.html` / `ui/app.js` · `M17/M18`）**：`overview()` 新增 `prompt_freshness`（含 `endpoints_signature` 指纹），前端第 ③ 步按中英双语诚实呈现四态（`all_expired_reconnecting` 禁复制 / `copied_stale` 撤绿提示重复制 / `partial_ready` 提示兄弟或次槽预热中 / `rotated_fresh` 提示已完成热轮换）。
- **双向验证扩展至 `17/17`（`verify/dual_coord_bidir_harness.py` + 纯银单测）**：新增 `P17` 探针覆盖物理消融 `cloudflared` 后纯银双槽连续 `removed` 蛙跳、`X-Core-Line-Renew` 零主密钥泄漏、旧令牌宽限窗后硬撤销及 `prompt_freshness` 四态契约，并同步更新双坐标系 `E2`（`F6`/`F13`）、`E3`（`PS01–PS05 v1.2.0`）、`MODULE_REGISTRY.json` 与全仓公开文档（诚实保留 `Tier 3 = SUSP`）。

## [1.1.0] - 2026-12-21

### Removed（清除未经授权的“无证警察”网关拦截层与硬编码自定义 User-Agent）
- **彻底移除网关级启发式拦截与旧控制端点**：删除 `RuleOfTwoGuard`（`428` / 审批弹窗 / `/api/control/rule-of-two` / `/api/approvals/*`）、`kill_switch`（`423` / 顶栏急停按钮 / `/api/control/kill-switch`）与硬编码自定义 `User-Agent: GeminiPCCore-MCP/1.0`，还原 `/mcp` 纯传输层透明透传，保留全部必要生命周期边界（载体/运动分离 `--start-line none` + 物理一键断连 `POST /api/ingress/disconnect-all`、中继短期 `sshtok_*`、回环 6 重防 DNS Rebinding、公网管理面 `403`、4 MiB `413` 帧安全、掉线自愈与 `FORBIDDEN_COUNT = 0`）。

### Added（防上下文压缩漂移治理规范 · 形式化律 `F12`）
- **闭世界编号模块注册表（`library/MODULE_REGISTRY.json`）**：以 `M01–M20` 100% 闭世界注册全部 28 个运行/UI/安装载体文件并内置无证警察禁用词表，由 `library/distill_index.py`（`audit_module_registry`）与 `verify/dual_coord_bidir_harness.py`（`C0_MODULE_REGISTRY`）执行双射 + AST/源码禁用词机检。
- **编号架构伪代码先行与有理版本演进（`library/entropy/E3_PSEUDOCODE_NOTES.md`）**：将 `E3` 重构为受控编号段落 `PS01–PS05`，强制上下文压缩或跨会话接手前原文通读 `LIBRARY_PPT.md` 与 `E3`，任何伪代码增删改均须溯源 `S1–S5`、递进版本号并写入文末演进台账，由 `audit_pseudocode_governance`（`C0_PSEUDOCODE_GOVERNANCE`）机检防漂移。
- **方法论与全仓公开文档同步**：在 `docs/METHODOLOGY.md` 增补 Part 5（`F12` 防压缩漂移四条铁律，含默认蜂群并行降低压缩频率），并同步更新 `README.md`、`README.zh-CN.md`、`SECURITY.md`、`STATE.md`、`docs/INDEX.md` 及 `library/` 馆藏文档（诚实保持 `Tier 3 = SUSP`，拒绝假绿）。

## [1.0.7] - 2026-12-21

### Changed（载体与运动正交分离 · 分寸感零擅自公网暴露 · `F11`）
- **安装只装依赖与载体，绝不擅自开公网（`install.ps1` / `open_panel.ps1` / `run_core.py` / `Start_GeminiPCCore.vbs`）**：全部安装与启动入口默认 `--start-line none`——安装后仅停留在平和的「仅本机待命 · 未开公网」（`loopback_only = true`, `running_count = 0`），把开放公网运动的主动权 100% 交还给人类显式点击第 ② 步 **「⚡ 一键连接公网」**。
- **一键「断开公网」与平和待命视觉（`server.py` / `ui/index.html` / `ui/app.js` / `GeminiPCCoreTray.cs` / `tray_icon.ps1`）**：新增 `POST /api/ingress/disconnect-all` 与第 ② 步卡片内置 **「断开公网」** 按钮（随时一键关闭全部隧道并停止自愈，回归静态待命）；未连接时顶栏显示温和的「仅本机待命 · 未开公网」（不再误报吓人的黄色告警），第 ③ 步复制按钮保持禁用防越权，且 `P16` 新增 `no_unsolicited_autoconnect` 硬门禁防止回归。

## [1.0.6] - 2026-12-21

### Added（严格三步 UI 指标 `M_3step` · 形式化律 `F11` · 双向探针 `P16`）
- **严格三步主路径重塑（`ui/index.html` + `ui/app.js` + `build_installer.ps1`）**：将完整用户体验严格收口为 **`① 点击安装 → ② 点击连接 → ③ 复制提示词`** 三步：
  - `GeminiPCCore_Setup.exe` 双击即弹出极简暖色调进度卡片（零向导额外点击，自动完成安装与拉起并弹出控制面板）；
  - 首屏 Hero 重构为清晰的 3 步横向流卡片：`1. 点击安装（自动绿钩）→ 2. 点击连接（单键聚合拉起/自愈主备双通道）→ 3. 复制提示词（默认免找密钥一键直复制）`；默认内置引擎下将杂乱的密钥输入框/原文区收敛至可按需展开的 `密钥、地址与原文 ▾` 条，显式切 `external` 且缺密钥时才自动展开防卡死；未连接点第 3 步自动引导/拉起第 2 步，绝不静默复制失效占位符。
- **公网通道意外掉线自愈守护（`ingress/line_ssh_backup.py` + `ingress/line_cloudflared.py` + `server.py`）**：修复真实云端长连测试抓出的 `localhost.run` 15 分钟掉线后 `ssh_backup` 永久停在 `502 No tunnel here` 僵尸态缺陷——非主动退出立刻清空失效旧 `public_url` 并按指数退避（`3s → 6s → 12s → 30s`）自动重连轮换 `sshtok_*`（`cloudflared` 同步具备自愈，遇 `429` 冷却自动克制）；`POST /api/ingress/fallback-start` 升级为真正一键聚合连接（自动确保工位就绪并自愈 `DEGRADED` 通道）。
- **真单次审批防重放与提示词边缘 WAF 加固（`core/decision_kernel.py` + `station/gemini_pc_adapter.py`）**：`RuleOfTwoGuard` 兑现「批准一次」语义——首次放行即置 `consumed` 杜绝窗口期内重放，并将默认审批窗口放宽至 `300s`（批准后再给完整重试窗）；直连提示词显式附带 `User-Agent: GeminiPCCore-MCP/1.0`，并将非 JSON 的边缘 WAF `403` 纳入自动切热备（本机 JSON `401`/`403`/`423`/`428` 仍严格透传）。
- **双向验证扩展至 `16/16`**：新增 `P16` 探针覆盖 `ssh_backup` 断线自动重连轮换令牌、`Rule of Two` 单次消耗防重放、`M_3step` 前端三步契约与提示词边缘 WAF `403` 加固。

## [1.0.5] - 2026-12-21

### Fixed（完整视觉生命周期走查抓出的 9 项真实桌面托盘与前端界面缺陷）
- **原生 C# 与 PowerShell 系统托盘状态灯加固（`installer/GeminiPCCoreTray.cs` + `server.py` + `tray_icon.ps1`）**：`/health` 新增暴露 `kill_switch` 布尔态，托盘在急停生效时准确切红灯「急停生效中 (423)」；`GeminiPCCoreTray.cs` 改为去空白健壮匹配（同时兼容紧凑与带空格 JSON），`tray_icon.ps1` 同步补齐 `runtime.json` 动态端口解析与 `role == "control_plane"` 校验。
- **急停状态 Hero 胶囊视觉矛盾修复（`ui/app.js`）**：开启急停（`423`）时，Hero 右上角状态胶囊同步切为红灯「急停锁定 (423) / E-Stop Locked (423)」，消除顶栏红灯与 Hero 绿灯「可复制直连」自相矛盾。
- **共存引擎一键切回残留矛盾横幅修复（`ui/app.js`）**：点击 Hero「⚡ 改用内置引擎（免找密钥）」切回 `builtin` 时自动清扫旧的「操控引擎已切换至：external」横幅；切语言时同步清扫旧语言横幅。
- **全页面中英双语（`EN ↔ 中文`）100% 补齐（`ui/index.html` + `ui/app.js`）**：补齐 Hero「复制地址 / 显示 / 隐藏」、通道卡标题（`Windows Built-in OpenSSH` / `Custom Domain / Reverse Proxy`）、全部抽屉标题/步骤/表单/按钮及底栏（`P2 Epoch` / `Engine` / 全部 3 个下拉项 / `Re-Probe Station` / `Refresh`）的英文翻译，且切语言即刻同步 Hero 状态胶囊零延迟。
- **抽屉排版、长链断行与局部反馈打磨（`ui/index.html` + `ui/app.js` + `ingress/guidance.py`）**：修复抽屉右上角 `× 收起` 掉行左靠问题；`.mono` 改用 `overflow-wrap: anywhere; word-break: normal` 消除 `.co/m`、`18/096` 等碎裂断词；过滤抽屉诊断中的空字符串胶囊（如空 `proxy_note:`）；复制命令与「一键复制给本地 Agent」按钮增加就地 `✓ 已复制` 反馈；统一自定义域名步骤文案「附加网关 Header 密钥」。

## [1.0.4] - 2026-12-21

### Added（多重反事实依赖排序律 `F10` · 7 个异构反事实世界 `W0–W6` · 双向探针 `P15`）
- **双层依赖排序引擎（`ingress/guidance.py`）**：彻底废除此前隐含单一本机预设（开发机 `W0`）的静态常量排序，严格拆分为 **固有六轴属性（`cold` / `upgrade`）** 与 **世界调制可执行性 + 有效接入摩擦（`effective.feasibility_v5 ∈ {T, SUSP, F}`、`effective_direct`、`effective_cold`）**；新增规范化 7 异构世界矩阵 `COUNTERFACTUAL_WORLDS`（`W0_dev_baseline` / `W1_clean_bare_no_cloudflared` / `W2_cloudflare_429_cooldown` / `W3_existing_tailscale_user` / `W4_corp_firewall_own_domain` / `W5_coexistence_funnel_ngrok_occupied` / `W6_strict_zero_untrusted_relay_policy`）与 `rank_lines_for_world()`，统一排序公式 `(feasibility_rank↓, effective_cold↓, upgrade↓, tier_rank↑)` 在 7 个世界中自然产出 **5 个不同的第一名赢家**（无任何本机特例硬编码）。
- **动态世界自适应运行态与前端呈现（`server.py` / `ui/app.js`）**：`CoreRuntime.overview()` 实时采集本机二进制、已登录状态、429 冷却、端口/共存冲突与安全策略，动态注入 `effective` 评分并重排通道阶梯；前端冷启动区自动按 `effective_cold >= 6 && feasibility_v5 === "T"` 晋升在当前世界已就绪即开的通道（如 `W3` 已登 Tailscale），并对当前世界受阻通道显示醒目阻塞标签。
- **双坐标系双向探针 `P15` 与方法论固化**：`verify/dual_coord_bidir_harness.py` 新增 `P15`（同时在正向串行与解耦并行中验真 7 个反事实世界排位 + 活体 `CoreRuntime.overview()` 从 `W1 → W3` 实时换榜），并在 `E2_FORMAL_EQUATIONS.md` 增补正式律 `F10`、在 `library/DEPENDENCIES.md` 增补第五节反事实矩阵。

### Fixed
- **清理残留硬编码语境**：清除 `ingress/guidance.py` 中遗留的 `EdgeDock/AstrBot` 说明文字，改为纯粹的 `Gemini PC Core` 自包含描述。
- **修复 base64url 末尾连字符脱敏漏字符**：`core/config_redact.py::SECRET_VALUE_PATTERNS` 将 `\b` 边界替换为 `(?<![A-Za-z0-9_\-])...(?![A-Za-z0-9_\-])`，修复以 `-` 结尾的 `cdtk_`/`bpc_`/`sshtok_`/`AIza*` 随机令牌脱敏后残留尾部 `-` 的边界缺陷。
- **Tier 2 真公网驻留探活抗 DNS 传播抖动**：`verify/dual_coord_bidir_harness.py::run_live_public_tier2()` 改用 `probe_public_health()`（含真实 X.509+SNI 的 DoH 回退），修复全新 `trycloudflare.com` 随机域在启动前几秒因本地 ISP DNS 缓存延迟导致的误报 `URLError`。

## [1.0.3] - 2026-12-21

### Fixed（多穿透程序共存零踩踏加固 · 正式律 `F9` + 双向探针 `P14`）
- **默认主权自足（防外家 `:18765` 静默劫持）**：`CoreRuntime.station_mode` 默认改为 `builtin`（自有随机回环端口 + 自有 `bpc_*` 密钥），彻底免疫同机残留或并行的外部桥接程序静默劫持；挂载外部 `:18765` 改为显式切换 `external`。
- **Windows `413` TCP `RST` 优雅半关闭修复（由 `P08` 双向压测抓出）**：`core/framing.py::send_bytes_framed` 在 `force_close=True`（如 `413 Payload Too Large`）写完响应后执行 `shutdown(SHUT_WR)` 优雅半关闭并短时排空内核接收缓冲，杜绝 Windows 因内核存在未读请求体发 `RST` 冲掉客户端 `413` 响应。
- **Windows `SO_EXCLUSIVEADDRUSE` 端口防重叠劫持修复（由 `P14` 实测抓出）**：修复 Windows 下 `SO_REUSEADDR` (`allow_reuse_address=True`) 允许后启服务静默重叠绑定已监听端口导致无法触发冲突让位的系统级暗坑——`ControlPlaneServer`、`IsolatedProxyListener` 与 `BuiltinWindowsMcpServer` 在 Windows 上统一关闭 `allow_reuse_address` 并启用 `SO_EXCLUSIVEADDRUSE`，确保端口被他家占用时 100% 触发 `10048` 并干净顺延或闭拒。
- **控制面端口让位与身份验真**：`ControlPlaneServer` 遇 `:18095` 被其他穿透程序占用时自动顺延至空闲端口并写入 `runtime.json`；`install.ps1` / `open_panel.ps1` / 原生 `GeminiPCCore_Tray.exe` 全部改读 `runtime.json` 实际端口且强验 `role == "control_plane"`，绝不认错他家服务。
- **通道级零互踩**：`cloudflared` 强制 `--metrics 127.0.0.1:0` 防 `:20241` 冲突；`tailscale_funnel` 启动前只读检查 `funnel status --json`，遇 `:443` 已被他家占用自动退避至 `:8443/:10000`（三口皆占则闭拒绝不覆写）；`custom_domain` 开启 `strict_bind_port=True`（固定口被占硬拒不静默漂移）；`ngrok` 将 `ERR_NGROK_108` 明确标为共存会话冲突。
- **双向验证扩展**：新增 `P14` 多穿透共存竞态探针（同时在正向串行与解耦并行中实测上述 6 类共存冲突）并增补 `E2` 形式化规律 `F9`。

## [1.0.2] - 2026-12-21

### Added
- **反早停机制（`F8` 律 & `v2.0` 验证框架）**：将 [dual_coord_bidir_harness.py](./verify/dual_coord_bidir_harness.py) 升级为三态 $\mathcal{V}_5$（`T / SUSP / F`）+ 三阶终端预期账本（`T1 沙盒多轮并发 ⇄ 串行` · `T2 真公网 HTTPS 多点稳态驻留看门狗` · `T3 裸机无 Python 诚实挂起`），新增 `P13` 外部引擎 `ssh_backup` 密钥同步探针与安装脚本开发者路径泄漏门禁，彻底杜绝“低阶全绿/首绿即停”假绿早停。

### Fixed（由反早停真公网与分享性复查抓出的 3 项真实缺陷）
- **首屏密钥卡死根治**：修复本机残留旧外部引擎 `:18765` 时 `auto` 模式静默隐藏内置密钥按钮导致用户不知去哪找密钥的问题——内置模式下自动回环填入 `bpc_*` 密钥实现真正一键复制；外部模式下直接在输入框旁显式提供「⚡ 改用内置引擎（免找密钥）」按钮与当前引擎状态提示，空密钥点复制时拒绝静默复制损坏占位符并先完成剪贴板复制再异步同步内存 bearer。
- **外部引擎模式 `ssh_backup` 真实公网 `401` 修复**：`ui/app.js` 在用户填入访问密钥并复制提示词（或失焦确认）时自动通过 6 重回环 `POST /api/station/set-upstream-bearer` 同步到内存（零落盘）；`server.py::build_prompt()` 诚实暴露 `has_local_upstream_bearer` 与 `ssh_failover_armed` 字段。
- **安装脚本泄漏开发者/AstrBot 路径修复**：清理 `installer/install.ps1` 中残留的开发者硬编码私有启动器候选路径；Python 3.12 Embeddable 改为先解压至临时 staging 目录再原子切换并自动写入 `..\..\app` 至 `python*._pth`，修复中断重试报 `IOException`。

## [1.0.1] - 2026-12-21

### Added
- **双坐标系 4 阶段串行 ⇄ 解耦并行双向验证与反向传播套件**：新增 `verify/dual_coord_bidir_harness.py` 与自动化回归门禁 `tests/test_dual_coord_bidirectional.py`（覆盖本体论×熵增双坐标系一致性审计、正向 4 阶段完全串行管线 `主程序 → 生命周期检测 → 时序看门狗 → 虚拟用户`、解耦并发压测 `R1–R5` 及 `Serial ⇄ Parallel` 双向等价比对），结果自动汇入 `library/verification_report.json` 与 `library/library.json`。

### Fixed（由首轮基线双向测试反向传播抓出的真实缺陷）
- **消融升主密钥隔离修复（F5）**：`CoreRuntime.build_prompt()` 与 `build_gemini_agent_sandbox_prompt()` 统一按 `name == "ssh_backup"` 配对短期 `sshtok_*`，修复 `cloudflared` 消融后 `ssh_backup` 升为主入口时误传主密钥并报 `401` 的漏洞。
- **并发冷启动单实例与锁外探活修复**：为 `CoreRuntime` 拆离 `_state_lock` / `_persist_lock`，并将外部上游探测移出锁外且回环探活绕过系统代理，彻底消除 6 并发下漏拉双 `BuiltinWindowsMcpServer` 监听端口与队头阻塞超时。
- **通道快速重启旧读线程竞态与 Windows `WinError 32` 修复**：4 条子进程通道（`ssh_backup`/`cloudflared`/`ngrok`/`tailscale_funnel`）的 `_watch_output` 全部加上 `self._proc is not proc` 守卫并在 `stop()` 中 `join` 读线程；`core/config_redact.py::atomic_write_text` 增补 Windows `PermissionError` 短退避重试。
- **事件总线并发重号与 101 死锁修复**：`HandshakeBus` 改用锁内单调自增序号 `_route_event_seq` / `_audit_seq`，根治环形缓冲满后序号卡死及多线程 19 次重号。
- **`Rule of Two` 审批跨工具越权修复（F5）**：`RuleOfTwoGuard.check_action()` 强制校验 `rec.tool_name == tool_name`（拒绝拿 `Act` 批条执行 `Shell`），并新增线程安全 `set_mode()`。
- **主入口选举口径一致（F1）与 URL 并发去重（F2）**：`CoreRuntime.primary_verified_line()` 统一对齐 `F1 (S_upg↓)`；`ActiveReadinessProber` 加锁防同 URL 并发多次推进 `e_route`。
- **双坐标系文档反向传播同步**：同步更新 `E2_FORMAL_EQUATIONS.md`（补 `F7` 双向等价律与 `ENDPOINTS` 形式化）、`E3_PSEUDOCODE_NOTES.md`、`E4_PRODUCTION_CODE_MAP.md` 与 `STRATEGIES_AND_METRICS.md`。

## [1.0.0] - 2026-12-21

### Added
- **Q1 闭环（零依赖内置 Windows 原生操控引擎）**：新增 `station/builtin_win_control.py`（纯标准库 + Win32/PowerShell MCP Server，支持 `Info`/`Observe`/`FileRead`/`FileSearch`/`FileWrite`/`Shell`/`Act`）；支持 `auto/builtin/external` 模式，干净电脑无外部 `:18765` 时自动无缝接管并自动生成本地 `bpc_*` 密钥（控制台支持一键填入，绝不进安装包或 `/api/overview`）。
- **Q2 闭环（零预装运行时自动拉取）**：`installer/install.ps1` 缺失 Python 3.10+ 时自动零 UAC 拉取官方 Python 3.12 Embeddable 至 `%LOCALAPPDATA%\GeminiPCCore\runtime\python\`，缺失 `cloudflared` 时同步尝试拉取官方单文件至 `runtime\bin\`。
- **Q3 闭环（合规无感故障切换）**：提示词升级为 `ENDPOINTS=[{url, key}]` 每入口独立密钥配对表，`ssh_backup` 自动配对独立短期 `sshtok_*`（主密钥绝不触碰中继，实测 `Primary 530 → ssh_backup 200` 端到端闭环）。
- **Q4 闭环（原生轻量 C# 托盘）**：新增 `installer/GeminiPCCoreTray.cs` 由内置 `.NET csc.exe` 编译为 `GeminiPCCore_Tray.exe`，实测内存由 `76.1 MB` 降至 `23.3 MB`（`-69%`），保留变更才刷 IPC + `DestroyIcon`。

## [0.3.0] - 2026-12-21

### Added
- 新增 AST 零互导免费永久固定域通道 `ingress/line_tailscale_funnel.py`（`Tailscale Funnel *.ts.net`，Google 一键登录免费，冷启动 `5` + 升级 `6/6` = `11/12` 综合冠军，支持 `443/8443/10000` 端口与本地 Agent 代配引导）。
- 后端为全部 5 条通道注入实时六轴评分 `cold(直连/免费/免域) + upgrade(安全/速度/稳定)`，并严格按冷启动分 `6→5→4→3` 降序输出、在已验真通道中自动以最高升级质量作为主入口。

### Improved
- 按「极简 · 排斥堆砌功能」美学彻底重构前端（`ui/index.html` / `ui/app.js`）：首页仅保留「一键复制直连 Gemini」与「`6→5→4→3` 冷启动与升级阶梯（带安·速·稳三灯）」，单通道注册引导/配置/Agent 代配抽屉按需清爽滑出，默认隐藏长文本提示词与平时零噪音审批条。

## [0.2.1] - 2026-12-21

### Improved
- 低功耗与防泄漏优化：`ingress/readiness.py` 稳态公网探活由固定 `4s` 改为自适应退避（启动/恢复 `4s` → `READY_VERIFIED` 稳态 `30s`，降低 87% 无谓 TLS 握手与写盘）；`run_core.py` 启动自动清扫残留 `.*.tmp` 文件。
- 托盘与前端零空转优化：`installer/tray_icon.ps1` 仅在状态真正变化时刷新图标文字（零重复 `Shell_NotifyIconW` IPC）、间隔调至 `10s` 并补齐 Win32 `DestroyIcon` 原生句柄释放；`ui/app.js` 窗口隐藏时暂停轮询并加签名去重防 DOM 抖动。

## [0.2.0] - 2026-12-20

### Added
- 四层非互斥降级兜底穿透中心（控制台 2×2 全展开禁折叠）：新增 AST 零互导第 4 通道 `ingress/line_custom_domain.py`（自有反代固定本机转发端口 `:18096` + 可剥离边缘网关密钥 `cdtk_*` 管理），补齐 `ssh_backup` 一键 `ssh-keyscan` 公钥钉选与 `localhost.run -- --output json` 解析、`ngrok` 环境变量 `NGROK_AUTHTOKEN`/静态域名、`cloudflared` Quick/Named 双模式配置及 `data/state/` 升级保配。
- 新增 `ingress/guidance.py` 与默认展开的「自动化配置与注册引导工作台」：每张通道卡均提供环境自检、官网注册引导、表单配置与「一键复制给本地 Agent 帮忙配置的指令」，并新增右上角中英双语切换。
- 新增 `/api/ingress/fallback-start` 级联并发拉起引擎（重装默认自动拉起 `cloudflared` 主入口 + `ssh_backup` 热备兜底），提示词升级为内置 `BASE_URLS` 故障自动切换脚本。

### Fixed
- 修复多通道并发探活时全局单调纪元 `e_route` 推进导致先启通道误报 `stale_route_epoch` 的竞态（改为 `actual < expected` 单调防过期校验）。
- 修复 `localhost.run` 带 `-N` 抑制分配域名输出及 `*.app.lhr.life` 二级子域正则未命中问题。

## [0.1.0] - 2026-12-20

### Added
- 按 `ADR-003` 三支柱形式化定稿新建独立零依赖原型槽（$\mathcal{P}_1$ 公网穿透 · $\mathcal{P}_2$ 握手契约总线 · $\mathcal{P}_3$ Gemini Agent 电脑控制工位适配器）。
- 补齐实体桌面软件交付（`C1–C6`）：7 帧 HiDPI 图标、单实例锁、独立系统托盘、`explorer.exe` `FindWindowSW(SWC_DESKTOP)` 跨进程脱离启动与零密钥单文件安装包（`GeminiPCCore_Setup.exe` / `.zip` / `.ps1`）。
