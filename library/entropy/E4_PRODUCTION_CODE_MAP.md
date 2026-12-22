# E4 · 正式程序地图（高熵 × 具象 · `v1.2.2`）

> **定位**：最底层的真实可执行世界——所有 AST 符号锚点均由 `library/distill_index.py` 自动验真（`0` 断链），且全部 28 个运行/界面/安装载体文件严格按闭世界模块注册表 `library/MODULE_REGISTRY.json`（`M01–M20`）与受控伪代码段落（`PS01–PS05 v1.2.2`）一一映射，供大模型按需精准懒加载，绝不一次性灌爆上下文。

---

## 一、三支柱核心源码与精确 AST 锚点（`M01–M18` · 含治理与双向验证套件）

### 1. 内核层（`core/` · 零第三方依赖）
- **`M01` (`PS01`)** `core/decision_kernel.py::EpochVector` · `core/decision_kernel.py::HysteresisProberState` · `core/decision_kernel.py::MonotonicWindow` — 五值决策核 $\mathcal{V}_5$、二维单调纪元 `(e_route, e_hs)` 与施密特迟滞防抖（零未授权启发式拦截）
- **`M02` (`PS02`)** `core/framing.py::check_loopback_zero_trust` · `core/framing.py::read_bounded_body` · `core/framing.py::send_json_framed` · `core/framing.py::SseCounter` — 六重回环防 DNS Rebinding、4 MiB 闭拒排空与 SSE 成对计数
- **`M03` (`PS02`)** `core/config_redact.py::atomic_write_text` · `core/config_redact.py::redact_object` · `core/config_redact.py::scan_text_for_secrets` — 原子落盘与按值模式脱敏（含 `gpc_`/`sshtok_`/`cdtk_`）

### 2. 公网穿透层（`ingress/` · 5 条物理零互导高纯单质）
- **`M04` (`PS02`, `PS04`)** `ingress/proxy_listener.py::IsolatedProxyListener` · `ingress/proxy_listener.py::LineTrustProfile` — 每线独立回环代理监听、公网管理前缀 100% `403`、边缘头剥离、中继 `sshtok_*` 隔离、GZip 绕过、纯透传 MCP、单通道同级带内续租头（`X-Core-Route-Epoch` / `X-Core-Line-Renew`）与真实送达计数追踪（`delivered_line_epoch` / `deliveries_count`）
- **`M05` (`PS01`)** `ingress/readiness.py::ActiveReadinessProber` · `ingress/readiness.py::probe_public_health` — 外部公网 HTTPS/DoH 实探、单调纪元 `<` 防误杀与 `4s → 30s` 稳态退避
- **`M06` (`PS01`)** `ingress/line_cloudflared.py::CloudflaredLine` — 冷启动 6 分 Quick / 4 分 Named 固定域（`TUNNEL_TOKEN` 环境变量注入、`--metrics 127.0.0.1:0` 与运动态自愈）
- **`M07` (`PS01`, `PS04`)** `ingress/line_ssh_backup.py::SshBackupLine` · `ingress/line_ssh_backup.py::SshBackupLineConfig` — 冷启动 6 分纯银 Windows 内置 OpenSSH：帕累托多源前沿（默认 `auto` 异源双槽 `a.pinggy.io:443` 60m ⇄ `localhost.run:22` CloudEvents v1.0）、Anti-Gresham 稳定性排位与非打断热备、按源寿命分级主动轮换（`2700s`/`600s`）、非覆盖 KEX 零转发钉钥、单源封口自动降级、每槽短期 `sshtok_*` 宽限窗与重名拒收
- **`M08` (`PS01`)** `ingress/line_tailscale_funnel.py::TailscaleFunnelLine` — 升级 11/12 冠军（Google SSO 永久免费 `*.ts.net`，`443/8443/10000` 只读共存避让）
- **`M09` (`PS01`)** `ingress/line_ngrok.py::NgrokLine` — 5 分免费备选（`NGROK_AUTHTOKEN` 环境变量注入 + 静态域）
- **`M10` (`PS01`)** `ingress/line_custom_domain.py::CustomDomainLine` — 3 分终极主权自定义域名（固定回环端口 `18096` + `cdtk_*` 网关密钥管理）
- **`M11` (`PS01`)** `ingress/guidance.py::compute_line_scores` · `ingress/guidance.py::rank_lines_for_world` · `ingress/guidance.py::build_line_guidance` — 实时固有六轴 + `F10` 多重反事实世界（`W0–W6`）有效排序、官网注册引导与「复制给本地 Agent 代配指令」

### 3. 握手总线、工位适配、控制面与极简前端
- **`M12` (`PS02`)** `handshake/bus.py::HandshakeBus` — 实体注册、能力指纹 `capabilities_sha256` 防 Rug Pull、单调自增有界事件/审计缓冲
- **`M13` (`PS03`)** `station/builtin_win_control.py::BuiltinWindowsMcpServer` · `station/builtin_win_control.py::execute_builtin_tool` — 零第三方依赖内置 Windows 原生操控 MCP 引擎（`Info`/`Observe`/`FileRead`/`FileSearch`/`FileWrite`/`Shell`/`Act`，默认主权自足）
- **`M14` (`PS04`)** `station/gemini_pc_adapter.py::GeminiPcStationAdapter` · `station/gemini_pc_adapter.py::build_gemini_agent_sandbox_prompt` — 本地 MCP 上游实探注册与云端沙盒 `ENDPOINTS` 每入口独立密钥无感故障切换提示词生成（含 `is_edge_waf_403` 降级、零自定义 `User-Agent`、`X-Core-Line-Renew` 单调同线合并与良币晋升 + `60s` 温和回迁主入口）
- **`M15` (`PS01`, `PS02`)** `server.py::CoreRuntime` · `server.py::ControlPlaneServer` — 5 线动态加载、`6→5→4→3` 排序与高升级分自动夺主、多槽入口与 `endpoints_signature` / `latest_inband_delivered` 诚实配比、同级续租回调挂载及回环 HTTP 控制面（含 `POST /api/ingress/disconnect-all` 物理断连）
- **`M16` (`PS01`)** `run_core.py` — 跨进程单实例锁 `core.lock`、`runtime.json` 原子写入、残留 `.tmp` 清扫与默认 `--start-line none` 载体/运动分离
- **`M17` / `M18` (`PS03`)** `ui/index.html` · `ui/app.js` — 严格三步极简暖纸界面（安装 → 连接/断开 → 复制提示词 + 强语气作废/真实传输/当前入口复制计数 + 琥珀轮廓 `partial_ready` 防抢跑）+ 单通道引导抽屉 + 隐藏页零轮询 + 中英双语切换

### 4. 双坐标系治理索引与双向验证套件（`PS05`）
- `library/distill_index.py::build_library` · `library/distill_index.py::audit_module_registry` · `library/distill_index.py::audit_pseudocode_governance` · `library/distill_index.py::audit_public_markdown_links` · `library/distill_index.py::audit_public_path_leaks` — 闭世界模块注册表 `M01–M20` 双射与规范化禁用词扫描、`E3` 伪代码版本/台账/交叉集合治理、AST 0 断链与零路径泄漏门禁
- `library/__main__.py::main` · `verify/__main__.py::main` — 一等公民 CLI（`python -m library` / `python -m verify`）
- `verify/dual_coord_bidir_harness.py::audit_dual_coordinates` · `verify/dual_coord_bidir_harness.py::run_forward_serial_pipeline` · `verify/dual_coord_bidir_harness.py::run_decoupled_parallel_runtime` · `verify/dual_coord_bidir_harness.py::run_live_public_tier2` · `verify/dual_coord_bidir_harness.py::build_terminal_expectation_ledger` · `verify/dual_coord_bidir_harness.py::run_bidirectional_verification` — 双坐标系 4 阶段正向串行 ⇄ 多轮解耦并行 + 真公网稳态驻留 + `F8` $\mathcal{V}_5$ 反早停终端预期账本

---

## 二、实体桌面软件交付载体（`M19–M20` · `PS03` · C1–C6）

- **7 帧高清图标生成器**：`assets/gen_icons.py` → 产出 16–256px 7 帧 `.ico` / `.png` / `.svg`
- **`M19` (`PS03`) 零黑框安装与生命周期脚本套件**：`Start_GeminiPCCore.vbs` · `installer/install.ps1`（`FindWindowSW(SWC_DESKTOP)` 真脱离 + 缺 Python/`cloudflared` 自动零 UAC 拉取 + `HKCU\...\Uninstall\GeminiPCCore`）· `installer/open_panel.ps1` · `installer/stop_core.ps1` · `installer/uninstall.ps1` · `installer/Install_GeminiPCCore.vbs` · `installer/Uninstall_GeminiPCCore.vbs`
- **`M20` (`PS03`) 零密钥单文件编译器与原生托盘**：`build_installer.ps1`（白名单审计 `FORBIDDEN_COUNT=0`，`.NET csc.exe` 编译 `GeminiPCCore_Tray.exe` 与 `dist\GeminiPCCore_Setup.exe`，可选 `-CopySetupToDesktop` 同步至用户桌面 `%USERPROFILE%\Desktop\GeminiPCCore_Setup.exe`）· `installer/GeminiPCCoreTray.cs`（编译为原生 `GeminiPCCore_Tray.exe`，实测约 `23.3 MB` 空闲内存、变更才刷 IPC + `10s` + `DestroyIcon`）· `installer/tray_icon.ps1`
- **本机实装落位**：`%LOCALAPPDATA%\GeminiPCCore\app` + `data`（桌面快捷方式 `%USERPROFILE%\Desktop\Gemini PC Core.lnk`，经 `[Environment]::GetFolderPath('Desktop')` 定位）

---

## 三、一键可复现客观机检命令（示波器入口）

```powershell
# 1. 刷新双坐标系图书馆 + M01-M20 闭世界注册表 + E3 伪代码治理 + AST/链接/路径零泄漏门禁
python -m library

# 2. 双坐标系正向串行 ⇄ 多轮解耦并行 + Tier 2 真公网稳态驻留反早停测试
python -m verify --include-live --race-rounds 3 --dwell-samples 3

# 3. 全量自动化回归单测（纯银双槽蛙跳、带内续租、纯透传 MCP、AST 零互导）
python -m unittest discover -s tests -p "test_*.py"

# 4. 前端语法零错检查
node --check ui/app.js

# 5. 零密钥单文件安装包编译与校验（FORBIDDEN_COUNT 必须为 0）
powershell -NoProfile -ExecutionPolicy Bypass -File build_installer.ps1 -CopySetupToDesktop
```
