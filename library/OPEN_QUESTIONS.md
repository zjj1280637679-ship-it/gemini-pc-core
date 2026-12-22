# 破盒质疑与开放问题（非单调演化区 · L2）

> **设计目的**：专门对照 [LIBRARY_PPT.md](./LIBRARY_PPT.md) 里的四大灵魂锚点，揪出形式验证看不见的「**套盒子式范畴错误**」与「**灵魂背离**」；被现实推翻或已在 `v1.0.0` 闭环的旧问题直接标 `Resolved / Superseded` 翻篇。

---

## 一、当前剩余开放问题（`v1.0.0` 之后待实测观察）

### Q1 · [异机裸机实测 · 影响 Slide 5] 无 Python 干净 Windows 实机走一遍外网自动拉取
- **现状**：`v1.0.0` 已在代码里补齐内置原生操控引擎 `station/builtin_win_control.py`、官方 Python 3.12 Embeddable 自动下载与官方 `cloudflared.exe` 自动下载；且本地模拟缺失上游全绿。但本机已有 Python，**尚未在另一台纯裸机（或 Windows Sandbox）实测外网下载 Python Embeddable 的真实耗时与代理兼容性**。
- **下一步**：若外网直连 `python.org` 在部分国内网络偏慢，可增加可选国内镜像或离线 Full 版安装包。

### Q2 · [长时会话体验 · 影响 Slide 2] 零账号快链重启换域名与 30 分钟 `sshtok_*` 过期提醒
- **现状**：`v1.0.0` 已实现 `ENDPOINTS` 每入口独立配对 `sshtok_*`（实测 `Primary 530 → ssh_backup 200` 无感切换且主密钥 0 暴露），但 `sshtok_*` 单调 TTL 上限为 30–60 分钟；长时间会话用户仍应被温柔引导升级到 **`Tailscale Funnel (5+6=11)`** 永久固定域。

---

## 二、已闭环或已被推翻翻篇的历史盒子（非单调修订记录）

- **`[Resolved in v1.0.0]` 旧缺口（干净电脑缺 `PC Bridge :18765` 不能操控）**：已落地零依赖原生 Windows 操控引擎 `station/builtin_win_control.py` + `auto/builtin/external` 切换 + 控制台一键填入内置 `bpc_*` 密钥。
- **`[Resolved in v1.0.0]` 旧缺口（`ssh_backup` 隔离令牌导致故障切换 401）**：已切换至 `Fork 3 → B2`（`ENDPOINTS` 每入口配对独立令牌），真实套接字验证 `Primary 530 → ssh_backup 200`。
- **`[Resolved in v1.0.0]` 旧缺口（PowerShell 托盘吃 `76.1 MB`）**：已编译原生 C# `GeminiPCCore_Tray.exe`，实测私有内存骤降至 **`23.3 MB`（-69%）**。
- **`[Resolved in v1.0.0]` 旧缺口（无预装 Python / `cloudflared` 安装即报错退出）**：`install.ps1` 已补齐零 UAC 自动拉取官方 Python 3.12 Embeddable 与 `cloudflared.exe`。
- **`[Superseded]` 旧盒 5（`v0.2.1` 首页常驻全套表单工作台）**：已于 `v0.3.0` 重构为极简首页 + 单通道抽屉。
- **`[Superseded]` 旧盒 4（AI 脑补的“保存×补偿/运维恐惧”灵魂叙事）**：已由作者纠偏为「不能用 Gemini 操作电脑 / 攻击 / 极简 / 收费孤岛·不合规·分享焦虑」。
- **`[Superseded]` 旧盒 1–3**：源码充软件、进程内 `ShellExecute` 脱离失败、前端吞错均已翻篇根治。
