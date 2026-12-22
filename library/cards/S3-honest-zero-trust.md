# Slide 3 护栏卡 · 诚实探活、纯传输层零信任与物理断连主权

> 返回中心：[LIBRARY_PPT.md](../LIBRARY_PPT.md) · 所属支柱：`P1 + P3 跨切安全`

- **预期效果（主观×抽象）**：系统绝不虚报就绪（彻底消灭假绿灯/假红灯），公网暴露面只开放已注册业务路径；未获人类点击绝不擅自开公网，已连状态随时可一键物理断开；网关保持纯粹透明透传，不私自长出未经授权的启发式“无证警察”拦截层，且稳态运行几乎 0 CPU 空转。
- **依赖条件（客观×具象）**：国内 ISP DNS 对新 `trycloudflare.com` 存在 15–30s 传播延迟；浏览器页面可能发 DNS Rebinding 攻击访问 `127.0.0.1`；SSE 流式响应遇 GZip 缓冲会卡死；HTTP/1.1 Keep-Alive 若提前回复未排空 body 会引发帧错位。
- **当前分支策略（主观×具象 · 可推翻）**：探活采用系统 DNS + 公共 DoH 全 X.509/SNI 验真 + 单调防过期纪元（`actual < expected` 拒）+ 稳态 `4s → 30s` 退避；控制面六重 `R_loopback` 守卫；载体与运动正交分离（默认 `--start-line none` 静态待命，`POST /api/ingress/disconnect-all` 物理断连）；`untrusted_relay` 强签发每槽短期隔离 `sshtok_*` 且 `X-Core-Line-Renew` 仅推送本线同信任级令牌（主密钥零经中继、旧令牌宽限窗后硬撤销）；高纯单质零互导（`F6`）+ 闭世界编号模块注册表（`library/MODULE_REGISTRY.json`，`M01–M20`）与禁用漂移词门禁防止无证代码滋生。
- **测谎机器指标（客观×抽象）**：公网 `/admin`·`/_handshake/apps`·`/api/overview`·`/status` 100% 返回 `403`；伪造 `Host`/`Origin`/`X-Forwarded-For` 100% `403`；超限 body `>= max` 返 `413` + `Connection: close`；多通道并发探活不触发 `stale_route_epoch` 误杀；`disconnect-all` `<1000ms` 物理清零公网通道；`X-Core-Line-Renew` 违规夹带主密钥 100% 拒发；`MODULE_REGISTRY.json` 闭世界双射 0 漂移且禁用词命中 `== 0`；稳态后台实测 `0% CPU`。
- **熵度下钻锚点**：
  - 低熵具象（契约）：`core/decision_kernel.py`（五值 $\mathcal{V}_5$ / `EpochVector` / `HysteresisProberState`）· `library/MODULE_REGISTRY.json`（`F12` 闭世界注册表）
  - 高熵抽象（轨迹）：`docs/METHODOLOGY.md`（双坐标系、双向验证与 `F12` 防漂移治理方法论）
  - 高熵具象（源码）：`ingress/readiness.py::ActiveReadinessProber`, `ingress/proxy_listener.py::IsolatedProxyListener`, `core/framing.py::check_loopback_zero_trust`, `core/config_redact.py::redact_object`
