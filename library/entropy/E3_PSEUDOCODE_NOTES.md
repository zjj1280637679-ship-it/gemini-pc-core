# E3 · 架构伪代码与演进治理（高熵 × 抽象）

> **定位**：保留语言无关的算法骨架、工程权衡与真实踩过的血坑推理——作为源码与形式化规律之间的**先行治理契约**，让人类或大模型 3 分钟读懂“每个受控模块为何存在、哪些逻辑已被永久裁撤”。

> **防上下文压缩漂移铁律（Anti-Compaction-Drift Iron Law · `F12`）**：
> 1. **压缩后 / 跨会话接手必先原文双读**：每次上下文压缩、重启会话或新代理接手前，必须**先原文通读** `library/LIBRARY_PPT.md` 与本文件 `library/entropy/E3_PSEUDOCODE_NOTES.md`，严禁凭压缩摘要猜测架构边界或擅自长出未授权拦截模块。
> 2. **伪代码增删改必溯源、必升版、必留理**：增、删、改任何伪代码段落 `PSxx` 前，必须先读 `library/LIBRARY_PPT.md` 标注 `S1–S5` 预期溯源，递进该段落元数据中的 `version: vX.Y.Z`，并在文末「伪代码段落演进与修改理由台账」留下带版本号与修改理由的显式记录（由 `library/distill_index.py::audit_pseudocode_governance` 机检强制把关）。

---

### PS01 · 载体/运动分离、纯银帕累托防劣币双槽重叠与多通道单调探活

- `version`: `v1.9.2`
- `outcomes`: `S2, S3, S4, S5`
- `modules`: `M01, M05, M06, M07, M08, M09, M10, M11, M15, M16, M24, M25`

```text
ALGORITHM CarrierMotionBootPureSilverDualSlotAndProbe():
  // 1. 静态载体启动（默认 --start-line none，零未经授权公网暴露）
  acquire_single_instance_lock(data_dir + "/core.lock", verify_pid_is_run_core=True)  // 校验存活 PID 确为本程序防复用误判
  cleanup_stale_tmp_files(data_dir + "/state")
  bound_port = start_loopback_control_plane(port_or_next_free)  // 写入 runtime.json (role="control_plane") 并回写 bound_port 至 core.lock
  ensure_station_registered(default="builtin")            // 绝不被外部 :18765 静默劫持

  // 2. 仅当人类显式点击「连接」发起运动（POST /api/ingress/connect）：
  //    - 已注册稳定通道（custom_domain / cloudflared Named / tailscale_funnel 已登录 / ngrok 显式配置）由用户注册即已完成路由 -> 单线直连，严禁叠加多余路由或 12s 收集窗！
  //    - 仅当无任何已注册通道时，走免注册免费路径（cloudflared Quick + ssh_backup 自动兜底 + 12s 优雅扫描收集窗）
  ON human_click_connect():
    reg = detect_registered_direct_line()                  // custom_domain > cloudflared(named) > tailscale_funnel > devtunnel > zrok > ngrok(explicit)
    if reg is not None:
      start_or_reprobe_single(reg)                         // 单线直连，settle_until = 0，绝不顺带拉起 cloudflared Quick 或 ssh_backup
      return direct_registered(reg)
    open_graceful_settling_window(settle_window_s=12.0s, wave_lines=started_lines)  // 仅免注册路径需要收集与兜底
    spawn background:
      start(cloudflared, metrics="127.0.0.1:0")           // 免注册主通道 (Quick)
      if not known_hosts_pinned_any_pareto(ssh_backup):
        pin_pure_silver_pareto_sources(ssh_backup)        // 逐源独立钉选 a.pinggy.io:443 + localhost.run:22（单源失败不阻断）
      start_pure_silver_dual_slot(ssh_backup)             // 免注册 OpenSSH 备选（默认 auto：slot_0=a.pinggy.io:443，slot_1=localhost.run:22）

  // 2a. 纯银帕累托多源逐源独立钉钥（解决 Windows OpenSSH 9.5 ssh-keyscan KEX 限制，转发隧道 100% StrictHostKeyChecking=yes）
  ALGORITHM PinPureSilverParetoSources(target_provider="auto"):
    sources = ["a.pinggy.io", "localhost.run"] if target_provider == "auto" else [target_provider]
    for src in sources:
      keys = run_ssh_keyscan(src.host, src.port, types=[ed25519, ecdsa, rsa])
      if keys is empty:
        // 回退：仅零端口转发（严禁 -R/-L/-D）单次 ssh -T -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=<tmp> 采集公钥
        keys = extract_host_keys_via_zero_forward_ssh(src.host, src.port, tmp_known_hosts)
      if keys non-empty: merge_into_managed_known_hosts(src, keys)
    assert at_least_one_source_pinned(sources)

  // 2b. 纯银单质双槽异步重叠 + 防劣币稳定性排序 + 非打断热备 + 分级 TTL 主动轮换（M07 自闭环提纯 · F13）
  ALGORITHM PureSilverDualSlot(provider="auto", slot_count=2, stagger_s=2.0, proactive_rotate_s=None, overlap_grace_s=45.0):
    // PROVIDER_STABILITY_RANK = {"a.pinggy.io": 2 (60m), "localhost.run": 1 (9s-15m)}
    // PROVIDER_DEFAULT_ROTATE_S = {"a.pinggy.io": 3000.0 (50m, 对冲 60m 硬上限), "localhost.run": 0.0 (纯 CloudEvents/断线事件驱动，绝不定时自杀)}
    // PROVIDER_EXPECTED_LIFETIME_S = {"a.pinggy.io": 3600.0, "localhost.run": None}
    // provider=="auto": slot_0 主选 a.pinggy.io:443 (良币长稳), slot_1 主选 localhost.run:22 (热备)
    // provider=="a.pinggy.io"|"localhost.run": 严守用户手动单源指定（保留消极自由与同源粘滞碰撞防护）
    assign_slot_provider_plan(slot_0, primary="a.pinggy.io", fallback="localhost.run")   // auto 模式
    assign_slot_provider_plan(slot_1, primary="localhost.run", fallback="a.pinggy.io")   // auto 模式

    start_slot(slot_0)                                    // 首槽立即拉起争取冷启动秒连
    if same_provider(slot_0, slot_1):
      wait_until(slot0_registered_or_timeout)             // 同源时先等 slot_0 注册完避开同 IP 粘滞分配窗
    schedule_after(stagger_s=2.0s): start_slot(slot_1)    // 异源天然零碰撞，错峰拉起次槽实现 443/22 双端口热备

    ON slot_connect_consecutive_failure(slot_k):
      if provider == "auto" and has_pinned_fallback(slot_k):
        switch_slot_provider(slot_k, slot_k.fallback)     // 单源封口/异常时自动路由降级至帕累托另一存活源

    ON stdout_line(slot_k, raw_line):
      evt = parse_cloudevent_or_provider_url(slot_k.provider, raw_line)   // 支持 CloudEvents v1.0 与 pinggy (*.run.pinggy-free.link / *.free.pinggy.net / *.pinggy.link)
      if evt.type == "run.localhost.tunnel.notice":
        record_notice(slot_k, evt.message)
      elif evt.type == "run.localhost.tunnel.removed":
        prev_primary_url = select_primary_by_stability_rank()
        mark_slot_url_removed(slot_k, evt.url)            // 立即摘除失效旧域（不等待进程退出！）
        retire_slot_token_with_grace(slot_k, overlap_grace_s)
        bump_line_epoch()                                 // 通知 M04 带内续租与 M15 指纹刷新
        // 非打断热备：仅当主暴露地址真正变化时才通知 prober 重探，热备换域绝不打断已绿长稳主槽！
        new_primary_url = select_primary_by_stability_rank()
        if new_primary_url and new_primary_url != prev_primary_url:
          notify_on_url_discovered(new_primary_url)
      elif evt.type == "run.localhost.tunnel.registered" or evt.url_discovered:
        if evt.url in sibling_active_urls(slot_k):        // 撞上同 IP 粘滞重名域：拒收、不计双槽，有限退避重拉（<=3次）
          reject_duplicate_collision(slot_k, max_retries=3)
          continue
        prev_primary_url = select_primary_by_stability_rank()
        new_tok = issue_ephemeral_sshtok(slot_k, ttl_s)   // 新域配新短期 sshtok_*，旧令牌进宽限窗
        set_slot_active(slot_k, url=evt.url, token=new_tok)
        if slot_k == slot_0: signal(slot0_registered)
        bump_line_epoch()                                 // active_endpoints() 按稳定性降序排位 + 唯一 URL 去重
        new_primary_url = select_primary_by_stability_rank()
        if new_primary_url and new_primary_url != prev_primary_url:
          notify_on_url_discovered(new_primary_url)       // 热备槽换域不触发主槽重探（Anti-Gresham）

    LOOP proactive_rotator (while motion_active):
      // 按源寿命分级主动轮换（proactive_rotate_s=None 时：pinggy=3000s, lhr=0.0 事件驱动；>0 尊重覆写，0.0 禁用）
      // 仅当全部槽位为同构单源（same_provider_all）时对首槽乘 /2 错峰；异构双槽（Pinggy + localhost.run）首轮享满完整 50m 零误砍！
      same_provider_all = (len({s.active_provider for s in slots}) == 1)
      for slot_k in [slot_0, slot_1]:
        // 软续签（针对纯事件驱动槽如 localhost.run 或单槽）：提前量 lead_s = min(slot_ttl * 0.25, 300.0s)（5 分钟），
        // 旧令牌宽限期取 max(overlap_grace_s, remaining_s)（旧令牌绝不早死，保满原始 1800s 寿命 + 5 分钟无感交接窗！）
        // status() 顶层暴露 primary_slot_token_fp (token_hash[:8] 非密钥短指纹)，供 M15 在 primary_line=="ssh_backup" 时纳入 primary_signature 防空闲假绿灯
        maybe_soft_refresh_slot_token(slot_k, lead_s=min(slot_ttl * 0.25, 300.0), min_grace_s=remaining_s(slot_k))
        rot_s = resolve_slot_rotate_s(slot_k.active_provider, proactive_rotate_s)
        if rot_s <= 0: continue
        due_age = (rot_s * (idx + 1) / slot_count) if (slot_count > 1 and same_provider_all and slot_k.proactive_rotations == 0) else rot_s
        if age(slot_k) >= due_age and other_slot_healthy(slot_k):
          retire_slot_token_with_grace(slot_k, overlap_grace_s)
          respawn_slot(slot_k)                            // 另一槽在线护航时主动换新，并实时暴露 uptime_s / remaining_s / hard_remaining_s / next_rotate_in_s

  // 3. 每条通道独立探活线程 + 运动态掉线自愈
  LOOP per channel c:
    wait_or_wake(timeout = 30s if state in {READY, STOPPED} else 4s)
    if motion_active(c) and unexpected_exit(c):
      clear_stale_url(c)
      backoff_reconnect(c, schedule=[3s, 6s, 12s, 30s])   // ssh_backup 重连时同步轮换 sshtok_*
      continue
    url = c.public_url()
    if not running(c) or url is None: continue

    // 真实外部 HTTPS 探测：系统 DNS 遇 Errno 11001 时走公共 DoH + 完整 X.509+SNI 直连边缘 IP
    // 仅当 host 精确匹配 (.pinggy-free.link / .free.pinggy.net / .pinggy.link) 时附带 X-Pinggy-No-Screen: true（绝不碰 User-Agent）
    probe_headers = {"X-Pinggy-No-Screen": "true"} if is_pinggy_host(url.host) else {}
    resp = https_get_public(url + "/health", headers=probe_headers, fallback_doh=[google, cloudflare])
    ok = (resp.status == 200
          and resp.plane == c.name
          and resp.route_epoch >= c.expected_route_epoch)   // ← 必须 >= 而非 ==，防兄弟通道误杀
    update_hysteresis(c, ok)

  // 4. 反事实排序（W0-W6）、全高信任线路挂接向下热备续租与主入口单源夺主（F1 + F10 + 信任格单向向下）
  // M15 为全部高信任线路挂接动态 ssh_backup 向下续租 renew_payload_getter，跨线聚合 inband_delivered_line_epoch 与 deliveries_count，
  // 并在 build_prompt() 注入初始 LINE_EPOCHS["ssh_backup"] 与显式 tls_tier（self(3) > provider_edge(2) > untrusted_relay(1)）
  rank_lines_for_world(W)                                 // Feasibility_V5 -> S_cold_eff -> S_upg
  primary = argmax(c in READY_VERIFIED, S_upg(c))         // overview() 与 primary_verified_line() 同源
```

- **血坑笔记 ①（多通道并发纪元误杀）**：最初探活写的是 `resp.route_epoch == c.expected_route_epoch`。双通道并发时兄弟通道推高全局 `e_route` 会导致先启通道被永久误杀为 `stale_route_epoch`；改为单调防过期 `<`（合法条件 `>=`）才根治。
- **血坑笔记 ②（`localhost.run` 静默、9.1s 保进程换域与同 IP 粘滞分配窗实测）**：`localhost.run` 必须去 `-N`、保 `stdin=PIPE`、加 `-- --output json`；实测发现两项底层物理事实：(a) 其输出 CloudEvents v1.0 事件流，免费层繁忙时可在**注册仅 ~9.1 秒后发送 `run.localhost.tunnel.removed`（旧域立即 `502`）并在 `~63ms` 后于同一存活进程内发送 `registered` 换新域**；(b) 若在 `slot_0` 完成 `registered`（~`3.7s`）前就起 `slot_1`（如仅隔 `2s`），会撞进 `localhost.run` **同 IP 粘滞分配窗**导致双槽分到完全相同的子域名——必须**先等 `slot_0` 注册拿到首个域名后再延 `stagger_s=2.0s` 拉起 `slot_1`**，并叠加**重名碰撞拒收（有限退避 `<=3` 次）+ 唯一 URL 去重计数**彻底杜绝假双槽，按 `F6` 反提前杂糅原则在 `M07` 内部自闭环提纯。所有子进程读线程仍须守卫槽位进程句柄匹配并在 `stop()` `join` 防止旧线程覆写新令牌。
- **血坑笔记 ③（高频探活空转、越权自启与 `a.pinggy.io:443` OpenSSH 9.5 `ssh-keyscan` KEX 陷阱）**：绿灯稳态退避到 `30s` 砍掉 87% 无谓 TLS 握手；安装后默认 `--start-line none`，绝不在用户点连接前私自暴露公网。真机实测 `a.pinggy.io:443`（3.5s 出址、固定 60m、原生 `/health` & `/mcp` `200 application/json`、后缀 `*.run.pinggy-free.link` / `*.free.pinggy.net`）时发现 Windows OpenSSH 9.5 的 `ssh-keyscan` 因不支持 `sntrup761x25519-sha512@openssh.com` 返回 0 公钥，而 `ssh.exe` 本体完全兼容——故 `pin_host_key()` 在 `ssh-keyscan` 为空时安全回退至**零端口转发** `ssh -T -o StrictHostKeyChecking=accept-new` 仅提取公钥并合并入 `ssh_known_hosts`，全部转发隧道仍 100% 保持 `StrictHostKeyChecking=yes`；默认 `provider="auto"` 将 `a.pinggy.io:443` 与 `localhost.run:22` 编成异源帕累托双槽，同时根治 22 端口封锁与同 IP 重名碰撞。

---

### PS02 · 纯透传公网代理、Keep-Alive 4 MiB 帧安全、真实送达带内续租与物理断连

- `version`: `v1.9.2`
- `outcomes`: `S2, S3, S4, S5`
- `modules`: `M02, M03, M04, M12, M15, M21, M22`

```text
ALGORITHM HandlePublicRequestInBandRenewAndCutoff(conn, req):
  // 1. 传输层零信任硬边界（绝不放行管理面或 URL 查询参数密钥）
  if has_query_token(req.path):           return drain_and_reply(400)
  if matches_admin_prefix(req.path):      return drain_and_reply(403)
  if req == GET "/health":                return drain_and_reply(200, plane_health)
  if not registered_ready(station):       return drain_and_reply(503)
  if not route_in_allowlist(req.path):    return drain_and_reply(404)

  // 2. 可选边缘网关头鉴权（自定义域名 cdtk_*）：验签后剥离，不透传给上游
  if edge_verifier exists and not oauth_discovery(req.path):
    if not edge_verifier(req.headers):    return drain_and_reply(401)
    strip_header(edge_header_name)

  // 3. 中继分级鉴权（untrusted_relay 强制隔离短期 sshtok_*，支持活跃槽位 + 有界宽限窗验真）
  if profile.tls_tier == "untrusted_relay":
    require valid(active_or_grace_slot_sshtok OR scoped_bus_token)
    forward_bearer = local_upstream_bearer                // 外部主密钥永不经中继
  else:
    forward_bearer = swap_if_gpc_else_passthrough(req.bearer)

  // 3b. 已鉴权纯头两阶段引导（v1.5.5 · POST /mcp + X-Core-Bootstrap: client_sdk | skill_doc）：
  // 复用第 6 步严格鉴权门禁；client_sdk 返回 200 text/x-python (station/gpc_client.py)，skill_doc 按 X-Core-Lang/Accept-Language 返回零密钥 200 text/markdown，均附 Cache-Control: no-store、X-Content-Type-Options: nosniff、X-Core-Client-SHA256（转发上游前剥离 x-core-bootstrap）；
  // 若 expected_ub 非空且比对失配，仅当 allow_upstream_bootstrap_fallback_getter() 为 True (external 模式) 才回退 boot_auth 上游验真，builtin 模式直接本地 401 截断
  // 4. 按路径区间划界闭拒（原语 3）：/mcp 与常规路径严格 4 MiB 闭拒 413；仅 PUT /files/upload/* 独立划区放宽至 10 MiB
  effective_max_body = 10MiB if (req.method == "PUT" and req.path.startswith("/files/upload/") and self.max_body == 4MiB) else self.max_body
  body = read_bounded(req, max=effective_max_body)
  if body_too_large:                      return reply_and_close(413)

  // 5. 纯透传上游（剥离内部协商头 X-Core-Line-Epoch 与 X-Core-Agent-Identity，零网关启发式拦截，强设 Accept-Encoding: identity 防 SSE 缓冲卡死）
  // 公网管理面硬拒 /api/agent-log (403)；连前 vs 发后异常区分：先 connect() 再置 sent_to_upstream=True；发后超时返 504 upstream_timeout、发后断连返 502 upstream_post_send_error、仅连前失败返 502 upstream_unreachable
  // 公网已鉴权请求在 resp.status < 400 或发后 504 超时时无条件解析受限 /mcp 包体（废除 16 KiB 解析悬崖），提取 15 工具含 Batch 展开/JSON-RPC 批数组或 Fail-Closed 未解析兜底，触发 on_agent_activity 零密钥回调（由 M15 规范化脱敏并持久化至 state/agent_access_log.json，绝不静默漏记）
  // M12 (handshake/bus.py) issue_token() 持锁超过 256 条时惰性清理过期 _tokens
  client_line_epoch = parse_nonneg_int_or_none(req.headers.pop("X-Core-Line-Epoch", None))
  upstream_resp = forward_to_upstream(req, body, forward_bearer, x_forwarded_host=public_host)

  // 5b. 零内存峰值流式文件转发（M02 stream_response_framed + M04）：
  // 对 /files/download*、/files/shared/* 或二进制/大响应绝不一次性 resp.read() 读爆内存，
  // 透传 Accept-Ranges / Content-Range / X-File-SHA256 / Content-Encoding，按 64 KiB 分块流式写出并 Connection: close
  if is_streaming_file_response(req.path, upstream_resp):
    return stream_response_framed(conn, upstream_resp, pass_headers=[Accept-Ranges, Content-Range, X-File-SHA256, Content-Encoding], chunk_size=64KiB)

  // 6. 单通道同信任级「变化点火」带内续租头注入 + 线上真实送达追踪（对称覆盖已鉴权 /mcp 与 /files/* 且排除 /files/shared/* 的 200/206 响应，零跨线污染 · F13）
  allow_inband_renew = (not is_unauth_discovery) and (req.path == "/mcp" or (req.path.startswith("/files/") and not req.path.startswith("/files/shared/")))
  if allow_inband_renew and upstream_resp.status in {200, 206} and renew_payload_getter exists:
    renew = renew_payload_getter()        // {"v":1, "line":self.name, "tls_tier":self.tls_tier, "line_epoch":E, "endpoints":[...]}
    if renew is not None:
      assert renew.line == profile.line_name and renew.tls_tier == profile.tls_tier
      if profile.tls_tier == "untrusted_relay":
        // 硬红线：绝不夹带主密钥或 rhk_*、绝不混入兄弟通道！M03 同步脱敏 rhk_*、renew_key/renew_hmac/renew_verify 与 line-renew / X-Core-Line-Renew（封死 Pitfall E）
        assert all(ep.key.startswith("sshtok_") and ep.key != local_upstream_bearer for ep in renew.endpoints)
      attach_header(upstream_resp, "X-Core-Route-Epoch", str(bus.epochs.e_route))
      if client_line_epoch is not None and client_line_epoch == renew.line_epoch:
        // 原语 7 精确等值变化点火（v1.5.3）：仅 client_line_epoch == renew.line_epoch 才跳过下发（高于真值绝不标 synced_without_body_epoch 假绿，而是下发权威头）
        record_inband_delivery(delivered_line_epoch=max(delivered_line_epoch, renew.line_epoch), deliveries_count=deliveries_count)
      else:
        attach_header(upstream_resp, "X-Core-Line-Renew", base64url_no_pad(json_compact(renew)))
        hmac_key = (renew_hmac_key_getter() if renew_hmac_key_getter else None) or local_upstream_bearer
        if hmac_key:
          attach_header(upstream_resp, "X-Core-Line-Renew-Sig", hmac_sha256_hex(hmac_key, "gpc-renew-v1:" + encoded))
        record_inband_delivery(delivered_line_epoch=max(delivered_line_epoch, renew.line_epoch), deliveries_count+=1, delivered_at_epoch=now)
  return upstream_resp

ALGORITHM PhysicalDisconnectAll():
  // 本地回环控制面（经六重防 DNS Rebinding 校验）接收 POST /api/ingress/disconnect-all：
  // 1) 关闭全部已运行公网通道进程（含纯银双槽）与自动重连/主动轮换守护；
  // 2) 物理关闭全部公网回环代理监听端口；
  // 3) 归零 running_count，系统回归静态 loopback_only 待命态。
```

- **血坑笔记 ④（Keep-Alive 双 401 错帧与原子写竞态）**：带 body 的 `POST /mcp` 在 `401` 拒绝前若未读空 `Content-Length`，同一 Keep-Alive 连接的下一请求会读崩；`drain_and_reply` 为铁律。Windows 下 `atomic_write_text` 须对 `PermissionError` 做短退避重试，且 `HandshakeBus` 须在锁内维护单调自增序号防并发重号。
- **血坑笔记 ⑤（拒绝网关内“无证警察”与带内续租零跨线污染）**：`v1.1.0` 彻底移除未经讨论滋生的启发式拦截，人类主权回归物理「一键连接 / 一键断开（`disconnect-all`）」；`v1.2.0` 的 `X-Core-Line-Renew` 严格限定**单通道同信任级自闭环**——`untrusted_relay` 仅可下发本通道活跃槽位的 `sshtok_*`，硬断言主密钥绝不进入响应头，既避免中继泄密，也遵循 `F6` 绝不跨线污染。

---

### PS03 · Windows 脱离桌面载体、内置原生 MCP 工位、强语气四态复制计数 UI 与原生托盘

- `version`: `v1.9.2`
- `outcomes`: `S1, S5`
- `modules`: `M13, M17, M18, M19, M20, M26, M27, M28, M29, M30, M31, M32, M33`

```text
ALGORITHM DetachedDesktopCarrierAnd3StepUX():
  // 1. 零密钥单文件构建（build_installer.ps1）
  stage_allowlisted_files_only()                          // 绝不包含 state/、logs/、密钥文件
  compile_native_winforms_tray("installer/GeminiPCCoreTray.cs")  // 约 23.3 MB 空闲内存
  assert secret_scan(stage) == 0                          // FORBIDDEN_COUNT == 0
  compile_single_exe_setup_via_csc(embedded_zip, sha256)

  // 2. 零黑框安装与脱离 IDE/终端 Job Object（v1.5.6 全链路双语同步 + 制品原子验活律）
  // 语言解析三级优先：显式 -Lang/--lang (auto|zh|en) -> ingress_prefs.json ui.lang -> Windows CultureInfo.CurrentUICulture；显式切换/进度窗右上角 EN/中文 切换原子回写 ui.lang（零额外向导点击）
  // Python 3.12.8 embed：校验官方 SPDX SBOM SHA-256 -> 解压 $stageDir 并补 python*._pth -> 实跑校验 >= 3.10.0 -> 事务替换 $pyDir（备份回滚 + finally 清理）
  // cloudflared：先以 Test-CloudflaredExecutable (>64 KiB 且 --version 退 0) 筛查现有候选；下载至唯一 .tmp.exe 验活通过后再 Move-Item 替换（M06 find_cloudflared_binary 同步带缓存验活）
  ensure_python_and_cloudflared_zero_uac(install_root)
  desktop_proxy = Shell.Application.Windows().FindWindowSW(0, 0, SWC_DESKTOP=8, out hwnd, NEEDDISPATCH=1)
  desktop_proxy.Document.Application.ShellExecute("wscript.exe", vbs_path, workdir, "open", SW_HIDE=0)
  // 新进程由 explorer.exe 在交互式 Session 1 孵化，安装器快速退出，关 IDE 常驻存活

  // 3. 内置零依赖 Windows MCP 工位（默认 builtin，8 工具零外挂自足）+ 跨隧道 X-Idempotency-Key 幂等去重缓存 + 零内存峰值 /files/*
  // 幂等去重缓存（BuiltinWindowsMcpServer）：仅对 POST /mcp tools/call 生效，键为 (sha256(auth)[:16], idem_key)，128 条 / 120s TTL，
  // 校验载荷指纹（同键异参硬拒 409 idempotency_key_payload_mismatch），在途同键经 threading.Event 互斥等待（超时返 409 idempotency_key_in_flight），已完成直接回放并附 X-Idempotency-Replayed: true。
  // Shell 超时通过 Windows Job Object 强杀整棵子进程树零孤儿残留；上传会话 _sessions 有界清理，动态使用 self.max_file_bytes / self.max_chunk_bytes（B-2 64 KiB 留白）；
  // HTTP handle_upload_chunk 与 MCP write_chunk_bytes 统一支持精确前序偏移（offset < prev_size 且 offset + len == prev_size）SHA-256 字节校验真幂等回放（一致返 200 idempotent_replay=True、不一致返 409 chunk_retry_mismatch）。
  // 用户主权边界（v1.4.0 明确决策）：
  //   - 取消 Act(launch_app) 应用白名单与用户文件/目录业务黑名单；M13 仅守 OS 物理稳定与自身 state/ 控制面完整性（真单句柄 os.open+fstat、st_nlink==1、禁软链/重解析点/ADS/UNC/保留设备名/protected_dirs）；
  //   - 改由实时 agent_presence 原生托盘小弹窗报告（WS_EX_NOACTIVATE|WS_EX_TOPMOST，含「知道了 / 断开公网 / 关闭程序」三键）+ 控制台顶栏 #agent-presence-badge 交付人类主权！
  // 3. 银/金双轨电脑控制工位（默认 builtin，14 工具零第三方 pip 自足 = 银路线内置兜底层 M26/M27/M28 + 金路线本地 agy CLI 委派 M29）：
  //    - 银路线无头基础：M26 (station/file_ops.py) 提供精确 FileEdit、多模式 FileSearch (files/text/symbols) 与 TxSnapshotStore 预写事务回滚 Rollback（写保护+路径防火墙全复核）；
  //      M27 (station/shell_ops.py) 统一共享 Job Object 进程树与 RingBuffer，支撑同步/异步 Shell + ShellTask + ShellTaskKill；
  //    - 银路线原生 GUI：M28 (station/desktop_ops.py) 提供单调 obs_epoch、多屏 DPI/资源/端口/进程诊断、无遮挡零 pip 纯标准库 PNG 截图、按需 .NET UIA 树、SendInput 键鼠/剪贴板与 <=15s 锁存看门狗（断连/退出自动释放）；
  //    - 组合批处理：Batch 单次往返最多 20 步，支持 continue_on_error 与文件事务 auto_rollback（禁嵌套）；
  //    - 金路线连接本地 Antigravity CLI：M29 (station/agy_cli.py) 通过 AgyDelegate (status/start/poll/list/cancel) 异步调用本地 agy -p --output-format stream-json，复用用户本机已安装的 Antigravity 插件与工具链，默认硬禁 --dangerously-skip-permissions（仅允许本机 M21 热调显式解锁）。
  //    - 网页控制双轨支柱（M30 共享纯标准库 RFC 6455 WebSocket 内核）：
  //      * 银路线直接 CDP（M31 station/browser_cdp.py）：隔离配置端口 9246 + 三层 SSRF 防护（禁危险协议/云元数据 IP/控制面端口/默认禁私网）+ 零权重 <untrusted_web_content> 信封 + 原生 JPEG 截图；
  //      * 金路线专属 MV3 扩展（M32 station/browser_ext_bridge.py + M33 browser_extension/）：回环防跨站 WS (默认 18098，冲突自动顺延)、独立本地配对令牌 bext_*（与主密钥正交隔离）、蓝色标签组授权、静默 DOM + 按需 CDP 双模式与人工 Pause 优先尊重；
  //      * 统一收口为第 15 工具 Browser (route="auto"|"extension"|"cdp")。
  serve_builtin_mcp(tools=[Info, Observe, FileRead, FileEdit, FileSearch, FileWrite, Rollback, Shell, ShellTask, ShellTaskKill, Act, Batch, FileTransfer, AgyDelegate, Browser], idempotency_cache=(128, 120s), files_api=True, protected_dirs=[state_dir + "/state", state_dir + "/tx_history"])

  // 4. 严格三步极简 UI + Windows 默认语言对齐与持久化切换 + 配比器第 ③ 步诚实感知（F13）+ 静音双语托盘
  // 默认语言：M15 通过 Windows 原生 kernel32.GetUserDefaultUILanguage()（Primary LANGID 0x04 -> "zh"，其余 -> "en"）判定系统默认语言，
  // 在 GET / 注入 core-default-lang / core-ui-lang / core-ui-lang-mode meta 与 Cache-Control: no-store，并在 /api/overview 暴露 ui_lang；
  // 页面右上角一键切换通过 6 重回环保护的 POST /api/ui/prefs 持久化 ui.lang ("auto"|"zh"|"en") 至 ingress_prefs.json，同步刷新 /api/prompt?lang=zh|en；
  // 原生托盘 M20 通过 CultureInfo.CurrentUICulture 对齐 Windows 显示语言并优先跟随 ingress_prefs.json 中的用户切换（严守 Tooltip <= 63 字符）。
  UI_STEPS = [
    Step1("静态安装就绪，未点连接零公网暴露"),
    Step2("单键连接 / 断开公网"),
    Step3("连接成功后解锁：一键复制自包含提示词 + 实时四态作废感知")
  ]
  FUNCTION ComputeStep3PromptStateAndCountdown(overview, copied_primary_sig, copied_primary_url, copied_standby_sig, current_entry_copy_count, last_seen_primary_sig):
    pf = overview.prompt_freshness
    p_sig = pf.primary_signature                          // 仅绑定主入口 [(primary_line, primary_url)]，彻底解耦备槽换域！
    s_sig = pf.standby_signature                          // 所有非主入口已验证 URL 指纹
    active_urls = set(pf.active_urls)
    if p_sig != last_seen_primary_sig:
      current_entry_copy_count = 0                        // 仅主入口变更/销毁时清零复制计数；备槽换域绝不清零主计数！
    delivered = pf.latest_inband_delivered                // 仅当 M04 实测 delivered_line_epoch >= line_epoch > 0 才为 True

    // 诚实预期倒计时（1s 平滑跳动 + 轮询按服务端单调时钟重锚定，绝不伪造假倒计时）：
    // primary_countdown.kind in {"bounded_countdown" (Pinggy 60m/50m), "session_unbounded" (CF Quick + 分列备槽 Pinggy 倒计时),
    //                            "fixed_domain" (永久固定域), "dynamic_event" (localhost.run 动态存活时长), "reconnecting"}
    render_honest_countdown(pf.primary_countdown)

    if pf.ready_count == 0 and pf.running_count > 0 and has_expiry_evidence:
      return ("all_expired_reconnecting", copy_enabled=False, tone="danger")
    if copied_primary_sig is not None and p_sig != copied_primary_sig:
      if copied_primary_url in active_urls:
        // 用户抢跑复制的旧入口仍存活，而更高稳主入口已就绪 → 温和 primary_upgraded（绝不谎称旧入口已销毁！）
        return ("primary_upgraded", copy_enabled=True, copy_count=current_entry_copy_count, tone="amber")
      // 已复制的主入口已不在 active_urls → 真正销毁，强语气提示是否已传输给代理 + 当前入口已复制 0/N 次
      return ("copied_stale", copy_enabled=True, delivered=delivered, copy_count=current_entry_copy_count, tone="danger_or_amber")
    if pf.ready_count > 0 and (pf.settling or pf.pending_peer_or_slot):
      // 优雅扫描收集窗 / 等待价值对照（M15 settle_comparison: connected[] vs trying[] + wait_upgrades_lifetime）：
      // 正面展示「当前已通域名失效时间 vs 正在尝试域名预期失效时间」与明确等待依据（升级寿命档 vs 仅补断线热备）
      return ("partial_ready", settling=pf.settling, remaining_s=pf.settle_remaining_s, comparison=pf.settle_comparison, copy_enabled=True, button_style="outline_secondary", badge="amber", copy_count=current_entry_copy_count)
    if copied_primary_sig is None and last_seen_primary_sig is not None and p_sig != last_seen_primary_sig and pf.primary_rotation_count > 0:
      return ("rotated_fresh", copy_enabled=True, delivered=delivered, copy_count=current_entry_copy_count)
    // 主入口纹丝不动、仅备槽后台静默更新：保持绿灯与复制计数不变，仅轻柔附一行中性/淡绿备注
    standby_quietly_updated = (copied_primary_sig is not None and p_sig == copied_primary_sig and copied_standby_sig != s_sig)
    return ("ready_clean", copy_enabled=(pf.ready_count > 0), copy_count=current_entry_copy_count, standby_quietly_updated=standby_quietly_updated)

  TRAY_LOOP(interval=10s):
    if state != last_tray_state:                          // 仅状态变更刷新 IPC + 配对 DestroyIcon
      update_icon_and_tooltip(state)
    // 轮询 GET /health 解析 agent_presence（含 last_agent_identity / last_self_reported / popup_duration_s [3-60s, 默认 10s]，首轮记基线 lastSeenEntrySeq 防乱弹）：
    // 若 popup_enabled && entry_seq > lastSeenEntrySeq → 弹右下角无抢焦点原生卡片（醒目展示自报名号或「匿名 Agent」、动态 popup_duration_s 进度条自动消失、悬停暂停、三键：知道了 / 经 cli_session.token 一键断开公网 / 调用 stop_core.ps1 关闭程序）
    // 控制台顶栏 #agent-presence-badge 展示自报名号（点击直达底栏第 3 标签「接入记录」#tab-agent-log 渲染 GET /api/agent-log 与 POST /api/agent-log/clear）
    // 便携 .vbs 启动器零硬编码绝对路径（基于 WScript.ScriptFullName 相对推算），stop_core.ps1 使用 WildcardPattern::Escape 转义并清理 cli_session.token
```

- **血坑笔记 ⑥（进程内 `ShellExecute` 仍被 Job Object 连坐）**：直接调用进程内 `Shell.Application.ShellExecute` 会继承调用方 Job Object，导致关 IDE 时后台和托盘被秒杀；经 `FindWindowSW(SWC_DESKTOP=8)` 跨进程委托 `explorer.exe` 才真正脱离。
- **血坑笔记 ⑦（配比器透明披露 vs 静默作废）**：纯银免费层繁忙期几秒内即可能换域，若 UI 在用户已复制旧提示词后静默显示绿灯，用户粘贴旧提示词将立刻撞上 `502 No tunnel here`；按 `endpoints_signature` 诚实区分 `copied_stale` / `partial_ready` / `rotated_fresh` / `all_expired_reconnecting` 四态，把变化透明交还人类。

---

### PS04 · 云端 Gemini 沙盒独立 SDK 引导、按线分桶反粘滞与 HMAC 续租验签

- `version`: `v1.9.2`
- `outcomes`: `S1, S2, S3`
- `modules`: `M04, M07, M14, M23`

```text
ALGORITHM SandboxMcpCallWithAntiGreshamFailback(method, params):
  // 每个入口独立绑定合规密钥：trusted 通道用主密钥，untrusted_relay (ssh_backup) 无论主/备一律配对短期 sshtok_*
  // 合规可覆写 Google-Agent UA（USER_AGENT = env("GPC_USER_AGENT") or "Mozilla/5.0 (compatible; Google-Agent; ...)"）替代裸 Python-urllib，同时严禁非官方自定义 UA
  // 初始 ENDPOINTS 按稳定性降序编排（高稳主入口在索引 0，纯银内部按 a.pinggy.io > localhost.run 排序）
  LINE_EPOCHS = {}                                        // line_name -> max seen monotonic line_epoch
  FAILBACK_INTERVAL_S = 60.0                              // 当 ACTIVE_IDX > 0 时每 60s 温和探测一次索引 0 长稳主入口
  LAST_FAILBACK_TRY = 0.0

  FUNCTION apply_in_band_renew(resp_headers, current_url, update_active=True):
    raw = resp_headers.get("X-Core-Line-Renew")
    if not raw: return
    src_ep = lookup_endpoint_by_url(ENDPOINTS, current_url)
    payload = json_loads(base64url_decode_padded(raw))    // {"v":1, "line":L, "tls_tier":T, "line_epoch":E, "endpoints":[...]}
    // 严格信任格单向向下：self(3) > provider_edge(2) > untrusted_relay(1)
    // 允许 same_line 或高信任通道向下同步 ssh_backup(untrusted_relay) 且所有 key 必须为 sshtok_*；严禁 untrusted_relay 向上覆写高信任通道！
    same_line = (payload.line == src_ep.line and payload.tls_tier == src_ep.tls_tier)
    downward_standby = (payload.line == "ssh_backup" and payload.tls_tier == "untrusted_relay" and TIER_RANK[src_ep.tls_tier] > 1)
    if not (same_line or downward_standby) or payload.line_epoch <= LINE_EPOCHS.get(payload.line, -1):
      return
    if payload.tls_tier == "untrusted_relay":
      assert all(ep.key.startswith("sshtok_") for ep in payload.endpoints)
    prev_active_url = ENDPOINTS[ACTIVE_IDX].url if ACTIVE_IDX < len(ENDPOINTS) else None
    LINE_EPOCHS[payload.line] = payload.line_epoch
    // 原地替换同 line 条目并保真原 role/tls_tier/edge_header/edge_key：
    // - downward_standby：绝不扰动 ACTIVE_IDX，仅在 prev_file_line == payload.line 或越界时更新 FILE_IDX；
    // - same_line & update_active=True：收到更靠前高稳新良币主动晋升 ACTIVE_IDX 至首位；
    // - same_line & update_active=False（来自 /files/*）：通过 prev_active_url 精准锁回 ACTIVE_IDX，仅刷新 FILE_IDX！
    first_idx = replace_entries_for_line_preserving_meta(ENDPOINTS, line=payload.line, new_entries=payload.endpoints)
    if same_line and update_active:
      cur_idx = find_index_by_url(ENDPOINTS, current_url)
      ACTIVE_IDX = first_idx if (cur_idx is None or first_idx < cur_idx) else cur_idx
    else:
      ACTIVE_IDX = find_index_by_url(ENDPOINTS, prev_active_url) or 0
      if same_line or prev_file_line == payload.line or FILE_IDX >= len(ENDPOINTS): FILE_IDX = first_idx

  // -1. 双阶段「邀请函 ⇄ 鉴权后技能文档」+ 独立 SDK 解耦（v1.5.5 · M04 + M14 + M15 + M18 + M23）：
  //   M14 拆出 build_gemini_agent_invitation()（默认剪贴板 ~18-24 行零代码、零风控敏感词第一人称邀请函，含入口/单次令牌/CLIENT_SHA256/连接态 RENEW_VERIFY_KEY，指向 X-Core-Bootstrap: skill_doc）与 build_gemini_agent_skill_doc()（鉴权后零原始密钥 Markdown 技能文档，含 8 工具摘要、非敏感参数与 GpcClient SHA-256 加载器）；
  //   _load_gpc() 与 check_sandbox_network() 离线复核采用多厂商域名 SNI 探针（one.one.one.one / dns.google / gstatic.com/generate_204，须真实 2xx/3xx）；504/408/524/Time-out 均触发 MCP 分片减半；
  //   M23 GpcClient（CLIENT_SDK_VERSION == VERSION 由 distill_index.py AST 强检）跨波次状态文件绑定 (initial_urls, sha256(renew_verify_key)[:16]) 且 _load_state() 严用 > 比较；
  //   _endpoint_headers() 单点解析最新 ep；_set_active_after_success() 与 file_url 更新严禁回写已退役 URL；mcp_call() 会话自愈三步累积 renew_moved 追随新槽（CF-1–CF-7）；
  //   apply_inband_renew() 全线路无条件 Fail-Closed：若 self.renew_verify_key 为空或缺失，无论 untrusted_relay / provider_edge / self 一律 return False 拒绝改写路由表（零 Fail-Open 回退）；非空时严守同波次 epoch > cur 防重放单调性并强制校验 X-Core-Line-Renew-Sig HMAC-SHA256，同时硬锁 ssh_backup 恒为 untrusted_relay 且 Rank(target_tier) <= Rank(src_tier)；
  // 0. 沙盒去 PII 自报家门与联网前置自检（调用 initialize 之前自动运行，中/英双语提示词顶部同步置顶指引）：
  // 要求 Agent 将脚本顶部 AGENT_IDENTITY（或环境变量 GPC_AGENT_IDENTITY）替换为去 PII 的 <代理/模型名 (当前任务简述)>（严禁填写个人邮箱、账号密码或任何密钥），
  // 随请求头 X-Core-Agent-Identity 与 initialize clientInfo 上报，用于本机弹窗展示与持久化「接入记录」；
  // 先探 ENDPOINTS 主机 TCP 443；全不通时再探公网基线（1.1.1.1:443 / dns.google:443），
  // 仍不通则输出 SANDBOX_NETWORK_OFFLINE 并立即中止，引导用户用电脑浏览器打开网页版 Gemini（非手机 App）在「任务设置」开启联网权限
  check_sandbox_network(ENDPOINTS)

  // 内置大文件二段智能传输 + FILE_IDX 解耦 + 对称/向下变化点火续租 + 幂等安全边界（大文件/二进制优先走原生 /files/*，勿塞进 JSON-RPC FileRead/FileWrite）：
  //   FILE_IDX = 0                                         // 与 ACTIVE_IDX（/mcp 主链）彻底解耦；高信任主通道携带 X-Core-Standby-Epoch 向下同步 ssh_backup 续租
  //   upload_file(local_path, remote_path, chunk_mb=4.0, overwrite=False, via="auto"):
  //     进循环前校验 os.path.isfile(local_path) 与响应 ok/upload_id；本地 FileNotFoundError/PermissionError/IsADirectoryError 及业务 ValueError 直接重抛不误判隧道错；
  //     via in {"auto","http"} -> 原生 /files/* 4 MiB 二进制分片（单分片遇瞬态隧道/网络抖动原地重试 2 次，退避 0.4s/0.8s，仅 3 次全败才 DELETE 清理切备线），返回 transport="http_files"；
  //     via=="mcp" 兜底：FileTransfer(upload_chunk) 纳入幂等白名单、超时 >=60s、超时后分片自适应减半（下限 512 KiB）原地重试一次
  //   download_file(remote_path, local_path, resume=True, via="auto"):
  //     原生 /files/download Range 206 + 64 KiB 流式写盘 + X-File-SHA256；只要当前高速通道已取得字节进展（不限入口数）优先原地完成 1 次 Range 续传，普通断流保留已落盘字节切线继续 Range 续传（绝不清空重下），仅脏前缀 SHA 失配/不匹配 416 重入 "wb" 全量覆盖；
  //     _mcp_download_file 解码空包且 eof=False 时立即抛 mcp_download_stalled 防死循环；
  //   只读/副作用分流（_is_idempotent_mcp_call）：支持显式 mcp_call(idempotency_key=...) 入参并默认携带唯一 X-Idempotency-Key；遇 Mcp-Session-Id 失效（400/404 JSON 含 session 失效语义）单次自动补发 initialize + notifications/initialized 并以同 idem_key 透明重放；副作用调用禁用 8s failback 试探，遇 504/524/520/本机 JSON 500 或本地 JSON 502（含 upstream_post_send_error）/TimeoutError/IncompleteRead/RemoteDisconnected 绝不盲重试，直接交 Agent 核查；
  //   _apply_inband_renew 换域合并后精确校准同线 ACTIVE_IDX/FILE_IDX 防止下标漂移；
  //   块级容错 SSE 解析（_parse_sse_jsonrpc）：按空行分块合并 data: 行，忽略心跳/非 JSON，优先匹配 expected_id；
  //   正交拆分 _is_endpoint_auth_error(401) 与 _is_tunnel_or_edge_http_error；custom_domain 自动附带 edge_header: edge_key；mcp_call 对 timeout_s 排除 bool 并钳制 [0, 600]！

  // 反粘滞温和回迁：若当前停在降级备选 (ACTIVE_IDX > 0) 且超过 60s 未回探，把索引 0 放首位试一次，失败瞬间回退 ACTIVE_IDX
  if ACTIVE_IDX > 0 and (now() - LAST_FAILBACK_TRY) >= FAILBACK_INTERVAL_S:
    LAST_FAILBACK_TRY = now()
    order = [0, ACTIVE_IDX] + [i for i in range(1, len(ENDPOINTS)) if i != ACTIVE_IDX]
  else:
    order = [ACTIVE_IDX] + [i for i in range(len(ENDPOINTS)) if i != ACTIVE_IDX]

  for pos, idx in enumerate(order):
    ep = ENDPOINTS[idx]
    try:
      req_headers = {"Authorization": "Bearer " + ep.key, "Content-Type": "application/json"}
      if is_pinggy_host(ep.url):                          // 仅对 Pinggy 域附带免插屏头，绝不改 User-Agent
        req_headers["X-Pinggy-No-Screen"] = "true"
      if ep.line in LINE_EPOCHS and LINE_EPOCHS[ep.line] >= 0:
        req_headers["X-Core-Line-Epoch"] = str(LINE_EPOCHS[ep.line])   // 原语 7 变化点火协商
      resp = http_post(ep.url + "/mcp", headers=req_headers, body=jsonrpc(method, params))
      // 显式识别 200 text/html 中继插屏响应，自动切下一个入口而非报模糊 JSONDecodeError
      if is_html_interstitial(resp.headers, resp.body):
        raise RuntimeError("relay_interstitial_html:" + ep.url)
      ACTIVE_IDX = idx
      apply_in_band_renew(resp.headers, ep.url)           // 严禁打印或回显 X-Core-Line-Renew 原文！
      return parse_json_or_sse(resp)
    except HTTPError(code, body):
      if (is_failback_probe or _is_tunnel_or_edge_http_error(code, headers, body) or _is_endpoint_auth_error(code)) and pos + 1 < len(order):
        if not is_failback_probe: SESSION_ID = None
        continue
      raise
    except NetworkOrTimeoutError:
      SESSION_ID = None
      continue
```

- **血坑笔记 ⑧（消融升主、自定义 UA 与纯银双槽蛙跳续租）**：早期 `verified_endpoints[0]` 升为 `ssh_backup` 时漏配 `sshtok_*` 导致 `401`，已修复为主/备统一按 `name == "ssh_backup"` 配对；`v1.1.0` 彻底移除自定义 `User-Agent` 并保留 `is_edge_waf_403` 自动切换；`v1.2.0` 补齐 `_post_mcp()` 原地解析 `X-Core-Line-Renew` 与单调 `line_epoch` 合并——即便物理删除 `cloudflared`（仅剩 100% 纯银），只要连续调用间隔小于双槽错峰寿命，每次 `200` 都带回最新 `slot_0`/`slot_1`，遇到旧槽 `removed` 返回 `502` 时即刻蛙跳至另一槽并取回新槽，实现零人工重贴续租！

---

### PS05 · 闭世界编号模块注册表与反压缩漂移机检门禁

- `version`: `v1.9.2`
- `outcomes`: `S3, S4`
- `modules`: `M01..M33`

```text
ALGORITHM AuditClosedWorldRegistryAndPseudocodeGovernance(repo_root):
  // 1. 闭世界模块双射校验（library/MODULE_REGISTRY.json）
  reg = load_json("library/MODULE_REGISTRY.json")
  assert reg.version == read_text("VERSION")
  covered_files = walk(reg.covered_roots, ignore=reg.ignored_filenames)
                  UNION root_files_matching(reg.root_code_exts)
  registered_files = union(m.files for m in reg.modules)
  assert covered_files == registered_files                // 0 未注册暗增文件，0 幽灵缺失文件
  assert [m.id for m in reg.modules] == ["M01", ..., "M23"]
  assert all(m.role == "necessary_lifecycle" and m.approved_by_human is True for m in reg.modules)

  // 2. 禁用漂移符号双层规范化扫描（去 _ / - / 空白 / / 后小写，覆盖 Python AST 与全文本）
  for f in registered_files:
    assert normalize(ast_identifiers(f)) INTERSECT normalize(reg.forbidden_symbols) == EMPTY
    assert normalize(lines(f)) INTERSECT normalize(reg.forbidden_symbols) == EMPTY

  // 3. F6 反提前杂糅与跨通道零互导静态校验
  for line_file in CHANNEL_FILES:
    assert ast_imports(line_file) INTERSECT sibling_channels(line_file) == EMPTY

  // 4. 架构伪代码段落版本、交叉集合与修改理由台账校验（library/entropy/E3_PSEUDOCODE_NOTES.md）
  sections = parse_ps_sections("library/entropy/E3_PSEUDOCODE_NOTES.md")
  for ps_id in sections:
    assert (ps_id, sections[ps_id].version) in ledger
    assert sections[ps_id].version == max_ledger_version(ps_id)
    assert expand(sections[ps_id].modules) == registry_modules_for(ps_id)   // 支持 M01..M20 展开
    assert sections[ps_id].outcomes == registry_outcomes_for(ps_id)
  for ps_id in sections:
    assert ledger_has_nonempty_rationale_row(ps_id, "v" + VERSION)

  // 任一门禁不通过即返回非零退出码，阻断无理由漂移进入主干或发布包
```

- **诚实静态边界说明**：规范化双层扫描可捕获大小写与分隔符变体（如 `KillSwitch`、`kill-switch`、`rule_of_Two`），但**运行时动态字符串拼接混淆**属于静态扫描的固有边界，需由动态行为测试（`P09` 纯透传 `200`、`P12` 遗留接口 `404`、`P16` 提示词无自定义 UA、`tests/test_gemini_agent_e2e.py` 与纯银消融蛙跳探针）兜底闭环；同时核心设计遵循**命令行优先与 UI 物理可剥离**：`M16`（`run_core.py`）与 `M15`（`server.py` `serve_ui=False`）在无浏览器或物理移除 `ui/` 时仍可完整提供 CLI 与全部控制面 API，`M17/M18` 为纯 API 可选前端。

---

### PS06 · 数据驱动运行期热调节与独立 API 聚合拓扑

- `version`: `v1.9.2`
- `outcomes`: `S2, S3, S4, S5`
- `modules`: `M21, M22`

```text
ALGORITHM DataDrivenTuningAndApiHub():
  // 1. M21 (core/tuning.py) 声明式 33 项策略参数单一事实源（7 分组含 ui，支持严格 bool 校验，绝不暴露任何零信任物理红线！）
  // 新增 ui.agent_entry_popup_enabled (bool, default=True)、ui.agent_entry_popup_cooldown_s (float, default=60.0)、ui.agent_entry_popup_duration_s (float, default=10.0, [3.0, 60.0])；
  // 对齐 ssh_backup.token_ttl_s [120, 7200]、station.file_max_size_mib <= 8192、proxy.upload_max_body_mib <= 64
  store = RuntimeTuningStore(state_dir)                   // 持久化仅落盘非默认 override 至 state/runtime_tuning.json
  ON update(patch) or reload_if_changed():
    // 严格校验：拒绝未知 key、拒绝 bool 冒充数值、拒绝 NaN/Inf、拒绝越界、拒绝控制字符、拒绝 scan_text_for_secrets 命中
    // 跨参数硬不变量：probe_interval_steady_s >= probe_interval_fast_s,
    //                reconnect_max_s >= reconnect_base_s,
    //                upload_max_body_mib >= mcp_max_body_mib
    validated = validate_all_atomic(patch)                // 任一项失败原子回滚，外部非法 JSON 保留旧值并记录 last_reload_error
    atomic_write_overrides(state_dir + "/state/runtime_tuning.json", validated.overrides)
    bump_revision()
    notify_subscribers(changed_keys, validated.values)    // 经 M22 hub.broadcast_tuning() 精准热推至订阅模块

  // 2. M22 (core/api_hub.py) 独立 API 聚合与显式有向关系拓扑（零隐式耦合、物理消融安全）
  hub = ApiHub()
  hub.register_node(node_id, module_id, kind, actions, subscribed_tuning_groups)
  hub.register_edge(source, target, contract, relation, trust_direction):
    if relation == "downward_renew":
      assert TIER_RANK[source.tls_tier] > TIER_RANK[target.tls_tier]  // 严禁 untrusted_relay -> provider_edge|self 反向边！

  // 集中调度三大跨模块聚合关系并暴露零密钥 GET /api/topology：
  //   - resolve_downward_standby_renew(caller_line, caller_tier): 动态读取已注册 ingress.ssh_backup，消融安全返 None
  //   - aggregate_inband_delivery("ssh_backup"): 跨全注册代理节点聚合 delivered_line_epoch 最大值与 deliveries_count 总和
  //   - broadcast_tuning(changed_keys, values): 按订阅 group 调用目标节点 apply_tuning() API 并收集错误
  // 控制面（M15）经 6 重回环零信任暴露 GET/POST/PATCH /api/tuning、/api/tuning/reset、/api/tuning/reload、GET /api/topology、GET /api/agent-log、POST /api/agent-log/clear；
  // 命令行优先与 UI 彻底解耦：M16 (run_core.py) 提供完整独立 CLI（serve [--no-ui]/status/connect/disconnect/probe/prompt/line/tuning/topology/agent-log [--clear] [--json]，
  // 通过受保护 state/cli_session.token 走 X-Core-Token 环回鉴权，tuning 与 agent-log 离线自动降级直读写 state/ 文件）；
  // M15 支持 serve_ui=False 且物理删除 ui/ 时 GET / 优雅返回纯 API JSON（绝不抛 FileNotFoundError）；
  // 公网代理面（M04）对 /api/tuning、/api/topology 与 /api/agent-log 100% 硬拒 403；可选前端（M17/M18）仅在底栏提供折叠次要按钮（运行参数/拓扑/接入记录）保持主视图极简。
```

---

## 伪代码段落演进与修改理由台账

| 版本 | 涉及段落 | 变更类型 | 预期溯源 | 修改理由（防压缩漂移留痕） |
| :--- | :--- | :---: | :---: | :--- |
| `v1.0.1` | `PS01–PS04`（原笔记 1–4） | 修订 | `S1, S2, S3, S4` | 双向串行⇄并发测试反向传播修补 6 类真实并发/隔离缺陷（消融升主配对 `sshtok_*`、旧读线程覆写守卫、单实例锁、单调事件序号、`F1` 夺主一致）。 |
| `v1.1.0` | `PS01` | 重构升级 | `S2, S3, S4, S5` | 正式纳入 `F11` 载体/运动分离（默认 `--start-line none`，仅人类点连接后启动级联与自愈）、`F9` 多通道共存不覆写与 `F10` 反事实排序。 |
| `v1.1.0` | `PS02` | 精简裁撤 | `S3, S4` | **彻底移除未经讨论滋生的网关“无证警察”（`RuleOfTwoGuard`/HTTP `428` 审批流与 `kill_switch`/HTTP `423` 急停）**；回归纯透传 MCP 代理 + 物理一键断连（`POST /api/ingress/disconnect-all`）+ 传输层零信任（回环 6 重防 Rebinding、公网管理面 `403`、4 MiB `413` 帧安全、中继 `sshtok_*` 隔离）。 |
| `v1.1.0` | `PS03` | 重构升级 | `S1, S5` | 补齐内置零依赖 Windows MCP 工位（`M13`）、严格三步极简 UI（`M17–M18`）与原生 C# WinForms 托盘（`M20`）的完整载体骨架。 |
| `v1.1.0` | `PS04` | 精简修正 | `S1, S2, S3` | **删除 `423`/`428` 分支与硬编码自定义 `User-Agent`**（避免边缘 WAF 误拦截并兼容云端沙盒默认请求头），保留 `is_edge_waf_403` 自动降级与每入口独立 `sshtok_*` 配对。 |
| `v1.1.0` | `PS05` | 新增 | `S3, S4` | 落地 `F12` 防上下文压缩漂移治理：建立闭世界编号模块注册表 `library/MODULE_REGISTRY.json`（`M01–M20` 覆盖全部 28 个核心文件 + 无证警察禁用词表）与 `E3` 有理版本伪代码机检门禁。 |
| `v1.2.0` | `PS01` | 架构升级 | `S2, S3, S4, S5` | 基于 `Q2` 纯银物理实测（同 IP 支持双并发独立子域、CloudEvents v1.0 繁忙期最快 ~9.1s 保进程换域 / 63ms 新域下发），按 `F6` 反提前杂糅与 `F13` 升级 `M07` 为双槽异步重叠（`slot_0`/`slot_1` Make-Before-Break）、事件驱动摘除、交接宽限窗 `overlap_grace_s` 与主动错峰轮换。 |
| `v1.2.0` | `PS02` | 协议扩展 | `S3, S4` | 按 `F13` 在 `M04`（`IsolatedProxyListener`）的 `/mcp` `200` 响应中增加单通道同信任级带内续租头 `X-Core-Route-Epoch` + `X-Core-Line-Renew`（base64url JSON），对 `untrusted_relay` 硬约束严禁夹带主密钥或跨通道入口。 |
| `v1.2.0` | `PS03` | 交互升级 | `S1, S5` | 按 `F6` 透明配比与 `F13` 在 `M17/M18` 第 ③ 步补齐基于 `endpoints_signature` 的诚实四态感知（`copied_stale` / `partial_ready` / `rotated_fresh` / `all_expired_reconnecting`），旧域全作废重连期硬禁复制防用户发死链。 |
| `v1.2.0` | `PS04` | 协议升级 | `S1, S2, S3` | 按 `F13` 在 `M14` 沙盒脚本 `_post_mcp()` 中增加单调 `line_epoch` 原地解析 `X-Core-Line-Renew` 合并同线槽位，使物理消融 `cloudflared` 后的 100% 纯银单质可经双槽蛙跳实现零人工重贴续租。 |
| `v1.2.0` | `PS05` | 治理升级 | `S3, S4` | 同步 `v1.2.0` 闭世界注册表与 `F6` 反提前杂糅静态核验（保持 `M01–M20` / 28 文件零野文件扩张），明确纯银双槽蛙跳与带内续租由动态双向探针协同兜底。 |
| `v1.2.1` | `PS01` | 帕累托扩展 | `S2, S3, S4, S5` | 基于 `a.pinggy.io:443` 真机实测（443 抗封 22、60m 长效、纯 JSON `200`、后缀 `*.run.pinggy-free.link`/`*.free.pinggy.net`、OpenSSH 9.5 `ssh-keyscan` KEX 兼容坑），升级 `M07` 默认 `provider="auto"` 为异源帕累托双槽（`slot_0=a.pinggy.io:443`, `slot_1=localhost.run:22`），补齐逐源独立钉钥、零转发公钥提取回退与单源封口自动路由降级。 |
| `v1.2.1` | `PS02` | 契约对齐 | `S3, S4` | 保持 `M04` 单通道同级 `X-Core-Line-Renew` 零主密钥泄漏红线与纯透传边界不变，确认异源纯银双槽（`a.pinggy.io:443` + `localhost.run:22`）共用同一中继 `sshtok_*` 隔离校验与宽限窗。 |
| `v1.2.1` | `PS03` | 交互对齐 | `S1, S5` | 保持 `M17/M18` 第 ③ 步 `endpoints_signature` 四态诚实感知，并在通道配置抽屉支持纯银 `provider`（`auto` / `a.pinggy.io` / `localhost.run`）透显与手动单源切换自由。 |
| `v1.2.1` | `PS04` | 契约对齐 | `S1, S2, S3` | 确认 `M14` 沙盒脚本 `_post_mcp()` 原地同线合并兼容 `a.pinggy.io` 与 `localhost.run` 异源纯银双槽 `ENDPOINTS`（含 `src_line` 来源反查防跨线投毒与零自定义 `User-Agent`）。 |
| `v1.2.1` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.1` 闭世界 `M01–M20`（28 文件零新增）与 `F13` 帕累托多源自动降级规则，确保全量单测与双向探针持续守护无漂移。 |
| `v1.2.2` | `PS01` | 防劣币升级 | `S2, S3, S4, S5` | 按 `F13 §5` Anti-Gresham 原则为 `M07` 补齐 `PROVIDER_STABILITY_RANK`（`a.pinggy.io` > `localhost.run`）排序、非打断热备（仅 `public_url()` 真正变化才通知 `prober`，9s 热备换域绝不打断已绿长稳主槽）与按源寿命分级主动轮换（`proactive_rotate_s=None` 自动映射 `2700s/600s`）。 |
| `v1.2.2` | `PS02` | 送达可观测 | `S3, S4` | 在 `M04`（`IsolatedProxyListener`）新增线上真实送达追踪（`delivered_line_epoch` / `deliveries_count`），供 `M15` `overview().prompt_freshness.latest_inband_delivered` 诚实判定最新入口是否已实际随 `/mcp 200` 传输给代理。 |
| `v1.2.2` | `PS03` | 交互诚实化 | `S1, S5` | 在 `M18` 补齐按当前 `endpoints_signature` 隔离的 `currentEntryCopyCount`（换域即归 0）、强语气旧域销毁与真实传输状态提示（已传输/尚未传输给代理），并将 `partial_ready` 改为琥珀徽标 + 轮廓次级按钮防止诱导抢跑漏掉长稳主通道。 |
| `v1.2.2` | `PS04` | 反粘滞升级 | `S1, S2, S3` | 在 `M14` 沙盒脚本 `_apply_inband_renew()` 增加同线更优高稳新良币主动晋升 `ACTIVE_IDX`，并在 `mcp_call()` 增加 `FAILBACK_INTERVAL_S = 60.0s` 温和回迁索引 0 主入口，彻底消除降级后粘滞死锁在短命劣币上。 |
| `v1.2.2` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.2` 闭世界 `M01–M20`（28 文件零新增）与 `F13 §5` Anti-Gresham 及真实送达契约，确保全量单测与双向探针持续守护无漂移。 |
| `v1.2.3` | `PS01` | 寿命纠偏 | `S2, S3, S4, S5` | 根治纯银误砍寿命：`a.pinggy.io` 默认主动轮换由 `2700s` 调至 `3000s`（50m）且半周期 `/2` 错峰仅限同构双槽、异构双槽享满 50m；`localhost.run` 默认 `0.0` 纯 CloudEvents/断线事件驱动不再每 10m 人为自杀；全槽暴露诚实生命周期时钟（`uptime_s` / `remaining_s` / `hard_remaining_s` / `next_rotate_in_s` / `rotation_count`）。 |
| `v1.2.3` | `PS02` | 契约对齐 | `S3, S4` | 保持 `M04` 单通道同级 `X-Core-Line-Renew` 零主密钥泄漏红线与真实送达计数不变，配合 `M15` 主/备签名解耦（`primary_signature` / `standby_signature` / `active_urls` / `primary_countdown`）为前端提供无串台真相源。 |
| `v1.2.3` | `PS03` | 交互解连坐 | `S1, S5` | 根治 Step ③ 域名状态判断串台：复制计数与 `copied_stale` / `rotated_fresh` 严格绑定 `primary_signature`（备槽静默换域绝不刷红主入口或清零计数），区分真销毁 `copied_stale` 与温和升级 `primary_upgraded`，并新增服务端单调时钟锚定的诚实预期倒计时条 `#step3-countdown`（`bounded_countdown` / `session_unbounded` / `fixed_domain` / `dynamic_event`，绝不造假倒计时）。 |
| `v1.2.3` | `PS04` | 契约对齐 | `S1, S2, S3` | 保持 `M14` 沙盒脚本 `_apply_inband_renew()` 同线良币晋升与 60s 温和回迁不变，确认与 `a.pinggy.io` 完整 50m 周期及 `localhost.run` 纯事件驱动续租完全兼容。 |
| `v1.2.3` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.3` 闭世界 `M01–M20`（28 文件零扩张）与 `PS01–PS05` 演进台账，确保全量单测与双向探针持续防漂移。 |
| `v1.2.4` | `PS01` | 精准免插屏 | `S2, S3, S4, S5` | `M05`（`ingress/readiness.py`）仅对精确匹配 Pinggy 域后缀（`.pinggy-free.link` / `.free.pinggy.net` / `.pinggy.link`）的探活请求附带 `X-Pinggy-No-Screen: true`（绝不碰 `User-Agent`、绝不滥发给非 Pinggy 域），消除 Pinggy 插屏干扰探活。 |
| `v1.2.4` | `PS02` | 变化点火与划界 | `S3, S4` | 按原语 7 将 `M04` `X-Core-Line-Renew` 升级为变化点火（剥离客户端 `X-Core-Line-Epoch`，仅当 `line_epoch > client_line_epoch` 或未传时才下发，稳态零凭据载荷）；按原语 3 将请求体上限区间划界（`/mcp` 严守 `4 MiB`，仅 `PUT /files/upload/*` 放宽至 `10 MiB`）；`M03` 补齐 `line-renew` / `X-Core-Line-Renew` Pitfall E 脱敏。 |
| `v1.2.4` | `PS03` | 契约对齐 | `S1, S5` | 保持 `M17/M18` 主备解耦与诚实倒计时不变，确认变化点火下 `M04` 对已同步最新纪元的客户端同步确认 `delivered_line_epoch` 不引起 UI 误报未传输。 |
| `v1.2.4` | `PS04` | 变化点火与防插屏 | `S1, S2, S3` | `M14` 沙盒 `_post_mcp()` 仅对 Pinggy 域附带 `X-Pinggy-No-Screen: true`、附带 `X-Core-Line-Epoch` 实现变化点火、显式识别 `200 text/html` 插屏抛出 `relay_interstitial_html` 自动降级，并在提示词使用说明明示严禁回显 `X-Core-Line-Renew` 原文。 |
| `v1.2.4` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.4` 闭世界 `M01–M20`（28 文件零扩张）与 `PS01–PS05` 演进台账，确保全量单测与双向探针持续防漂移。 |
| `v1.2.5` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持载体/运动分离、纯银帕累托双槽与探活逻辑不变，`M15`（`server.py`）在控制面启动时同步加载 `ui.lang` 偏好并暴露 `overview().ui_lang`（零新增外部依赖）。 |
| `v1.2.5` | `PS02` | 安全边界对齐 | `S3, S4` | 新增本地回环持久化端点 `POST /api/ui/prefs` 严格纳入 `F3` 六重防 DNS Rebinding 保护且公网管理面硬拒 `403`；对 `GET /` 与 `GET /ui/app.js` 附加 `Cache-Control: no-store` 防升级缓存漂移。 |
| `v1.2.5` | `PS03` | 语言体验升级 | `S1, S5` | 直击 Slide 5 分享可用性：`M15`（`server.py`）通过 `kernel32.GetUserDefaultUILanguage()` 自动对齐 Windows 显示语言并向 `ui/index.html` 注入语言 meta，`ui/app.js` 首屏零错语闪烁并支持右上角一键切换持久化至 `ingress_prefs.json`，原生托盘 `installer/GeminiPCCoreTray.cs` 经 `CurrentUICulture` 与持久化偏好同步双语（严守 `<=63` 字符上限）。 |
| `v1.2.5` | `PS04` | 双语提示词对齐 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）与 `GET /api/prompt?lang=zh|en` 支持中英双语提示词导出，英文版与中文版在 `ENDPOINTS`、`X-Pinggy-No-Screen`、`X-Core-Line-Epoch`、`relay_interstitial_html` 及严禁回显密钥/续租头铁律上 100% 等价。 |
| `v1.2.5` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.5` 闭世界 `M01–M20`（28 文件零扩张）与 `PS01–PS05` 演进台账，确保全量单测与双向探针持续防漂移。 |
| `v1.2.6` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持载体/运动分离、纯银帕累托双槽与探活逻辑不变，`M15`（`server.py`）在拉起内置工位时显式隔离 `staging_uploads` 与 `protected_dirs`（保护 `data/state` 密钥目录）。 |
| `v1.2.6` | `PS02` | 流式反代升级 | `S3, S4` | `M02`（`core/framing.py`）新增 `64 KiB` 零内存峰值流式转发 `stream_response_framed`，`M04`（`ingress/proxy_listener.py`）补齐透传 `Accept-Ranges`/`Content-Range`/`X-File-SHA256`/`Content-Encoding` 并对文件下载/大响应改用流式写出消除 OOM。 |
| `v1.2.6` | `PS03` | 内置文件与等待对照 | `S1, S5` | `M13`（`station/builtin_win_control.py`）1:1 对齐外部 `PC Bridge` `/files/*` 分片上传与 `Range 206` 流式下载（单句柄路径防火墙 + 封禁敏感文件与 `data/state`）；`M15`（`server.py`）与 `M17/M18`（`ui/index.html`、`ui/app.js`）在连接等待与 `partial_ready` 扫描择优期补齐 `settle_comparison`（已通域名寿命 vs 正在尝试预期寿命 + `wait_upgrades_lifetime` 等待价值依据）。 |
| `v1.2.6` | `PS04` | 联网自检与大文件 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）在双语提示词与沙盒脚本前置 `check_sandbox_network()`（离线输出 `SANDBOX_NETWORK_OFFLINE` 并引导用电脑浏览器网页端任务设置开网、勿在手机 App 操作），并内置同构 `upload_file()`（4 MiB 分片）与 `download_file()`（`Range 206` 断点续传 + 64 KiB 流式写盘 + `X-File-SHA256` 验签）。 |
| `v1.2.6` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.6` 闭世界 `M01–M20`（28 文件零扩张）与 `PS01–PS05` 演进台账，确保全量单测与双向探针持续防漂移。 |
| `v1.2.7` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持载体/运动分离、纯银帕累托双槽与探活逻辑不变，确认 `Cloudflare Quick` 单独存在时配合 `POST /mcp` `FileTransfer` 满足 `F6` 高纯单质自闭环。 |
| `v1.2.7` | `PS02` | 契约对齐 | `S3, S4` | 保持 `M02`/`M04` `64 KiB` 零内存峰值流式反代、`4 MiB / 10 MiB` 区间划界与变化点火不变，同时支持 `FileTransfer` 2 MiB 原片 JSON 稳落 `/mcp` `4 MiB` 限额内。 |
| `v1.2.7` | `PS03` | 新增 FileTransfer 工具 | `S1, S5` | 针对云端实测 `Cloudflare Quick` 边缘对 `/files/*` 返 403 而 `POST /mcp` 100% 放行的物理事实，`M13`（`station/builtin_win_control.py`）新增第 8 工具 `FileTransfer`（`upload_init`/`upload_chunk`/`upload_complete`/`upload_abort`/`download_chunk`，复用同一套 `BuiltinFileTransferManager` 单句柄路径防火墙、顺序防稀疏、SHA-256 与原子落盘）。 |
| `v1.2.7` | `PS04` | 二段传输与 FILE_IDX 解耦 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）拆分 `FILE_IDX` 与 `ACTIVE_IDX`（`/files/*` 遇边缘 403 自动借道备选且绝不把 `/mcp` 踢离无硬时限主通道），新增 `via="auto|http|mcp"`：当所有入口 `/files/*` 均遭边缘 403 拦截（纯 `Cloudflare Quick` 单通道）时自动无缝降级走 `POST /mcp` `FileTransfer` 分片通道并标注 `transport`（`http_files` / `mcp_filetransfer`）。 |
| `v1.2.7` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.7` 闭世界 `M01–M20`（28 文件零扩张）与 `PS01–PS05` 演进台账，确保全量单测与双向探针持续防漂移。 |
| `v1.2.8` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持载体/运动分离、纯银帕累托双槽与探活逻辑不变，确认与 `/files/*` 对称带内续租及 `Google-Agent` 合规 UA 完全兼容。 |
| `v1.2.8` | `PS02` | 对称续租扩展 | `S3, S4` | `M04`（`ingress/proxy_listener.py`）将变化点火 `X-Core-Line-Renew` 对称扩展至已鉴权 `/mcp` 与 `/files/*`（排除 `/files/shared/*`）的 `200`/`206` 响应，严格保持 `X-Core-Line-Epoch` 剥离与零主密钥泄漏红线。 |
| `v1.2.8` | `PS03` | 契约对齐 | `S1, S5` | 保持 `M13` 8 工具（含 `FileTransfer`）与 `M17/M18` UI 契约不变，确认 `/files/*` `206` 带内续租同步推进 `delivered_line_epoch` 不引起 UI 误报。 |
| `v1.2.8` | `PS04` | 沙盒四项实战加固 | `S1, S2, S3` | 基于云端 Gemini 沙盒实测反馈，`M14`（`station/gemini_pc_adapter.py`）完成 4 项加固：① 注入可覆写合规 `Google-Agent` UA 替代裸 `Python-urllib`；② 统一 `_is_tunnel_or_edge_http_error`（严分本机 JSON 业务错与边缘错）且 `is_failback_probe` 遇任意异常无条件退回健康通道；③ 修复 `download_file` 脏前缀 `break` 跳过全量重下并补齐 `upload_file` `HTTPError` 分支 `DELETE` 清理；④ `/files/*` 对称携带 `X-Core-Line-Epoch` 并以 `update_active=False` 消费 `X-Core-Line-Renew` 绝不劫持 `ACTIVE_IDX`。 |
| `v1.2.8` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.8` 闭世界 `M01–M20`（28 文件零扩张）与 `PS01–PS05` 演进台账，确保全量单测与双向探针持续防漂移。 |
| `v1.2.9` | `PS01` | 软续签保满寿命与纯银指纹防假绿 | `S2, S3, S4, S5` | 修正范畴错误 #3：`M07`（`ingress/line_ssh_backup.py`）软续签提前量改为 `min(slot_ttl*0.25, 300s)` 且宽限期取 `max(overlap_grace_s, remaining_s)`（旧令牌绝不早死，保满原始 `1800s` 寿命 + 5m 交接窗），顶层暴露非密钥短指纹 `primary_slot_token_fp`；`M15`（`server.py`）在 `primary_line=="ssh_backup"` 时纳入 `primary_signature` 防空闲假绿灯（绝不污染 `cloudflared`），并配对 `custom_domain` 的 `edge_header`/`edge_key`。 |
| `v1.2.9` | `PS02` | 敏感键脱敏加固 | `S3, S4` | `M03`（`core/config_redact.py`）将 `edge_key` 纳入敏感键名脱敏清单，确保自定义非前缀网关密钥在 `overview` 与诊断日志中同样 100% `<REDACTED>`。 |
| `v1.2.9` | `PS03` | 物理安全防线与工作区边界分层（选 B） | `S1, S5` | 修正范畴错误 #1（用户选 B）：`M13`（`station/builtin_win_control.py`）的 `FileRead`/`FileWrite`/`FileSearch` 严守纯物理安全防线 + 自我保护（真单句柄 `os.open+fstat` 流式按行读防 TOCTOU/OOM、`st_nlink==1`、`.strip("\r\n")` 不吞尾随空格、禁软链/ADS/UNC/系统与浏览器凭据目录/`.ssh`/`protected_dirs`），允许 `cwd` 相对路径并放行普通工作区 `.env` 等开发文件；`/files/*` 与 `FileTransfer` 保留与 `PC Bridge` 对齐的严格黑名单；补齐 `Act(launch_app)` 安全白名单。 |
| `v1.2.9` | `PS04` | 正交拆分 401 与边缘错、超时钳制 | `S1, S2, S3` | 修正范畴错误 #2：`M14`（`station/gemini_pc_adapter.py`）正交拆分 `_is_endpoint_auth_error(401)` 与 `_is_tunnel_or_edge_http_error`，跨入口切换两者皆可触发，但 `via="auto"` 仅存在非 `401` 边缘/传输错时才降级 `POST /mcp` `FileTransfer`（全入口 `401` 直接抛 `401` 不二次白撞 `/mcp`）；`_endpoint_headers` 注入 `edge_header: edge_key`，`mcp_call` 对 `timeout_s` 排除 `bool` 并做 `[0, 600]` 钳制。 |
| `v1.2.9` | `PS05` | 分支版本治理对齐 | `S3, S4` | 同步 `v1.2.9` 闭世界 `M01–M20`（28 文件零扩张）与 `PS01–PS05` 演进台账，确保修正 4 处范畴错误后全量单测、安装包构建与双向探针零漂移。 |
| `v1.2.10` | `PS01` | 跨线信任格向下热备同步 | `S2, S3, S4, S5` | 遵循严格信任格单向向下（`self(3) > provider_edge(2) > untrusted_relay(1)`）：`M15`（`server.py`）为全部高信任线路挂接动态 `ssh_backup` 向下续租 `renew_payload_getter`、跨线聚合 `inband_delivered_line_epoch` 与 `deliveries_count`，并在 `build_prompt()` 注入初始 `LINE_EPOCHS["ssh_backup"]` 与显式 `tls_tier`。 |
| `v1.2.10` | `PS02` | 信任格续租与幂等头透传 | `S3, S4` | `M04`（`ingress/proxy_listener.py`）新增严格信任格单向向下热备同步（高信任通道经剥离后的 `X-Core-Standby-Epoch` 变化点火下发 `ssh_backup` `sshtok_*` 节点，严禁 `untrusted_relay` 向上覆写或携带主密钥/`cdtk_*`），并在白名单透传 `X-Idempotency-Replayed`。 |
| `v1.2.10` | `PS03` | 跨隧道幂等去重缓存 | `S1, S5` | 遵循幂等安全边界，`M13`（`station/builtin_win_control.py`）在 `BuiltinWindowsMcpServer` 新增有界 `X-Idempotency-Key` 幂等去重缓存（128 条 / 120s TTL，在途 `threading.Event` 互斥超时返 `409 idempotency_key_in_flight`，已完成回放附 `X-Idempotency-Replayed: true`），杜绝跨隧道重入重复执行副作用工具。 |
| `v1.2.10` | `PS04` | 沙盒七项信任格与幂等加固 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）中英双语同步 7 项加固：① 严格信任格向下热备续租（`X-Core-Standby-Epoch` + 保真 `role`/`tls_tier`/`edge_header`/`edge_key` 且不扰动 `ACTIVE_IDX`）；② 只读/副作用分流（禁副作用 8s failback 试探与 `TimeoutError`/`504`/`524`/`520`/`IncompleteRead`/`RemoteDisconnected` 盲重试 + 携带 `X-Idempotency-Key`）；③ `download_file` 普通断流保留已落盘字节切线继续 `Range` 续传（仅脏前缀 SHA 失配/不匹配 416 重下）；④ 块级容错 `_parse_sse_jsonrpc` 优先按 `id` 匹配；⑤ `upload_file`/`download_file` 本地 I/O 与业务 `ok` 校验直接重抛；⑥ `_mcp_download_file` 空包 `eof=False` 抛 `mcp_download_stalled` 防死循环。 |
| `v1.2.10` | `PS05` | 治理对齐 | `S3, S4` | 同步 `v1.2.10` 闭世界 `M01–M20`（28 文件零扩张）与 `PS01–PS05` 演进台账，确保全量单测与双向探针持续防漂移。 |
| `v1.3.0` | `PS01` | 热调与枢纽接入 | `S2, S3, S4, S5` | `M05`（`ingress/readiness.py`）与 `M07`（`ingress/line_ssh_backup.py`）接入 `apply_tuning()` 锁内热改探测/迟滞/双槽/轮换/重连参数，`M15`（`server.py`）通过 `M22`（`core/api_hub.py`）集中注册通道节点与有向关系边。 |
| `v1.3.0` | `PS02` | 公网封堵与聚合边界 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）将 `/api/tuning` 与 `/api/topology` 纳入公网 `403` 硬拒白名单并接入代理超时/包体上限 `apply_tuning()`；`M15` 新增 `do_PATCH` 与 6 重回环保护的 `/api/tuning*` 及 `/api/topology` 端点。 |
| `v1.3.0` | `PS03` | 工位热调与极简折叠抽屉 | `S1, S5` | `M13`（`station/builtin_win_control.py`）接入幂等缓存/扫描上限/单文件上限 `apply_tuning()`；`M17/M18`（`ui/index.html`、`ui/app.js`）保持主视图三步极简不变，仅在底栏新增默认折叠的数据驱动「运行参数与拓扑」面板（遵守 CSP `script-src 'self'`）；`M20`（`build_installer.ps1`）白名单纳入 `core/tuning.py` 与 `core/api_hub.py` 并禁入 `runtime_tuning.json`。 |
| `v1.3.0` | `PS04` | 客户端参数热注入 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）支持 `client_tuning` 可选参数将 7 项 `client.*` 热调默认值注入中英双语沙盒脚本（`None` 时与 `v1.2.10` 100% 一致）。 |
| `v1.3.0` | `PS05` | 人工批准扩编 M21–M22 与 CLI 优先解耦 | `S3, S4` | 经用户明确批准（方案 A），闭世界注册表 `library/MODULE_REGISTRY.json` 正式扩编为 `M01–M22`（22 模块 / 30 文件），新增 `M21`（`core/tuning.py`）与 `M22`（`core/api_hub.py`），并明确命令行优先（`M16` `run_core.py` 全量无头子命令）与 `ui/` 物理可剥离架构铁律。 |
| `v1.3.0` | `PS06` | 新增热调、API 枢纽与无头 CLI 契约 | `S2, S3, S4, S5` | 经用户明确批准（方案 A），新增受控架构段落 `PS06` 规范 `M21`（`core/tuning.py`：30 项声明式 Schema、原子落盘与外部热重载、零信任红线永不可热调）、`M22`（`core/api_hub.py`：模块 API 节点注册、显式有向边信任格校验、向下续租/投递聚合/热调广播与 `GET /api/topology`）以及 `M16` 独立无头 CLI（含离线 `tuning` 与 `serve --no-ui`）和 `M15` 物理删 `ui/` 优雅降级纯 API。 |
| `v1.4.0` | `PS01` | 锁校验与纯银 TTL 对齐 | `S2, S3, S4, S5` | `M16`（`run_core.py`）强化 `_acquire_single_instance` PID 复用校验（健康探针或进程命令行含 `run_core.py`）并在端口顺延绑定后回写 `core.lock`；`M07`（`ingress/line_ssh_backup.py`）将 `token_ttl_s` 范围统一对齐至 `[120, 7200]` 秒；`M15`（`server.py`）在 `GET /health` 与 `GET /api/overview` 暴露零密钥 `agent_presence` 实时遥测。 |
| `v1.4.0` | `PS02` | 发后超时分流、遥测与令牌清理 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）区分连前与发后异常（发后超时返 `504 upstream_timeout`、发后断连返 `502 upstream_post_send_error`、仅连前失败返 `502 upstream_unreachable`）、补齐 `do_PATCH` 公网 `403` 并接入轻量 `on_agent_activity` 回调；`M12`（`handshake/bus.py`）在 `issue_token()` 超 256 条时惰性清理过期 `_tokens`。 |
| `v1.4.0` | `PS03` | 取消业务黑名单改原生接入弹窗主权 | `S1, S5` | 落地用户决策：`M13`（`station/builtin_win_control.py`）取消 `Act(launch_app)` 应用白名单与用户文件/目录业务黑名单（仅保 OS 物理稳定与 `state/` 控制面完整性），并加固 Windows Job Object 进程树强杀、幂等载荷指纹 `409`、有界 `_sessions` 与动态 `max_file_bytes`/`max_chunk_bytes` B-2 64 KiB 留白；改由 `M20`（`installer/GeminiPCCoreTray.cs`）原生右下角无抢焦点 Agent 接入小弹窗（含「知道了 / 断开公网 / 关闭程序」三键）+ `M17/M18` 顶栏 `#agent-presence-badge` 交付主权；`M19/M20` 补齐便携相对路径 `.vbs` 启动器、`installer/stop_core.ps1` 通配符转义与 `cli_session.token` 清理、`installer/tray_icon.ps1` `Resolve-ActivePort` 回退。 |
| `v1.4.0` | `PS04` | 客户端反漂移与非幂等防重发 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）经单一 `_render_sandbox_client_script()` 统一加固：本地 JSON `502`（含 `upstream_post_send_error`）与 `504` 不对非幂等调用盲目重发、`_apply_inband_renew` 换域合并校准同线索引防漂移、`mcp_call()` 支持显式 `idempotency_key` 入参。 |
| `v1.4.0` | `PS05` | 闭世界治理对齐 v1.4.0 | `S3, S4` | 同步 `v1.4.0` 闭世界 `M01–M22`（22 模块 / 30 文件零野文件扩张）与 `PS01–PS06` 演进台账，正式归档“去业务黑名单 + 原生接入弹窗主权”决策与 9 项工程加固。 |
| `v1.4.0` | `PS06` | 热调扩展 bool 与 ui 弹窗组 | `S2, S3, S4, S5` | `M21`（`core/tuning.py`）新增严格 `bool` 类型支持与 `ui` 分组（`ui.agent_entry_popup_enabled`、`ui.agent_entry_popup_cooldown_s`，合计 32 项 / 7 分组），对齐 `ssh_backup.token_ttl_s`（`120–7200s`）、`station.file_max_size_mib`（上限 `8192`）与 `proxy.upload_max_body_mib`（上限 `64`），`M18`（`ui/app.js`）同步接入 `ui` 组与布尔开关渲染。 |
| `v1.4.1` | `PS01` | 持久接入日志与 CLI agent-log | `S2, S3, S4, S5` | `M15`（`server.py`）新增 `_normalize_agent_identity`（去控制字符、`<=120` 字符、自动脱敏 `[REDACTED_SECRET]`、识别占位符/匿名 `self_reported=False`）与原子持久化有界接入日志 `state/agent_access_log.json`（最多 200 条），在 `GET /health` 与 `GET /api/overview` 暴露 `popup_duration_s`/`last_agent_identity`/`last_self_reported`/`log_count`/`recent_entries`，并在安装态为 `M13` 传入 `write_protected_dirs=[ROOT_DIR]` 与卸载脚本只防写保护（不锁 `.git` 开发仓）；`M16`（`run_core.py`）新增 `agent-log [--clear] [--json]`（支持离线直读），修复 `status` 读取 `station.active_engine`/`station_mode` 并显示最近接入身份与记录数。 |
| `v1.4.1` | `PS02` | 自报名号剥离、超时 90s 与 /api/agent-log 403 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）将 `/api/agent-log` 纳入 `PUBLIC_ADMIN_DENY_PREFIXES`（公网强制 `403`），将 `upstream_timeout_s` 默认值升至 `90.0s`（保留 `min=5.0s` 灵活热调），在 `_proxy_upstream` 剥离并提取 `X-Core-Agent-Identity` 及 `clientInfo`/`tool_name` 优先采纳真实自报名号上报 `on_agent_activity`；`M15` 经 6 重回环零信任暴露 `GET /api/agent-log` 与 `POST /api/agent-log/clear`。 |
| `v1.4.1` | `PS03` | 动态时长弹窗、安装态只防写、祖先展开与树级优雅停机 | `S1, S5` | `M13`（`station/builtin_win_control.py`）将默认相对路径与 `Shell` 默认 `cwd` 切至 `Path.home()`、正交拆分只防写 `write_protected_dirs`/`write_protected_files`（保只读诊断）与读写全禁 `protected_dirs`、按最深已存在祖先 `_win32_long_path()` 展开 Windows 8.3 短路径覆盖未创建新文件；`M19`（`installer/stop_core.ps1`）停机前先 2s 优雅调用回环 `POST /api/ingress/disconnect-all` 再以 `taskkill /F /T` 整棵进程树清理；`M20`（`installer/GeminiPCCoreTray.cs`）解析 `last_agent_identity`/`last_self_reported`/`popup_duration_s`（`[3.0, 60.0]`s 默认 `10.0s`）动态自动消失并展示自报名号，`build_installer.ps1` 将 `agent_access_log.json` 纳入 `$forbiddenNames`；`M17/M18`（`ui/index.html`、`ui/app.js`）升级 `#agent-presence-badge` 并在底栏新增 `#btn-toggle-agent-log` 与第 3 标签「接入记录」`#tab-agent-log`。 |
| `v1.4.1` | `PS04` | Agent 自报家门协议 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）在中英提示词顶部与单一 `_render_sandbox_client_script()` 新增 `AGENT_IDENTITY`（支持 `GPC_AGENT_IDENTITY`），要求连接前替换为真实名号/关联账号（严禁密码密钥）并随 `X-Core-Agent-Identity` 与 `initialize` `clientInfo` 上报。 |
| `v1.4.1` | `PS05` | 闭世界治理对齐 v1.4.1 | `S3, S4` | 同步 `v1.4.1` 闭世界 `M01–M22`（22 模块 / 30 文件零野文件扩张）与 `PS01–PS06` 演进台账，归档 Agent 自报家门协议、动态弹窗时长、持久化零密钥接入日志及 5 项去范畴错误加固闭环。 |
| `v1.4.1` | `PS06` | 热调新增第 33 项弹窗时长与默认上游超时 90s | `S2, S3, S4, S5` | `M21`（`core/tuning.py`）在 `ui` 分组新增第 33 项热调参数 `ui.agent_entry_popup_duration_s`（`float`，默认 `10.0s`，`[3.0, 60.0]`，`immediate`）并将 `proxy.upstream_timeout_s` 默认值升至 `90.0s`（保留 `min=5.0s` 灵活热调），与 `M04`/`M15`/`M20`/`M18` 联动生效。 |
| `v1.4.2` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持载体/运动分离、纯银帕累托双槽、持久化 `state/agent_access_log.json` 与 CLI `agent-log` 契约不变，兼容去 PII `<代理/模型名 (当前任务简述)>` 自报名号。 |
| `v1.4.2` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M04` 透明流式反代、公网 `403` 与 `90s` 默认上游超时不变，配合 `M13`/`M14` 精确偏移分片幂等重放与单次会话自愈。 |
| `v1.4.2` | `PS03` | 服务端分片精确偏移真幂等回放 | `S1, S5` | `M13`（`station/builtin_win_control.py`）在 HTTP `handle_upload_chunk` 与 MCP `write_chunk_bytes` 统一支持精确前序分片重试（`offset < prev_size` 且 `offset + chunk_len == prev_size`）：流式比对 `part_path` 区间 SHA-256，字节完全一致返 `200 idempotent_replay=True`（不再误报 `non_sequential_offset`），字节不一致返 `409 chunk_retry_mismatch`。 |
| `v1.4.2` | `PS04` | 客户端分片重试、原地续传、会话自愈与去 PII 引导 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）完成 4 项实战加固：① `upload_file` 单分片瞬态抖动原地重试 2 次（退避 `0.4s`/`0.8s`）；② `download_file` 取消 `len(order)==1` 限制，高速通道取得进展后优先原地 Range 续传 1 次；③ MCP `FileTransfer(upload_chunk)` 纳入幂等白名单、超时 `>=60s` 且超时自适应减半（下限 `512 KiB`）重试；④ `Mcp-Session-Id` 失效单次自动补发 `initialize` + `notifications/initialized` 并以同 `idem_key` 透明重放；⑤ 中英提示词全面去 PII 化，改为 `<代理/模型名 (当前任务简述)>` 并严禁个人邮箱/账号密码/密钥。 |
| `v1.4.2` | `PS05` | 闭世界治理对齐 v1.4.2 | `S3, S4` | 同步 `v1.4.2` 闭世界 `M01–M22`（22 模块 / 30 文件零野文件扩张）与 `PS01–PS06` 演进台账，归档分片幂等重试、会话自愈与去 PII 自报家门规范。 |
| `v1.4.2` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 33 项 / 7 分组热调 Schema 与 `M22` API 聚合拓扑不变，与 `v1.4.2` `M13`/`M14` 传输韧性及会话自愈完全兼容。 |
| `v1.5.0` | `PS01` | 代理挂接 SDK 引导器 | `S2, S3, S4, S5` | `M15`（`server.py`）为全部线路 `IsolatedProxyListener` 统一挂接 `client_sdk_getter=get_client_sdk_bytes_and_sha256`，保持载体/运动分离与 5 通道零互导不变。 |
| `v1.5.0` | `PS02` | 纯头 SDK 引导服务与 HMAC 续租签名 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）在通过第 6 步鉴权门禁后支持 `POST /mcp` + `X-Core-Bootstrap: client_sdk` 纯头路由返回 `station/gpc_client.py` 原字节与 `X-Core-Client-SHA256`（透传上游前剥离 `x-core-bootstrap`），并在 `_build_inband_renew_headers_with_epoch` 中对 `X-Core-Line-Renew` 附加 `X-Core-Line-Renew-Sig`（`HMAC-SHA256(upstream_bearer, "gpc-renew-v1:" || encoded)`）。 |
| `v1.5.0` | `PS03` | 打包白名单纳入独立客户端 SDK | `S1, S5` | `M20`（`build_installer.ps1`）将 `station/gpc_client.py` 纳入 `$allowAppFiles` 白名单并严守 `FORBIDDEN_COUNT=0`，确保单文件安装包离线自足提供引导 SDK。 |
| `v1.5.0` | `PS04` | 提示词与独立按线分桶 SDK 彻底解耦（新增 M23） | `S1, S2, S3` | 经用户明确批准（路线 A）：新增独立零内部依赖纯标准库 SDK `M23`（`station/gpc_client.py`）实现按线分桶零下标漂移、`X-Core-Line-Renew-Sig` HMAC 验签、防代理假阳性 `check_sandbox_network`、逐行流式 SSE、`0o600` 跨进程状态缓存、单通道 30s MCP 分片折半快进与 `bootstrap_connect()` 紧凑签名；`M14`（`station/gemini_pc_adapter.py`）瘦身至 ~45 行 SHA-256 锁定引导模板且第 1 节零重复明文主密钥。 |
| `v1.5.0` | `PS05` | 人工批准扩编 M23（23 模块 / 31 文件） | `S3, S4` | 经用户明确批准（路线 A），闭世界注册表 `library/MODULE_REGISTRY.json` 正式扩编为 `M01–M23`（23 模块 / 31 文件），新增 `M23`（`station/gpc_client.py`）并同步 `E2` SHA-256 引导完整性、按线分桶拓扑与 HMAC 续租验签公式。 |
| `v1.5.0` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 33 项 / 7 分组热调 Schema 与 `M22` API 聚合拓扑不变，`client.*` 热调参数经 `CLIENT_TUNING` 无缝透传至 `M23` `GpcClient`。 |
| `v1.5.1` | `PS01` | 内存独立 rhk_* 验签键与断连轮换 | `S2, S3, S4, S5` | `M15`（`server.py`）在 `CoreRuntime.__init__` 生成内存态永不上线 `self._renew_hmac_key`（`rhk_*`）并在 `disconnect_all()` 锁内轮换，通过 `renew_hmac_key_getter` 挂接全部线路代理，且仅在 `verified_eps` 非空时传入 `build_prompt()`（空转待机传空串保持 `SECRET_HITS=0`）。 |
| `v1.5.1` | `PS02` | 正交 HMAC 签名与 rhk_* 全局脱敏 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）新增 `renew_hmac_key_getter`（优先用独立 `rhk_*` 签发 `X-Core-Line-Renew-Sig`，未传时兼容回退 `upstream_bearer`）并将 `rhk_` 纳入 `untrusted_relay` 零泄漏黑名单；`M03`（`core/config_redact.py`）将 `rhk_*` 与 `renew_key`/`renew_hmac`/`renew_verify` 纳入全局脱敏扫描。 |
| `v1.5.1` | `PS03` | 契约对齐 | `S1, S5` | 保持单文件零密钥打包（含 `station/gpc_client.py`）、托盘弹窗与内置工位不变，`rhk_*` 纯内存态永不落盘或进入安装包。 |
| `v1.5.1` | `PS04` | 根治前缀猜测与冷启动离线误判 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）删除 `_is_primary_verify_key()`/`_primary_verify_key()` 前缀猜测，改为显式接收永不上线且永不落盘的 `renew_verify_key`（纯银 / P2 `gpc_*` / 金+银全层强制 HMAC-SHA256 验签）；`M14`（`station/gemini_pc_adapter.py`）注入 `RENEW_VERIFY_KEY` 并在 `_load_gpc()` 全部入口失败且 `not saw_remote` 时经中立公网探活（`1.1.1.1`/`dns.google` 须 `2xx/3xx`）精准区分 `SANDBOX_NETWORK_OFFLINE` 与本机隧道故障。 |
| `v1.5.1` | `PS05` | 闭世界治理对齐 v1.5.1 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件零新增）闭世界不变，同步 `E2`/`E3` 记录 `v1.5.1` 两条去范畴错误硬不变量。 |
| `v1.5.1` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 33 项 / 7 分组热调 Schema 与 `M22` API 聚合拓扑不变，确保 `RENEW_VERIFY_KEY` 严守零信任红线不暴露为可热调参数。 |
| `v1.5.2` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M15`（`server.py`）内存态 `rhk_*` 断连轮换与连接后注入 `RENEW_VERIFY_KEY` 不变，确保线上客户端恒持有效验签密钥。 |
| `v1.5.2` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M04`（`ingress/proxy_listener.py`）`X-Core-Line-Renew-Sig` HMAC-SHA256 签发与 `M03`（`core/config_redact.py`）`rhk_*` 脱敏不变。 |
| `v1.5.2` | `PS03` | 契约对齐 | `S1, S5` | 保持零密钥单文件安装包（含 `station/gpc_client.py`）、托盘弹窗与内置工位不变。 |
| `v1.5.2` | `PS04` | apply_inband_renew 全线路无条件 Fail-Closed | `S1, S2, S3` | `M23`（`station/gpc_client.py`）将 `GpcClient.apply_inband_renew()` 升级为全线路无条件 Fail-Closed：若 `self.renew_verify_key` 为空或缺失，无论 `untrusted_relay`、`provider_edge` 还是 `self` 一律拒绝改写路由表（`return False`），彻底消灭任何 Fail-Open 回退可能。 |
| `v1.5.2` | `PS05` | 闭世界治理对齐 v1.5.2 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件零新增）闭世界不变，同步 `E2`/`E3` 固化 `apply_inband_renew` 全线路无条件 Fail-Closed 铁律。 |
| `v1.5.2` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 33 项 / 7 分组热调 Schema 与 `M22` API 聚合拓扑不变。 |
| `v1.5.3` | `PS01` | VERSION 单源与 external-only 回退 | `S2, S3, S4, S5` | `M15`（`server.py`）消除硬编码版本兜底、复用 `core.config_redact` 单源前缀构建 `_IDENTITY_SECRET_RE`，并为代理挂接 `allow_upstream_bootstrap_fallback_getter=lambda: self.active_engine == "external"`；`M13`/`M22` 统一动态读取 `VERSION`。 |
| `v1.5.3` | `PS02` | 精确等值点火、单源前缀与 external 回退 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）将 `compare_ep >= renew_epoch` 收紧为严格 `compare_ep == renew_epoch`（杜绝高于真值假绿），从 `M03`（`core/config_redact.py`）`ALL_SECRET_TOKEN_PREFIXES`（含 `core` `{24,}`）派生禁泄前缀，并严格限定 `X-Core-Bootstrap` `boot_auth` 回退仅 `external` 模式启用。 |
| `v1.5.3` | `PS03` | 打包秘密正则对齐与 BUILTIN_VERSION 单源 | `S1, S5` | `M13`（`station/builtin_win_control.py`）动态读取 `VERSION` 导出 `BUILTIN_VERSION`；`M20`（`build_installer.ps1`）同步 `$secretRegex` 补齐 `rhk`（`{16,}`）、`core`（`{24,}`）、`github_pat_`、`sk-`。 |
| `v1.5.3` | `PS04` | 跨波次状态隔离、自愈单点真源与域名 SNI 探针 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）定义 `CLIENT_SDK_VERSION = "1.5.3"`；状态文件绑定 `(initial_urls, sha256(renew_verify_key)[:16])` 且 `_load_state()` 严用 `>`（不放宽同波次 `epoch > cur` 防重放）；`_endpoint_headers()` 单点解析最新 `ep`、`_set_active_after_success()` 严禁回写退役 URL、`mcp_call()` 自愈三步累积 `renew_moved`（覆盖 `CF-1`–`CF-7`）；`M14`/`M23` 升级多厂商域名 SNI 探针（`one.one.one.one`/`dns.google`/`gstatic.com/generate_204`）与 `504`/`408`/`524`/`Time-out` 分片减半。 |
| `v1.5.3` | `PS05` | CLIENT_SDK_VERSION 门禁与公开文档对齐 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件零新增）闭世界不变，`library/distill_index.py` 新增 AST 强检 `CLIENT_SDK_VERSION == VERSION`，公开文档统一对齐 `v1.5.3` 与 F8 分层契约（离线 CI `Tier 2 = SUSP`）。 |
| `v1.5.3` | `PS06` | ApiHub 版本单源化 | `S2, S3, S4, S5` | `M22`（`core/api_hub.py`）`topology(hub_version=None)` 默认动态读取根目录 `VERSION`，与 `M15`/`M13`/`M23` 单源对齐。 |
| `v1.5.4` | `PS01` | cloudflared 候选带缓存可执行验活 | `S2, S3, S4, S5` | `M06`（`ingress/line_cloudflared.py`）新增按 `(path, size, mtime_ns)` 缓存的 `_is_valid_cloudflared_candidate()`（`>64 KiB`、`MZ` 头且 `--version` 退 `0`），同时约束 `shutil.which` 与候选路径防半截残片遮蔽健康二进制。 |
| `v1.5.4` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M04` 透明流式反代、精确等值点火、`rhk_*` HMAC 与 `external`-only `boot_auth` 回退不变。 |
| `v1.5.4` | `PS03` | S5 裸机冷安装原子验活加固 | `S1, S5` | `M19`（`installer/install.ps1`）为 `Ensure-Python310Plus` 钉死 `python-3.12.8-embed-amd64.zip` 官方 SPDX SBOM SHA-256 + `$stageDir` 试跑后再事务替换 `$pyDir`（失败回滚 + `finally` 清理）；为 `Ensure-CloudflaredOptional` 新增 `Test-CloudflaredExecutable`（`>64 KiB` 且 `--version` 退 `0`）与唯一 `.tmp.exe` 验活后原子替换。 |
| `v1.5.4` | `PS04` | CLIENT_SDK_VERSION 对齐 v1.5.4 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.5.4"`，保持纯标准库零内部依赖与全部安全不变量。 |
| `v1.5.4` | `PS05` | 闭世界治理与方法论对齐 v1.5.4 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件零新增）闭世界不变，升级 `docs/METHODOLOGY.md`（Part 7）、`library/cards/S5-desktop-carrier.md` 及全仓公开文档至 `v1.5.4`。 |
| `v1.5.4` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 33 项 / 7 分组热调 Schema 与 `M22` API 聚合拓扑不变。 |
| `v1.5.5` | `PS01` | 控制面默认邀请函与技能文档挂载 | `S2, S3, S4, S5` | `M15`（`server.py`）柔化 `eng_label`、`build_prompt()` 默认返回零代码邀请函（附 `prompt_stage="invitation"` 与 `skill_doc_bootstrap`），新增零密钥 `build_skill_doc(lang)` 并挂接至全部线路代理。 |
| `v1.5.5` | `PS02` | 两阶段引导纯头鉴权路由 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）第 6b 步合并支持 `X-Core-Bootstrap: client_sdk | skill_doc`（共享严格 `401` 与 `external`-only 回退），`skill_doc` 按 `X-Core-Lang`/`Accept-Language` 返回零密钥 `200 text/markdown` + `nosniff` + `no-store` + `X-Core-Client-SHA256`。 |
| `v1.5.5` | `PS03` | Step 3 邀请函按钮文案更新 | `S1, S5` | `M18`（`ui/app.js`）将 Step 3 复制按钮温和更新为「复制邀请函给 Gemini / Copy Invitation for Gemini」，保留 `renderPrompt()` 密钥替换与三步极简契约。 |
| `v1.5.5` | `PS04` | 邀请函与技能文档彻底解耦 | `S1, S2, S3` | `M14`（`station/gemini_pc_adapter.py`）拆出 `build_gemini_agent_invitation()`（~18–24 行零代码零风控第一人称纯文本）与 `build_gemini_agent_skill_doc()`（零原始密钥完整技能文档 + `GpcClient` 加载模板），保留 `mode` 兼容入口；`M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.5.5"`。 |
| `v1.5.5` | `PS05` | 闭世界治理与双阶段先验对齐 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件零新增）闭世界不变，同步 `E2`/`E3`/公开文档与 `docs/priors/` `02`/`04` 归档双阶段解耦先验。 |
| `v1.5.5` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 33 项 / 7 分组热调 Schema 与 `M22` API 聚合拓扑不变。 |
| `v1.5.6` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持载体/运动分离、默认邀请函与 `build_skill_doc` 契约不变，与安装器写入的 `ui.lang` 偏好无缝衔接。 |
| `v1.5.6` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M04` 两阶段引导纯头鉴权、精确等值点火与 `rhk_*` HMAC 契约不变。 |
| `v1.5.6` | `PS03` | 安装/卸载/自解压外壳全链路双语化 | `S1, S5` | `M19`（`installer/install.ps1`、`installer/uninstall.ps1`）与 `M20`（`build_installer.ps1` 生成的 Install_GeminiPCCore.ps1 / GeminiPCCoreSetup.cs）统一接入三级语言解析（显式 `-Lang`/`--lang` → `ingress_prefs.json` `ui.lang` → Windows `CurrentUICulture`）、完整中英文文案及安装/卸载窗口右上角实时 `EN / 中文` 切换（零额外向导点击，显式切换同步持久化 `ui.lang`）。 |
| `v1.5.6` | `PS04` | CLIENT_SDK_VERSION 对齐 v1.5.6 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.5.6"`，保持纯标准库零内部依赖与全部安全不变量。 |
| `v1.5.6` | `PS05` | 闭世界治理对齐 v1.5.6 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件零新增）闭世界不变，同步 `E2`/`E3`/`library/cards/S5-desktop-carrier.md` 及全仓公开文档至 `v1.5.6`。 |
| `v1.5.6` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 33 项 / 7 分组热调 Schema 与 `M22` API 聚合拓扑不变。 |
| `v1.5.7` | `PS01` | 断连自动换钥与 50ms 快速关停 | `S2, S3, S4, S5` | `M15`（`server.py`）新增 `rotate_builtin_key()`（含 `POST /api/station/rotate-builtin-key`）、`stop_all_ingress()` 默认自动挡联动轮换内置访问密钥（可在热调切手动挡），并将回环与工位 HTTP 服务 `serve_forever` 收紧为 `poll_interval=0.05s`；`M16`（`run_core.py`）新增 `rotate-key` 与 `open` 子命令。 |
| `v1.5.7` | `PS02` | 外部未鉴权上游闭拒与本地单次票据 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）在 `external` 模式下通过 `_upstream_enforces_auth()` 阻止无鉴权上游被任意令牌穿透、将 `/api/panel` 与 `/api/ui` 纳入公网 `403`；`M15`（`ControlPlaneServer`）彻底停止在未鉴权 `GET /` HTML 中下发会话令牌，改用 30s 单次引导票据 `POST /api/panel/bootstrap-ticket` + `claim-ticket` 换取 `HttpOnly; SameSite=Strict` 会话 Cookie。 |
| `v1.5.7` | `PS03` | Win32 8.3 双边对称、全量操作日志与门面去黑话 | `S1, S5` | `M13`（`station/builtin_win_control.py`）在 `_is_under_dir`/`_check_write_protection`/`BuiltinFileTransferManager.__init__` 双边对称展开 Windows 8.3 长路径（根治长用户名 CI 漏洞）并新增 `rotate_access_token()`；`M04`/`M15`/`M18` 将弹窗冷却与日志解耦，全量记录每次 `tools/call` 与 `/files/*` 脱敏摘要；`M17`/`M18`/`M19` 补齐一次性票据解锁卡片与「更换密钥」按钮。 |
| `v1.5.7` | `PS04` | CLIENT_SDK_VERSION 对齐 v1.5.7 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.5.7"`，保持纯标准库零内部依赖与全部安全不变量。 |
| `v1.5.7` | `PS05` | 闭世界治理对齐与门面文档朴素化 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件零新增）闭世界不变，全面重写 `README.md`/`README.zh-CN.md`/`SECURITY.md` 与 Release 模板，去除晦涩黑话与零碎令牌前缀并修正文档事实误差，由 GitHub Actions 全绿自动发布。 |
| `v1.5.7` | `PS06` | 热调扩至 34 项（新增断连自动换钥开关） | `S2, S3, S4, S5` | `M21`（`core/tuning.py`）在 `station` 分组新增第 34 项热调参数 `station.auto_rotate_key_on_disconnect`（`bool`，默认 `True` 自动挡，关闭切手动挡），经 `M22` 实时推送至 `M15`。 |
| `v1.5.8` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持断连自动换钥、单次票据与 50ms 快速关停不变。 |
| `v1.5.8` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持外部未鉴权上游闭拒与本地单次票据会话 Cookie 边界不变。 |
| `v1.5.8` | `PS03` | 修复桌面启动器读取 cli_session.token 键名 | `S1, S5` | `M19`（`installer/open_panel.ps1`）修复解析 `state/cli_session.token` JSON 字段为 `$parsedTok.token`（对齐 `M16` `_write_cli_session_token`），确保桌面快捷方式与系统托盘一键免密直开控制台。 |
| `v1.5.8` | `PS04` | CLIENT_SDK_VERSION 对齐 v1.5.8 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.5.8"`。 |
| `v1.5.8` | `PS05` | 闭世界治理对齐 v1.5.8 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件）闭世界零扩张并补齐 `installer/open_panel.ps1` 回归测试。 |
| `v1.5.8` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 34 项热调与 `M22` API 聚合拓扑不变。 |
| `v1.5.9` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持运行体全部安全与连接边界不变。 |
| `v1.5.9` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持纯透传代理、单次票据会话与外部未鉴权上游闭拒不变。 |
| `v1.5.9` | `PS03` | 重绘清爽首页架构图与正式 Release 下载指引 | `S1, S5` | 重绘 `assets/architecture_hero.svg` 去除旧版本号与内部黑话，并在 `README.md`/`README.zh-CN.md` 顶部与 Release 发布模板中补齐正式版安装包直链、校验指南与文件说明表。 |
| `v1.5.9` | `PS04` | CLIENT_SDK_VERSION 对齐 v1.5.9 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.5.9"`。 |
| `v1.5.9` | `PS05` | 闭世界治理与门面协作模板朴素化 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件）闭世界零扩张，同步更新 `docs/INDEX.md`、`CONTRIBUTING.md` 及 Issue/PR 模板去除过时版本号与术语噪音。 |
| `v1.5.9` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 34 项热调与 `M22` API 聚合拓扑不变。 |
| `v1.6.0` | `PS01` | 注册免费路径补齐且不叠加冗余路由 | `S2, S3, S4, S5` | 落地“用户能注册成功即已完成路由，不作同义反复”原则：`M15`（`server.py`）`_detect_registered_direct_line()` + `start_fallback_cascade()` 在检测到已注册通道（`custom_domain` / `cloudflared` Named / `tailscale_funnel` 已登录 / `ngrok` 显式配置）时直接单线直连并置零收集窗，绝不叠加 `cloudflared` Quick 或 `ssh_backup`；`M08`（`ingress/line_tailscale_funnel.py`）补齐 `auth_url`、`funnel_enable_url` 解析与 Windows `stop()` 归属校验后显式 `funnel --https=<port> off` 清理；`M09`（`ingress/line_ngrok.py`）补齐 WinGet 安装路径、系统 `ngrok.yml` 布尔探测与 `ERR_NGROK_4018`/`105`/`334` 细化错误分类；`M05`（`ingress/readiness.py`）对 ngrok 域注入跳过提示头并修复 DoH+SNI 探活非 443 端口转发。 |
| `v1.6.0` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M04` 透明流式反代、公网 `403`、单次票据会话与外部未鉴权上游闭拒边界不变。 |
| `v1.6.0` | `PS03` | 控制台分区清晰化与抽屉一键开通引导 | `S1, S5` | `M17/M18`（`ui/index.html`、`ui/app.js`）与 `M11`（`ingress/guidance.py`）按「免注册免费」与「注册免费稳定固定域（单线直连，无需路由）」重构分区与平实标签，在已注册稳定通道连接后不再催促“补齐热备”，并为 Tailscale 抽屉提供可点击一键开启 Funnel / 登录链接及 ngrok 本机凭据提示；`M16`（`run_core.py`）同步单线直连 CLI 输出。 |
| `v1.6.0` | `PS04` | 客户端与邀请函原生适配 ngrok 跳过提示页 | `S1, S2, S3` | `M01`（`core/decision_kernel.py`）导出 `NGROK_HOST_SUFFIXES`；`M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.6.0"`、严格仅对 ngrok 域附加 `ngrok-skip-browser-warning: 1` 并补齐 `err_ngrok_3200` 离线特征；`M14`（`station/gemini_pc_adapter.py`）在邀请函与引导加载器同步附带该头并优化单线直连状态文案。 |
| `v1.6.0` | `PS05` | 闭世界治理与文档对齐 v1.6.0 | `S3, S4` | 保持 `M01–M23`（23 模块 / 31 文件）闭世界零扩张，同步更新 `README.md`、`README.zh-CN.md`、`assets/architecture_hero.svg`、`CHANGELOG.md`、`STATE.md`、`docs/INDEX.md` 正式启用「注册 + 免费」象限说明（保持平实零黑话）。 |
| `v1.6.0` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 34 项热调与 `M22` API 聚合拓扑不变。 |
| `v1.7.0` | `PS01` | 扩编第一梯队单线注册免费通道 M24/M25 | `S2, S3, S4, S5` | 经用户明确批准（方案 A），新增 AST 物理隔离模块 `M24`（`ingress/line_devtunnel.py`：Microsoft Dev Tunnels 独立 CLI，支持持久 `tunnel_id` + 固定本地端口并过滤 `-inspect.` 地址）与 `M25`（`ingress/line_zrok.py`：OpenZiti zrok 同时兼容 v1 保留共享与 v2 命名共享，5 GB/天免费大流量）；`M15`（`server.py`）将二者纳入 `_detect_registered_direct_line()` 严格单线直连不叠加冗余路由；`M05`（`ingress/readiness.py`）对 `.devtunnels.ms` 与 `.zrok.io` 精准注入跳过提示头。 |
| `v1.7.0` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M04` 透明流式反代、公网 `403`、单次票据会话与外部未鉴权上游闭拒边界不变。 |
| `v1.7.0` | `PS03` | 控制台与打包白名单纳入 Dev Tunnels 与 zrok | `S1, S5` | `M17/M18`（`ui/index.html`、`ui/app.js`）与 `M11`（`ingress/guidance.py`）补齐 Microsoft Dev Tunnels 与 zrok 卡片、配置抽屉与单线状态文案，并同步修正 ngrok 免费版最新配额说明（1 GB/月、20,000 请求/月、最多 3 并发）；`M20`（`build_installer.ps1`）将 `ingress/line_devtunnel.py` 与 `ingress/line_zrok.py` 纳入白名单。 |
| `v1.7.0` | `PS04` | 客户端 SDK 与邀请函适配 Dev Tunnels / zrok 跳过头 | `S1, S2, S3` | `M01`（`core/decision_kernel.py`）导出 `DEVTUNNEL_HOST_SUFFIXES` 与 `ZROK_HOST_SUFFIXES`；`M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.7.0"` 并严格按域名后缀附加 `X-Tunnel-Skip-AntiPhishing-Page: true` 与 `skip_zrok_interstitial: 1`；`M14`（`station/gemini_pc_adapter.py`）同步邀请函与引导加载器请求头。 |
| `v1.7.0` | `PS05` | 人工批准闭世界扩编至 M01–M25（25 模块 / 33 文件） | `S3, S4` | 经用户明确批准（方案 A），闭世界注册表 `library/MODULE_REGISTRY.json` 正式扩编为 `M01–M25`（25 模块 / 33 文件），同步升级 `README.md`、`README.zh-CN.md`、`CHANGELOG.md`、`STATE.md`、`docs/INDEX.md`、`assets/architecture_hero.svg` 完整呈现 4 大第一梯队免费注册单线方案。 |
| `v1.7.0` | `PS06` | ApiHub 接入 M24/M25 节点与关系边 | `S2, S3, S4, S5` | `M15`/`M22`（`core/api_hub.py`）将 `ingress.devtunnel`（`M24`）与 `ingress.zrok`（`M25`）纳入模块拓扑节点与契约边管理，保持 `M21` 34 项热调 Schema 不变。 |
| `v1.8.0` | `PS01` | 断连释放锁存与 agy_cli 状态遥测 | `S2, S3, S4, S5` | `M15`（`server.py`）在 `stop_all_ingress()` 断连公网时联动释放 `M28` 全部键鼠锁存并在 `overview().station.agy_cli` 暴露零密钥本地 `agy` CLI 安装与运行任务摘要，保持 7 通道隔离与注册直连单线规则不变。 |
| `v1.8.0` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M04` 透明流式反代、公网 `403`、单次票据会话与外部未鉴权上游闭拒边界不变，支撑 14 工具 MCP 透传与零依赖 PNG 截图包体受控在 `4 MiB` 限额内。 |
| `v1.8.0` | `PS03` | 补全电脑控制银/金双轨模块 M26–M29 与 14 工具 | `S1, S5` | 经用户明确批准：将内置电脑控制按职责拆分为 4 个零第三方依赖正交模块——银路线无头基础 `M26`（`station/file_ops.py`：`FileEdit`、多模式 `FileSearch`、`TxSnapshotStore` 预写快照与 `Rollback`）、`M27`（`station/shell_ops.py`：共享 Job Object 与异步 `ShellTask`/`ShellTaskKill`）、银路线原生 GUI `M28`（`station/desktop_ops.py`：多屏 DPI/资源/端口/进程、无遮挡纯标准库 PNG 截图、按需 `.NET UIA`、键鼠/剪贴板与 `<=15s` 锁存看门狗），以及金路线 `M29`（`station/agy_cli.py`：`AgyDelegate` 异步调用本地 `agy -p --output-format stream-json` 复用用户本机 Antigravity 插件链）；`M13` 新增事务性 `Batch` 并统一在 `stop()` 清理锁存与后台任务；`M20`（`build_installer.ps1`）将 `M26–M29` 纳入打包白名单。 |
| `v1.8.0` | `PS04` | 客户端 SDK 与技能文档适配 14 工具与只读幂等白名单 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.8.0"` 并将只读工具调用（`ShellTask`、`Rollback(list)`、`AgyDelegate(status/list/poll)`）纳入 `_is_idempotent_mcp_call()` 安全切线/回切集合；`M14`（`station/gemini_pc_adapter.py`）在鉴权后中英文技能文档同步展示银路线 13 工具与金路线 `AgyDelegate`。 |
| `v1.8.0` | `PS05` | 人工批准闭世界扩编至 M01–M29（29 模块 / 37 文件） | `S3, S4` | 经用户明确批准，闭世界注册表 `library/MODULE_REGISTRY.json` 正式扩编为 `M01–M29`（29 模块 / 37 文件），同步升级 `README.md`、`README.zh-CN.md`、`CHANGELOG.md`、`STATE.md`、`docs/INDEX.md`、`assets/architecture_hero.svg` 完整呈现银/金双轨电脑控制能力。 |
| `v1.8.0` | `PS06` | 热调扩至 37 项并注册 M26–M29 ApiHub 拓扑节点 | `S2, S3, S4, S5` | `M21`（`core/tuning.py`）在 `station` 分组新增 3 项热调参数（`station.agy_default_mode`、`station.agy_default_timeout_s`、`station.agy_allow_skip_permissions`，总计 37 项 / 7 分组）并增加 `agy_default_mode` 枚举不变量校验；`M15`/`M22`（`core/api_hub.py`）注册 `station.file_ops`/`shell_ops`/`desktop_ops`/`agy_cli` 节点与显式 `station_dispatch`/`tuning_push` 契约边。 |
| `v1.9.0` | `PS01` | 浏览器扩展本地配对端点与 CLI browser-token | `S2, S3, S4, S5` | `M15`（`server.py`）在 `overview().station.browser` 暴露零密钥双轨浏览器状态，并通过 6 重回环零信任暴露 `GET /api/browser/extension` 与 `POST /api/browser/extension/rotate-token`；`M16`（`run_core.py`）新增 `browser-token [--rotate]` 子命令实现纯命令行一键配对扩展。 |
| `v1.9.0` | `PS02` | bext_* 单源脱敏与 /api/browser 公网 403 | `S2, S3, S4, S5` | `M03`（`core/config_redact.py`）将 `bext` 纳入 `SECRET_TOKEN_PREFIXES` 单源词表实现全链路与中继禁泄防线；`M04`（`ingress/proxy_listener.py`）将 `/api/browser` 纳入 `PUBLIC_ADMIN_DENY_PREFIXES` 公网硬拒 `403`。 |
| `v1.9.0` | `PS03` | 补全网页控制双轨支柱 M30–M33 与第 15 工具 Browser | `S1, S5` | 经用户明确批准：新增共享纯标准库 RFC 6455 WebSocket 内核 `M30`（`station/ws_core.py`：客户端 + 回环防跨站服务端）、银路线直接 CDP 控制 `M31`（`station/browser_cdp.py`：隔离配置 + 三层 SSRF 防护 + `<untrusted_web_content>` 信封 + 原生 JPEG 截图）、金路线 MV3 扩展桥接 `M32`（`station/browser_ext_bridge.py`：正交 `bext_*` 配对令牌 + 人工 Pause 尊重）及专属轻量 MV3 扩展包 `M33`（`browser_extension/` 4 文件：蓝色标签组授权 + 静默 DOM + 按需 CDP）；`M13` 暴露第 15 工具 `Browser`（`auto` 金优先、银兜底）且 `M20`（`build_installer.ps1`）将 `M30–M33` 纳入白名单并同步 `bext` 零密钥扫描。 |
| `v1.9.0` | `PS04` | 客户端 SDK 与技能文档适配 Browser 只读幂等白名单 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.9.0"` 并将 `Browser(status/tabs/observe)` 纳入 `_is_idempotent_mcp_call()` 安全切线集合；`M14`（`station/gemini_pc_adapter.py`）在鉴权后中英文技能文档同步说明双轨网页控制能力。 |
| `v1.9.0` | `PS05` | 人工批准闭世界扩编至 M01–M33（33 模块 / 44 文件） | `S3, S4` | 经用户明确批准，闭世界注册表 `library/MODULE_REGISTRY.json` 纳入 `browser_extension` 覆盖根并正式扩编为 `M01–M33`（33 模块 / 44 文件），同步升级中英文公开文档、架构图与更新日志，正式完成「公网穿透 × 电脑控制 × 网页控制」完整 3×2 银/金纯单质体系。 |
| `v1.9.0` | `PS06` | 热调扩至 41 项 / 8 分组并注册 M30–M32 拓扑边 | `S2, S3, S4, S5` | `M21`（`core/tuning.py`）新增 `browser` 分组 4 项热调参数（`browser.default_route`/`cdp_port`/`ext_ws_port`/`allow_private_urls`，总计 41 项 / 8 分组）及 `default_route` 不变量；`M15`/`M22`（`core/api_hub.py`）注册 `station.ws_core`/`browser_cdp`/`browser_ext` 节点与 `station_dispatch`/`transport_share`/`tuning_push` 边；`M18`（`ui/app.js`）同步 `browser` 分组双语标签。 |
| `v1.9.1` | `PS01` | 契约对齐 | `S2, S3, S4, S5` | 保持 7 通道隔离、单线注册直连、`/api/browser/extension` 与 CLI `browser-token` 契约不变。 |
| `v1.9.1` | `PS02` | 契约对齐 | `S2, S3, S4, S5` | 保持 `bext_*` 单源脱敏与 `/api/browser` 公网 `403` 边界不变。 |
| `v1.9.1` | `PS03` | 修复安装脚本同步拷贝 browser_extension 扩展目录 | `S1, S5` | `M19`（`installer/install.ps1`）将 `browser_extension` 加入 `$copyDirs` 安装拷贝清单，确保单文件安装包运行后 `%LOCALAPPDATA%\GeminiPCCore\app\browser_extension` 开箱就绪并补齐回归单测。 |
| `v1.9.1` | `PS04` | CLIENT_SDK_VERSION 对齐 v1.9.1 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.9.1"`。 |
| `v1.9.1` | `PS05` | 闭世界治理对齐 v1.9.1 | `S3, S4` | 保持 `M01–M33`（33 模块 / 44 文件）闭世界零扩张并同步 `CHANGELOG.md`/`STATE.md`/`docs/INDEX.md`。 |
| `v1.9.1` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 41 项 / 8 分组热调与 `M22` `ApiHub` 拓扑不变。 |
| `v1.9.2` | `PS01` | 持久化审计状态与包体字节数 | `S2, S3, S4, S5` | `M15`（`server.py`）将 `_record_agent_activity` 与 `_load_agent_access_log` 升级为 Fail-Closed 审计：除纯发现类只读 RPC 外一切已鉴权 `POST /mcp`（含超长包体、未解析载荷与 JSON-RPC 批数组）一律持久化至 `state/agent_access_log.json`（保留 `status` 与 `body_bytes` 且绝不借用上一请求的 `rpc_method` 污染当前条目）。 |
| `v1.9.2` | `PS02` | 根治 16 KiB 审计漏记绕过与 504 超时补记 | `S2, S3, S4, S5` | `M04`（`ingress/proxy_listener.py`）彻底移除 `/mcp` 与 `/files/upload/init` 的 `<=16384` 字节审计解析上限（依赖框架已严格限制 `<= max_body_bytes`），新增覆盖全部 15 工具且自动展开 `Batch` 内层步骤与 JSON-RPC 2.0 批数组的 `_summarize_tool_call()`，对非 JSON/缺 `method` 载荷 Fail-Closed 记录脱敏前缀与字节数，并在发后上游 `TimeoutError`（`504`）分支同样补记审计条目（标注 `timeout:504`）。 |
| `v1.9.2` | `PS03` | 控制台适配未解析/批处理审计标签 | `S1, S5` | `M18`（`ui/app.js`）为接入记录面板补齐 `mcp_unparsed` 与 `mcp_call` 中英文标签，确保异常/未解析请求在本地控制台清晰可见。 |
| `v1.9.2` | `PS04` | CLIENT_SDK_VERSION 对齐 v1.9.2 | `S1, S2, S3` | `M23`（`station/gpc_client.py`）同步 `CLIENT_SDK_VERSION = "1.9.2"`。 |
| `v1.9.2` | `PS05` | 闭世界治理对齐 v1.9.2 | `S3, S4` | 保持 `M01–M33`（33 模块 / 44 文件）闭世界零扩张，新增 `>16 KiB` 空格填充 `Shell`/`FileWrite`/`Batch`/未解析载荷/`504` 超时全量回归单测并同步公开文档与安全声明。 |
| `v1.9.2` | `PS06` | 契约对齐 | `S2, S3, S4, S5` | 保持 `M21` 41 项 / 8 分组热调与 `M22` `ApiHub` 拓扑不变。 |
