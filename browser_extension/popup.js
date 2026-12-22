/* Gemini PC Core Browser Bridge — MV3 Popup Script (Zero inline JS, M33) */

const isEn = !String(navigator.language || "zh").toLowerCase().startsWith("zh");

const STR = isEn
  ? {
      hdrTitle: "Gemini PC Core Bridge",
      online: "Connected",
      paused: "Paused",
      offline: "Offline",
      addCur: "Authorize Current Tab (Blue Group)",
      rmCur: "Remove Current Tab Authorization",
      nonWeb: "Open an http/https webpage to authorize",
      lblPause: "Pause Remote Control",
      descPause: "Immediately block all incoming browser commands until resumed",
      lblUnrestricted: "All Regular Tabs Mode",
      descUnrestricted: "Allow all normal http/https tabs without adding to blue group",
      lblCdp: "On-Demand CDP Mode",
      descCdp: "Attach chrome.debugger only when eval_js or raw CDP is requested",
      lblAuthTabs: "Authorized Tabs",
      revokeAll: "Revoke All",
      lblConn: "Local Bridge Pairing (127.0.0.1)",
      tokenPh: "Paste local pairing token (from Console or run_core.py browser-token)",
      saveConn: "Save & Reconnect",
      saved: "Saved — connecting to local core...",
      noTabs: "No authorized tabs yet.",
      remove: "Remove",
      needToken: "Enter your local pairing token to connect.",
    }
  : {
      hdrTitle: "Gemini PC Core 浏览器桥接",
      online: "已连接",
      paused: "已暂停",
      offline: "未连接",
      addCur: "加入蓝色授权组",
      rmCur: "取消当前页授权",
      nonWeb: "请先切换到普通 http/https 网页",
      lblPause: "暂停远程操控",
      descPause: "开启后立即拦截一切网页指令，随时恢复",
      lblUnrestricted: "全标签放行模式",
      descUnrestricted: "放开所有普通网页标签，无需逐个加入蓝色组",
      lblCdp: "按需 CDP 深度调试",
      descCdp: "仅在需要执行 JS 或原始 CDP 指令时挂载调试器",
      lblAuthTabs: "已授权标签页",
      revokeAll: "全部取消",
      lblConn: "本地配对设置（127.0.0.1）",
      tokenPh: "粘贴本地扩展配对令牌（控制台或 run_core.py browser-token 获取）",
      saveConn: "保存并重连",
      saved: "已保存，正在重连本机内核...",
      noTabs: "暂无已授权标签页。",
      remove: "移除",
      needToken: "请先在下方展开并填写本地配对令牌。",
    };

function $(id) {
  return document.getElementById(id);
}

function applyLabels() {
  $("hdrTitle").textContent = STR.hdrTitle;
  $("lblPause").textContent = STR.lblPause;
  $("descPause").textContent = STR.descPause;
  $("lblUnrestricted").textContent = STR.lblUnrestricted;
  $("descUnrestricted").textContent = STR.descUnrestricted;
  $("lblCdp").textContent = STR.lblCdp;
  $("descCdp").textContent = STR.descCdp;
  $("lblAuthTabs").textContent = STR.lblAuthTabs;
  $("revokeAllBtn").textContent = STR.revokeAll;
  $("lblConn").textContent = STR.lblConn;
  $("tokenInput").placeholder = STR.tokenPh;
  $("saveConnBtn").textContent = STR.saveConn;
}

async function refresh() {
  const st = await chrome.runtime.sendMessage({ type: "get_popup_state" });
  if (!st) return;

  const pill = $("statusPill");
  pill.className = "pill";
  if (st.paused) {
    pill.textContent = STR.paused;
    pill.classList.add("paused");
  } else if (st.connected) {
    pill.textContent = STR.online;
    pill.classList.add("online");
  } else {
    pill.textContent = STR.offline;
    pill.classList.add("offline");
  }

  $("feedback").textContent = !st.hasToken ? STR.needToken : st.lastError || "";
  if (!st.hasToken) $("connDetails").open = true;

  $("pauseChk").checked = Boolean(st.paused);
  $("unrestrictedChk").checked = Boolean(st.unrestrictedMode);
  $("cdpChk").checked = Boolean(st.cdpMode);
  $("wsPortInput").value = String(st.wsPort || 18098);

  const cur = st.currentTab;
  $("curTitle").textContent = cur && cur.title ? cur.title : "-";
  $("curUrl").textContent = cur && cur.url ? cur.url : "-";
  const btn = $("toggleCurBtn");
  if (!cur || !cur.controllable) {
    btn.disabled = true;
    btn.textContent = STR.nonWeb;
    btn.className = "btn-outline";
  } else {
    btn.disabled = false;
    btn.textContent = cur.authorized && !st.unrestrictedMode ? STR.rmCur : STR.addCur;
    btn.className = cur.authorized && !st.unrestrictedMode ? "btn-warn" : "btn-primary";
  }

  const tabs = Array.isArray(st.authorizedTabs) ? st.authorizedTabs : [];
  $("authCount").textContent = String(tabs.length);
  const list = $("authList");
  list.textContent = "";
  if (tabs.length === 0) {
    const empty = document.createElement("div");
    empty.className = "meta";
    empty.textContent = STR.noTabs;
    list.appendChild(empty);
  } else {
    for (const t of tabs) {
      const row = document.createElement("div");
      row.className = "item";
      const titleSpan = document.createElement("span");
      titleSpan.className = "item-title";
      titleSpan.textContent = t.title || t.url || String(t.tab_id);
      row.appendChild(titleSpan);
      if (!st.unrestrictedMode) {
        const rm = document.createElement("button");
        rm.className = "btn-outline";
        rm.type = "button";
        rm.textContent = STR.remove;
        rm.addEventListener("click", async () => {
          await chrome.runtime.sendMessage({ type: "remove_tab", tabId: t.tab_id });
          await refresh();
        });
        row.appendChild(rm);
      }
      list.appendChild(row);
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  applyLabels();
  refresh();

  $("toggleCurBtn").addEventListener("click", async () => {
    await chrome.runtime.sendMessage({ type: "toggle_current_tab" });
    await refresh();
  });

  $("revokeAllBtn").addEventListener("click", async () => {
    await chrome.runtime.sendMessage({ type: "revoke_all" });
    await refresh();
  });

  for (const id of ["pauseChk", "unrestrictedChk", "cdpChk"]) {
    $(id).addEventListener("change", async () => {
      await chrome.runtime.sendMessage({
        type: "update_flags",
        paused: $("pauseChk").checked,
        unrestrictedMode: $("unrestrictedChk").checked,
        cdpMode: $("cdpChk").checked,
      });
      await refresh();
    });
  }

  $("saveConnBtn").addEventListener("click", async () => {
    await chrome.runtime.sendMessage({
      type: "save_connection",
      wsPort: Number($("wsPortInput").value || 18098),
      token: $("tokenInput").value.trim(),
    });
    $("tokenInput").value = "";
    $("feedback").textContent = STR.saved;
    setTimeout(refresh, 700);
  });
});
