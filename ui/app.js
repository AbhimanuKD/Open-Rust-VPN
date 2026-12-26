const labels = {
  connect: "Connect",
  connecting: "Connecting…",
  disconnect: "Disconnect",
  statusOff: "Not connected",
  statusConnecting: "Finding best free engine…",
};

const engineByMode = {
  auto: { name: "VPN Gate (simulated failover)", privacy: "Low", ip: "203.0.113.10", down: 38.4, up: 14.2, ping: 48, warn: true },
  private: { name: "Riseup / Bitmask (simulated)", privacy: "High", ip: "198.51.100.24", down: 24.1, up: 11.6, ping: 62, warn: false },
  country: { name: "VPN Gate (simulated)", privacy: "Low", ip: "203.0.113.10", down: 41.8, up: 15.0, ping: 44, warn: true },
  bypass: { name: "Tor (simulated)", privacy: "High", ip: "192.0.2.88", down: 3.2, up: 1.4, ping: 245, warn: false }
};

let mode = "auto";
let state = "off";
let timer = null;
let meterTimer = null;
let connectAttemptId = 0;
let backendOnline = false;
let liveMode = false;
const downHistory = Array(20).fill(0);
const upHistory = Array(20).fill(0);

const modePill = document.getElementById("modePill");
const checkIpBtn = document.getElementById("checkIpBtn");
const getWarpLink = document.getElementById("getWarpLink");
const securityResult = document.getElementById("securityResult");

const connectBtn = document.getElementById("connectBtn");
const connectLabel = document.getElementById("connectLabel");
const statusText = document.getElementById("statusText");
const engineBadge = document.getElementById("engineBadge");
const publicIp = document.getElementById("publicIp");
const privacyMeter = document.getElementById("privacyMeter");
const downSpeed = document.getElementById("downSpeed");
const upSpeed = document.getElementById("upSpeed");
const pingValue = document.getElementById("pingValue");
const pingBadge = document.getElementById("pingBadge");
const downBar = document.getElementById("downBar");
const upBar = document.getElementById("upBar");
const pingBar = document.getElementById("pingBar");
const downLine = document.getElementById("downLine");
const upLine = document.getElementById("upLine");
const bottomTrayBar = document.getElementById("bottomTrayBar");
const taskMgrStrip = document.getElementById("taskMgrStrip");
const tmRx = document.getElementById("tmRx");
const tmTx = document.getElementById("tmTx");
const tmRelays = document.getElementById("tmRelays");
const tmUptime = document.getElementById("tmUptime");
const liveMonitorToggle = document.getElementById("liveMonitorToggle");
const clearCacheBtn = document.getElementById("clearCacheBtn");
const clearCacheStatus = document.getElementById("clearCacheStatus");
const warningBanner = document.getElementById("warningBanner");
const countrySelect = document.getElementById("countrySelect");
const ksPill = document.getElementById("ksPill");
const killSwitchToggle = document.getElementById("killSwitchToggle");

let monitorTimer = null;
let liveMonitorEnabled = true;
try {
  const saved = localStorage.getItem("live_monitor_enabled");
  if (saved !== null) liveMonitorEnabled = saved !== "false";
} catch {
  // Ignore storage restrictions.
}
if (liveMonitorToggle) liveMonitorToggle.checked = liveMonitorEnabled;

function formatUptime(secs) {
  const s = Math.max(0, Math.floor(Number(secs) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

async function pollLiveMonitor() {
  if (!backendOnline || !liveMonitorEnabled) return;
  try {
    const res = await fetch("/api/monitor");
    if (!res.ok) return;
    const m = await res.json();
    if (!m || !m.ok) return;
    if (tmRx) tmRx.textContent = `${Number(m.total_rx_mb || 0).toFixed(1)} MB`;
    if (tmTx) tmTx.textContent = `${Number(m.total_tx_mb || 0).toFixed(1)} MB`;
    if (tmRelays) tmRelays.textContent = String(m.relay_count || 0);
    if (tmUptime) tmUptime.textContent = formatUptime(m.uptime_secs);
    updateSpeedMeter(
      Number(m.down_mbps || 0),
      Number(m.up_mbps || 0),
      Number(m.ping_ms || 0)
    );
  } catch {
    // Ignore transient loopback fetch errors.
  }
}

function startMonitorPolling() {
  if (monitorTimer) clearInterval(monitorTimer);
  if (bottomTrayBar) bottomTrayBar.classList.toggle("hidden", !liveMonitorEnabled);
  if (taskMgrStrip) taskMgrStrip.classList.toggle("hidden", !liveMonitorEnabled);
  if (!liveMonitorEnabled || !backendOnline) return;
  pollLiveMonitor();
  monitorTimer = setInterval(pollLiveMonitor, 1000);
}

function toPoints(series, maxVal) {
  const step = 320 / (series.length - 1);
  return series
    .map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (42 - Math.min(1, v / maxVal) * 38).toFixed(1);
      return `${x},${y}`;
    })
    .join(" ");
}

function updateSpeedMeter(down, up, ping) {
  downSpeed.textContent = `${down.toFixed(1)} Mbps`;
  upSpeed.textContent = `${up.toFixed(1)} Mbps`;
  pingValue.textContent = ping > 0 ? `${Math.round(ping)} ms` : "— ms";
  pingBadge.textContent = ping > 0 ? `Ping: ${Math.round(ping)} ms` : "Ping: — ms";

  downBar.style.width = `${Math.min(100, (down / 60) * 100).toFixed(1)}%`;
  upBar.style.width = `${Math.min(100, (up / 30) * 100).toFixed(1)}%`;
  pingBar.style.width = ping > 0 ? `${Math.min(100, (ping / 300) * 100).toFixed(1)}%` : "0%";

  downHistory.shift();
  downHistory.push(down);
  upHistory.shift();
  upHistory.push(up);
  downLine.setAttribute("points", toPoints(downHistory, 60));
  upLine.setAttribute("points", toPoints(upHistory, 60));
}

function stopSpeedMeter() {
  if (meterTimer) {
    clearInterval(meterTimer);
    meterTimer = null;
  }
  downHistory.fill(0);
  upHistory.fill(0);
  updateSpeedMeter(0, 0, 0);
}

function startSpeedMeter() {
  if (meterTimer) clearInterval(meterTimer);
  // When connected to the live Rust backend with Live Task Manager Monitor enabled,
  // `/api/monitor` feeds real netstat speeds & TCP ping every 1s.
  if (backendOnline && liveMonitorEnabled) {
    startMonitorPolling();
    return;
  }
  const tick = () => {
    const base = engineByMode[mode];
    const d = Math.max(0.4, base.down + (Math.random() - 0.5) * (base.down * 0.25));
    const u = Math.max(0.2, base.up + (Math.random() - 0.5) * (base.up * 0.28));
    const p = Math.max(12, base.ping + (Math.random() - 0.5) * 14);
    updateSpeedMeter(d, u, p);
  };
  tick();
  meterTimer = setInterval(tick, 1000);
}

async function syncBackendStatus() {
  if (!window.location.protocol.startsWith("http")) return;
  try {
    const res = await fetch("/api/status");
    if (!res.ok) return;
    const data = await res.json();
    backendOnline = true;
    liveMode = Boolean(data.live_mode);
    if (liveMode) {
      modePill.textContent = "Ready · Real VPN";
      modePill.classList.add("live");
      getWarpLink.classList.add("hidden");
    } else {
      modePill.textContent = "Starting up…";
      modePill.classList.remove("live");
      getWarpLink.classList.remove("hidden");
      setTimeout(syncBackendStatus, 2500);
    }
    if (Array.isArray(data.countries) && data.countries.length > 0) {
      const prev = countrySelect.value;
      countrySelect.replaceChildren();
      for (const c of data.countries) {
        const opt = document.createElement("option");
        opt.value = String(c.code || "");
        const parts = [`${c.code}`, `${c.server_count} relays`];
        if (typeof c.best_speed_mbps === "number" && c.best_speed_mbps > 0) {
          parts.push(`${Math.round(c.best_speed_mbps)} Mbps`);
        }
        if (typeof c.best_ping_ms === "number" && c.best_ping_ms > 0) {
          parts.push(`${c.best_ping_ms} ms`);
        }
        opt.textContent = `${c.name} (${parts.join(" · ")})`;
        countrySelect.appendChild(opt);
      }
      if (data.countries.some((c) => c.code === prev)) countrySelect.value = prev;
    }
    if (data.connected) {
      state = "connected";
      renderConnectedFrom(
        data.engine,
        data.privacy,
        data.country,
        Boolean(data.warning),
        Boolean(data.live_connected)
      );
    } else if (state === "connected") {
      resetUI();
    }
    startMonitorPolling();
  } catch {
    backendOnline = false;
  }
}

function renderConnectedFrom(engineName, privacy, country, warn, isLive = false) {
  const info = engineByMode[mode];
  connectBtn.className = "connect-btn connected";
  connectBtn.setAttribute("aria-pressed", "true");
  connectLabel.textContent = labels.disconnect;
  statusText.textContent = isLive
    ? `LIVE · Connected to ${country}`
    : `Simulated: ${country} (not live traffic)`;
  engineBadge.textContent = `Engine: ${engineName}`;
  publicIp.textContent = isLive ? "Verifying real IP…" : `Test IP: ${info.ip} (${country})`;
  privacyMeter.textContent = privacy;
  privacyMeter.className = `privacy-${String(privacy).toLowerCase()}`;
  downSpeed.textContent = `${info.down.toFixed(1)} Mbps`;
  upSpeed.textContent = `${info.up.toFixed(1)} Mbps`;
  warningBanner.classList.toggle("hidden", !warn);
  startSpeedMeter();
  if (isLive) {
    checkIpBtn.click();
  }
}

function renderConnected() {
  const info = engineByMode[mode];
  const country = countrySelect.value;
  renderConnectedFrom(info.name, info.privacy, country, info.warn);
}

function resetUI() {
  if (timer) clearTimeout(timer);
  state = "off";
  connectBtn.className = "connect-btn off";
  connectBtn.setAttribute("aria-pressed", "false");
  connectLabel.textContent = labels.connect;
  statusText.textContent = labels.statusOff;
  engineBadge.textContent = "Engine: —";
  publicIp.textContent = "Local Network";
  privacyMeter.textContent = "—";
  privacyMeter.className = "privacy-neutral";
  stopSpeedMeter();
  warningBanner.classList.add("hidden");
}

connectBtn.addEventListener("click", async () => {
  if (state === "off") {
    const attemptId = ++connectAttemptId;
    state = "connecting";
    connectBtn.className = "connect-btn connecting";
    connectLabel.textContent = labels.connecting;
    statusText.textContent = labels.statusConnecting;
    if (backendOnline) {
      try {
        const res = await fetch("/api/connect", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode, country: countrySelect.value }),
        });
        if (attemptId !== connectAttemptId) return;
        if (!res.ok) {
          let errMsg = `Server returned HTTP ${res.status}.`;
          try {
            const errBody = await res.json();
            if (errBody && errBody.error) errMsg = errBody.error;
          } catch {
            // Plain-text HTTP error response (e.g. 403/408/413).
          }
          resetUI();
          statusText.textContent = errMsg;
          return;
        }
        const data = await res.json();
        if (attemptId !== connectAttemptId) return;
        if (data.ok) {
          state = "connected";
          renderConnectedFrom(
            data.engine,
            data.privacy,
            data.country,
            Boolean(data.warning),
            Boolean(data.live)
          );
          return;
        }
        resetUI();
        statusText.textContent = data.cancelled
          ? labels.statusOff
          : data.error || "Connection failed.";
        return;
      } catch {
        if (attemptId !== connectAttemptId) return;
        // Fall through to client-side simulation.
      }
    }
    timer = setTimeout(() => {
      if (attemptId !== connectAttemptId) return;
      state = "connected";
      renderConnected();
    }, 650);
  } else {
    // Works for both "connected" and "connecting" states: cancel any in-flight connect,
    // immediately update the UI to disconnected, and force-drop the backend tunnel with a 4s timeout.
    connectAttemptId++;
    resetUI();
    connectBtn.disabled = true;
    const ctrl = new AbortController();
    const abortTimer = setTimeout(() => ctrl.abort(), 4000);
    try {
      if (backendOnline) {
        await fetch("/api/disconnect", {
          method: "POST",
          signal: ctrl.signal,
        }).catch(() => {});
      }
    } finally {
      clearTimeout(abortTimer);
      connectBtn.disabled = false;
      resetUI();
    }
  }
});

document.querySelectorAll(".mode-tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".mode-tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    mode = tab.dataset.mode;
    if (state === "connected") renderConnected();
  });
});

const settingsModal = document.getElementById("settingsModal");

document.getElementById("settingsBtn").addEventListener("click", () => {
  settingsModal.classList.remove("hidden");
});

document.getElementById("closeSettings").addEventListener("click", () => {
  settingsModal.classList.add("hidden");
});

settingsModal.addEventListener("click", (e) => {
  if (e.target === settingsModal) {
    settingsModal.classList.add("hidden");
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !settingsModal.classList.contains("hidden")) {
    settingsModal.classList.add("hidden");
  }
});

killSwitchToggle.addEventListener("change", () => {
  const on = killSwitchToggle.checked;
  ksPill.textContent = on ? "● Kill Switch ON" : "○ Kill Switch OFF";
  ksPill.classList.toggle("off", !on);
});

document.getElementById("resetBtn").addEventListener("click", async () => {
  if (backendOnline) {
    await fetch("/api/emergency-reset", { method: "POST" }).catch(() => {});
  }
  resetUI();
  killSwitchToggle.checked = false;
  ksPill.textContent = "○ Reset Complete";
  ksPill.classList.add("off");
});

countrySelect.addEventListener("change", () => {
  if (state === "connected") renderConnected();
});

const autoUpdateToggle = document.getElementById("autoUpdateToggle");
const updateModeHint = document.getElementById("updateModeHint");
const checkUpdateBtn = document.getElementById("checkUpdateBtn");
const downloadUpdateBtn = document.getElementById("downloadUpdateBtn");
const updateStatus = document.getElementById("updateStatus");
const autoConnectToggle = document.getElementById("autoConnectToggle");
const publicNodesToggle = document.getElementById("publicNodesToggle");
let pendingDownloadUrl = null;

function refreshUpdateHint() {
  updateModeHint.textContent = autoUpdateToggle.checked
    ? "ON: checks & downloads updates automatically"
    : "OFF: manual mode — click Check for Updates";
}

async function saveSettings() {
  refreshUpdateHint();
  if (!backendOnline) return;
  await fetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      kill_switch: killSwitchToggle.checked,
      auto_connect: autoConnectToggle.checked,
      allow_public_nodes: publicNodesToggle.checked,
      auto_update: autoUpdateToggle.checked,
    }),
  }).catch(() => {});
}

async function loadSettings() {
  if (!backendOnline) return;
  try {
    const res = await fetch("/api/settings");
    if (!res.ok) return;
    const data = await res.json();
    if (data.ok && data.settings) {
      killSwitchToggle.checked = Boolean(data.settings.kill_switch);
      autoConnectToggle.checked = Boolean(data.settings.auto_connect);
      publicNodesToggle.checked = Boolean(data.settings.allow_public_nodes);
      autoUpdateToggle.checked = data.settings.auto_update !== false;
      ksPill.textContent = killSwitchToggle.checked ? "● Kill Switch ON" : "○ Kill Switch OFF";
      ksPill.classList.toggle("off", !killSwitchToggle.checked);
      refreshUpdateHint();
      if (autoUpdateToggle.checked) {
        setTimeout(() => checkForUpdates(true), 3500);
      }
    }
  } catch {
    // Keep UI defaults when offline.
  }
}

async function downloadPendingUpdate() {
  if (!pendingDownloadUrl || !backendOnline) return;
  downloadUpdateBtn.disabled = true;
  updateStatus.textContent = "Downloading update from GitHub…";
  try {
    const res = await fetch("/api/download-update", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ download_url: pendingDownloadUrl }),
    });
    if (!res.ok) {
      updateStatus.textContent = `Download failed: HTTP ${res.status}.`;
      return;
    }
    const data = await res.json();
    if (data.ok) {
      updateStatus.textContent = `Downloaded to ${data.saved_to} — restart to use new build.`;
      downloadUpdateBtn.classList.add("hidden");
    } else {
      updateStatus.textContent = `Download failed: ${data.error}`;
    }
  } catch {
    updateStatus.textContent = "Could not download update right now.";
  } finally {
    downloadUpdateBtn.disabled = false;
  }
}

async function checkForUpdates(autoTriggered = false) {
  if (!backendOnline) {
    updateStatus.textContent = "Start OpenRustVPN.exe to check GitHub Releases.";
    return;
  }
  checkUpdateBtn.disabled = true;
  updateStatus.textContent = autoTriggered ? "Auto-checking for updates…" : "Checking GitHub Releases…";
  downloadUpdateBtn.classList.add("hidden");
  pendingDownloadUrl = null;
  try {
    const res = await fetch("/api/check-update", { method: "POST" });
    if (!res.ok) {
      updateStatus.textContent = `Could not check for updates (HTTP ${res.status}).`;
      return;
    }
    const data = await res.json();
    if (!data.ok) {
      updateStatus.textContent = data.error || "Could not check for updates.";
      return;
    }
    const info = data.info;
    if (info.update_available) {
      updateStatus.textContent = `Update available: ${info.latest_version} (current v${info.current_version})`;
      if (info.download_url) {
        pendingDownloadUrl = info.download_url;
        downloadUpdateBtn.classList.remove("hidden");
        if (autoTriggered && autoUpdateToggle.checked) {
          await downloadPendingUpdate();
        }
      }
    } else if (info.notes && info.notes.includes("No GitHub release")) {
      updateStatus.textContent = `v${info.current_version} installed — no GitHub release published yet.`;
    } else {
      updateStatus.textContent = `Up to date (v${info.current_version}).`;
    }
  } catch {
    updateStatus.textContent = "Could not reach GitHub Releases.";
  } finally {
    checkUpdateBtn.disabled = false;
  }
}

[killSwitchToggle, autoConnectToggle, publicNodesToggle, autoUpdateToggle].forEach((el) => {
  el.addEventListener("change", saveSettings);
});
checkUpdateBtn.addEventListener("click", () => checkForUpdates(false));
downloadUpdateBtn.addEventListener("click", downloadPendingUpdate);

checkIpBtn.addEventListener("click", async () => {
  if (!backendOnline) {
    securityResult.textContent = "Start OpenRustVPN.exe to run a live Cloudflare security check.";
    securityResult.classList.remove("hidden", "protected");
    return;
  }
  checkIpBtn.disabled = true;
  securityResult.textContent = "Checking Cloudflare trace…";
  securityResult.classList.remove("hidden", "protected");
  try {
    const res = await fetch("/api/security-check");
    if (!res.ok) {
      securityResult.textContent = `Check failed (HTTP ${res.status}).`;
      return;
    }
    const data = await res.json();
    if (!data.ok) {
      securityResult.textContent = `Check failed: ${data.error}`;
      return;
    }
    publicIp.textContent = `${data.ip} (${data.loc})`;
    if (data.protected) {
      securityResult.textContent = `Protected by Cloudflare WARP (${data.warp.toUpperCase()}) · ${data.ip} · ${data.loc} · Edge ${data.colo} · ${data.tls}`;
      securityResult.classList.add("protected");
    } else {
      securityResult.textContent = `Not encrypted by WARP yet (warp=${data.warp}) · Real IP ${data.ip} · ${data.loc} · Edge ${data.colo}`;
    }
  } catch {
    securityResult.textContent = "Could not reach Cloudflare trace endpoint.";
  } finally {
    checkIpBtn.disabled = false;
  }
});

const wgTestBtn = document.getElementById("wgTestBtn");
const wgKeyBtn = document.getElementById("wgKeyBtn");
const wgStatus = document.getElementById("wgStatus");

if (wgTestBtn) {
  wgTestBtn.addEventListener("click", async () => {
    if (!backendOnline) {
      wgStatus.textContent = "Start OpenRustVPN.exe to test the built-in WireGuard engine.";
      return;
    }
    wgTestBtn.disabled = true;
    wgStatus.textContent = "Running real boringtun WireGuard handshake…";
    try {
      const res = await fetch("/api/wg/test-tunnel", { method: "POST" });
      if (!res.ok) {
        wgStatus.textContent = `WireGuard test failed (HTTP ${res.status}).`;
        return;
      }
      const data = await res.json();
      if (data.ok && data.result) {
        wgStatus.textContent = `Handshake OK · Encrypted roundtrip OK · ${data.result.elapsed_ms} ms`;
      } else {
        wgStatus.textContent = data.error || "WireGuard tunnel test failed.";
      }
    } catch {
      wgStatus.textContent = "Could not run WireGuard test.";
    } finally {
      wgTestBtn.disabled = false;
    }
  });
}

if (wgKeyBtn) {
  wgKeyBtn.addEventListener("click", async () => {
    if (!backendOnline) {
      wgStatus.textContent = "Start OpenRustVPN.exe to generate WireGuard keys.";
      return;
    }
    wgKeyBtn.disabled = true;
    try {
      const res = await fetch("/api/wg/generate-key", { method: "POST" });
      if (!res.ok) {
        wgStatus.textContent = `Key generation failed (HTTP ${res.status}).`;
        return;
      }
      const data = await res.json();
      if (data.ok) {
        wgStatus.textContent = `Public Key: ${data.public_key} (private key kept local)`;
      } else {
        wgStatus.textContent = data.error || "Key generation failed.";
      }
    } catch {
      wgStatus.textContent = "Could not generate key pair.";
    } finally {
      wgKeyBtn.disabled = false;
    }
  });
}

const yantraSplash = document.getElementById("yantraSplash");
if (yantraSplash) {
  const hideSplash = () => yantraSplash.classList.add("fade-out");
  yantraSplash.addEventListener("click", hideSplash);
  setTimeout(hideSplash, 2500);
}

if (liveMonitorToggle) {
  liveMonitorToggle.addEventListener("change", () => {
    liveMonitorEnabled = liveMonitorToggle.checked;
    try {
      localStorage.setItem("live_monitor_enabled", String(liveMonitorEnabled));
    } catch {
      // Ignore storage restrictions.
    }
    if (bottomTrayBar) bottomTrayBar.classList.toggle("hidden", !liveMonitorEnabled);
    if (taskMgrStrip) taskMgrStrip.classList.toggle("hidden", !liveMonitorEnabled);
    if (liveMonitorEnabled) {
      if (meterTimer) {
        clearInterval(meterTimer);
        meterTimer = null;
      }
      startMonitorPolling();
    } else if (monitorTimer) {
      clearInterval(monitorTimer);
      monitorTimer = null;
    }
  });
}

if (clearCacheBtn) {
  clearCacheBtn.addEventListener("click", async () => {
    if (!backendOnline) {
      clearCacheStatus.textContent = "Start OpenRustVPN.exe to clear cached relays & history.";
      return;
    }
    clearCacheBtn.disabled = true;
    clearCacheStatus.textContent = "Clearing cache & previous data…";
    try {
      const res = await fetch("/api/cache/clear", { method: "POST" });
      if (!res.ok) {
        clearCacheStatus.textContent = `Clear failed (HTTP ${res.status}).`;
        return;
      }
      const data = await res.json();
      clearCacheStatus.textContent = data.message || "Cache & previous data cleared.";
      setTimeout(syncBackendStatus, 2500);
    } catch {
      clearCacheStatus.textContent = "Could not clear cache right now.";
    } finally {
      clearCacheBtn.disabled = false;
    }
  });
}

syncBackendStatus().then(loadSettings);
