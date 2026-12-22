(() => {
  "use strict";

  const sidebar = document.getElementById("sidebar");
  const menuToggle = document.getElementById("menuToggle");
  const refreshBtn = document.getElementById("refreshBtn");
  const logoutBtn = document.getElementById("logoutBtn");
  const modulesBody = document.getElementById("modulesBody");
  const notesContainer = document.getElementById("notesContainer");
  const hostSnapshot = document.getElementById("hostSnapshot");
  const moduleSearch = document.getElementById("moduleSearch");
  const filterPills = document.querySelectorAll(".filter-pills .pill");

  let latestModules = [];
  let activeFilter = "all";

  if (menuToggle && sidebar) {
    menuToggle.addEventListener("click", () => sidebar.classList.toggle("open"));
  }

  function esc(text) {
    const div = document.createElement("div");
    div.textContent = String(text ?? "");
    return div.innerHTML;
  }

  function formatAge(seconds) {
    if (seconds === null || seconds === undefined) return "—";
    if (seconds < 60) return `${seconds}s ago`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
    return `${Math.floor(seconds / 86400)}d ago`;
  }

  function formatUptime(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds) || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `up ${d}d ${h}h`;
    if (h > 0) return `up ${h}h ${m}m`;
    return `up ${m}m`;
  }

  function meterTone(pct, warnAt, alertAt) {
    if (pct >= alertAt) return "alert";
    if (pct >= warnAt) return "warn";
    return "";
  }

  function updateSidebarBadges(badges) {
    const map = badges || {};
    document.querySelectorAll(".side-nav .nav-link[data-slug]").forEach((link) => {
      const badgeEl = link.querySelector(".nav-badge");
      if (!badgeEl) return;
      const info = map[link.dataset.slug];
      if (!info || !info.count) {
        badgeEl.hidden = true;
        badgeEl.textContent = "";
        badgeEl.className = "nav-badge";
        return;
      }
      badgeEl.hidden = false;
      badgeEl.textContent = String(info.count);
      badgeEl.className = `nav-badge level-${info.level === "alert" ? "alert" : "warning"}`;
    });
  }

  function renderNotes(notes) {
    const items = Array.isArray(notes) ? notes : [];
    const queueCount = document.getElementById("queueCount");
    const actionCount = items.filter((n) => n.level === "alert" || n.level === "warning").length;
    queueCount.textContent = actionCount ? `${actionCount} requiring review` : "All clear";

    if (items.length === 0) {
      notesContainer.innerHTML = `
        <div class="issue-row level-ok">
          <div class="issue-body">
            <div class="issue-title-row">
              <span class="issue-sev">OK</span>
              <strong>No active alerts</strong>
            </div>
            <p>All monitored modules are operating inside expected thresholds.</p>
          </div>
        </div>
      `;
      return;
    }

    const sevLabel = { alert: "ALERT", warning: "WARN", info: "INFO", ok: "OK" };
    notesContainer.innerHTML = items
      .map((n) => {
        const lvl = ["alert", "warning", "info", "ok"].includes(n.level) ? n.level : "info";
        const cta = n.href
          ? `<a href="${esc(n.href)}" class="issue-cta">${esc(n.cta || "Open")} &rarr;</a>`
          : "";
        return `
          <div class="issue-row level-${lvl}">
            <div class="issue-body">
              <div class="issue-title-row">
                <span class="issue-sev">${sevLabel[lvl]}</span>
                <strong>${esc(n.title)}</strong>
              </div>
              <p>${esc(n.text)}</p>
            </div>
            ${cta}
          </div>
        `;
      })
      .join("");
  }

  function renderSnapshot(telemetry) {
    const t = telemetry || {};
    const uptimeLabel = document.getElementById("uptimeLabel");
    uptimeLabel.textContent = t.uptime_seconds != null ? formatUptime(t.uptime_seconds) : "Auto-refresh 30s";

    const cpu = t.cpu_percent != null ? Number(t.cpu_percent) : null;
    const ram = t.memory_percent != null ? Number(t.memory_percent) : null;
    const disk = t.top_disk;
    const ports = t.ports || {};
    const totalPorts = Number(ports.total) || 0;
    const extPorts = Number(ports.external) || 0;
    const localPorts = Number(ports.local) || 0;
    const extPct = totalPorts ? (extPorts / totalPorts) * 100 : 0;
    const localPct = totalPorts ? (localPorts / totalPorts) * 100 : 0;

    const ai = t.ai || {};
    const aiRisk = String(ai.risk || "UNKNOWN").toUpperCase();
    const aiCls =
      aiRisk === "CRITICAL" || aiRisk === "HIGH" ? "val-alert" :
      aiRisk === "MEDIUM" ? "val-warn" :
      aiRisk === "LOW" ? "val-ok" : "text-dim";

    const diskPct = disk ? Number(disk.percent_used) : null;
    hostSnapshot.innerHTML = `
      ${cpu != null ? `
        <div class="snap-meter">
          <div class="snap-meter-head"><span>CPU</span><strong>${cpu.toFixed(1)}%</strong></div>
          <div class="snap-track"><div class="snap-fill ${meterTone(cpu, 70, 85)}" style="width:${Math.min(100, cpu)}%"></div></div>
        </div>` : ""}
      ${ram != null ? `
        <div class="snap-meter">
          <div class="snap-meter-head"><span>Memory</span><strong>${ram.toFixed(1)}%</strong></div>
          <div class="snap-track"><div class="snap-fill ${meterTone(ram, 70, 85)}" style="width:${Math.min(100, ram)}%"></div></div>
        </div>` : ""}
      ${disk && diskPct != null ? `
        <div class="snap-meter">
          <div class="snap-meter-head"><span>Disk <span class="mono">${esc(disk.mount)}</span></span><strong>${diskPct.toFixed(1)}% (${disk.free_gb.toFixed(1)} GB free)</strong></div>
          <div class="snap-track"><div class="snap-fill ${meterTone(diskPct, 80, 90)}" style="width:${Math.min(100, diskPct)}%"></div></div>
        </div>` : ""}
      <div class="snap-divider"></div>
      <div class="snap-meter">
        <div class="snap-meter-head"><span>Open Ports Exposure</span><strong>${totalPorts} total</strong></div>
        <div class="snap-track">
          <div class="snap-fill warn" style="width:${extPct}%"></div>
          <div class="snap-fill" style="width:${localPct}%"></div>
        </div>
        <div class="snap-legend mono">
          <span>${extPorts} external · ${localPorts} local</span>
          <span>${ports.tcp ?? 0} TCP · ${ports.udp ?? 0} UDP</span>
        </div>
      </div>
      <div class="snap-ai">
        <div class="snap-ai-head mono">
          <span>AI · ${esc(ai.model || "not run")}</span>
          <strong class="${aiCls}">${esc(aiRisk)} · ${ai.findings ?? 0} finding(s)</strong>
        </div>
        <p>${esc(ai.summary || "No AI triage summary recorded yet.")}</p>
      </div>
    `;
  }

  function renderModules() {
    const q = (moduleSearch ? moduleSearch.value : "").trim().toLowerCase();
    const order = { alert: 0, warning: 1, stale: 2, waiting: 3, ok: 4 };

    const filtered = latestModules
      .filter((m) => {
        if (activeFilter === "issues" && !["alert", "warning", "stale", "waiting"].includes(m.status)) return false;
        if (activeFilter !== "all" && activeFilter !== "issues" && m.category !== activeFilter) return false;
        if (!q) return true;
        return `${m.title} ${m.headline} ${m.note} ${m.source_file} ${m.status_label}`.toLowerCase().includes(q);
      })
      .sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9));

    document.getElementById("tableCount").textContent = `${filtered.length} of ${latestModules.length} runners`;

    if (filtered.length === 0) {
      modulesBody.innerHTML = `<tr class="row-empty"><td colspan="6">No modules match the current filter.</td></tr>`;
      return;
    }

    modulesBody.innerHTML = filtered
      .map((m) => {
        const href = m.href ? esc(m.href) : "";
        const rowCls = m.status === "alert" ? "row-alert" : (m.status === "warning" ? "row-warning" : "");
        const actionHtml = href
          ? `<a href="${href}" class="mod-link">Open &rarr;</a>`
          : `<span class="muted-sm mono">—</span>`;
        return `
          <tr class="${rowCls}"${href ? ` data-href="${href}"` : ""}>
            <td>
              <span class="st-inline st-${esc(m.status)}">
                <span class="st-dot"></span>
                ${esc(m.status_label)}
              </span>
            </td>
            <td>
              <span class="mod-title-cell">${esc(m.title)}</span>
              <span class="mod-file-cell">${esc(m.source_file)}</span>
            </td>
            <td>
              <span class="mod-summary-cell">${esc(m.headline)}</span>
              <span class="mod-note-cell">${esc(m.note)}</span>
            </td>
            <td class="mono muted-sm cell-nowrap">${esc(m.schedule)}</td>
            <td class="mono muted-sm cell-nowrap">${esc(formatAge(m.age_seconds))}</td>
            <td class="col-action">${actionHtml}</td>
          </tr>
        `;
      })
      .join("");

    modulesBody.querySelectorAll("tr[data-href]").forEach((row) => {
      row.addEventListener("click", (ev) => {
        if (ev.target.closest("a")) return;
        window.location.href = row.dataset.href;
      });
    });
  }

  function updateKpis(data) {
    const risk = String(data.overall_risk || "UNKNOWN").toUpperCase();
    const kpiRisk = document.getElementById("kpiRisk");
    kpiRisk.textContent = risk;
    kpiRisk.className = "metric-val " + (
      risk === "CRITICAL" || risk === "HIGH" ? "val-alert" :
      risk === "MEDIUM" ? "val-warn" :
      risk === "LOW" ? "val-ok" : ""
    );

    const tAi = (data.telemetry && data.telemetry.ai) || {};
    document.getElementById("kpiRiskSub").textContent = tAi.model
      ? `${tAi.model} · ${tAi.email_sent ? "email sent" : (tAi.dry_run ? "dry-run mode" : "no email")}`
      : "From latest AI report";

    const counts = data.counts || {};
    const ok = counts.ok || 0;
    const warn = counts.warning || 0;
    const alert = counts.alert || 0;
    const stale = counts.stale || 0;
    const wait = counts.waiting || 0;
    const total = data.total_modules || 1;

    document.getElementById("kpiHealthy").textContent = `${ok} / ${data.total_modules || 0}`;
    document.getElementById("kpiHealthySub").textContent = wait
      ? `${wait} waiting for first run`
      : "All runners reporting live";

    document.getElementById("healthBar").innerHTML = `
      ${ok ? `<span class="hb-seg hb-ok" style="width:${(ok / total) * 100}%"></span>` : ""}
      ${warn + stale ? `<span class="hb-seg hb-warn" style="width:${((warn + stale) / total) * 100}%"></span>` : ""}
      ${alert ? `<span class="hb-seg hb-alert" style="width:${(alert / total) * 100}%"></span>` : ""}
      ${wait ? `<span class="hb-seg hb-wait" style="width:${(wait / total) * 100}%"></span>` : ""}
    `;

    const attn = alert + warn + stale;
    const kpiAttn = document.getElementById("kpiAttention");
    kpiAttn.textContent = String(attn);
    kpiAttn.className = "metric-val " + (alert > 0 ? "val-alert" : attn > 0 ? "val-warn" : "val-ok");
    document.getElementById("kpiAttentionSub").textContent = `${alert} alert · ${warn} warn · ${stale} stale`;

    document.getElementById("kpiCves").textContent = Number(data.intel_total_cves || 0).toLocaleString();
    document.getElementById("hostMeta").textContent =
      `OS: ${String(data.os || "unknown").toUpperCase()} · ${data.total_modules || 0} monitored modules · ${ok} healthy`;
  }

  async function loadOverview() {
    refreshBtn.disabled = true;
    refreshBtn.textContent = "Refreshing...";
    try {
      const res = await fetch("/api/dashboard/overview", { credentials: "same-origin" });
      if (res.status === 401 || res.status === 403) {
        window.location.href = "../sign_in_page/";
        return;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      const user = data.user || {};
      const uname = user.username || "admin";
      document.getElementById("sidebarUsername").textContent = uname;
      document.getElementById("sidebarEmail").textContent = user.email || "";
      document.getElementById("userAvatar").textContent = uname.charAt(0).toUpperCase();
      document.getElementById("defaultBanner").hidden = !data.suggest_credential_change;
      document.getElementById("lastRefreshed").textContent =
        `Synced ${new Date(data.generated_at || Date.now()).toLocaleTimeString()}`;

      latestModules = data.modules || [];
      updateSidebarBadges(data.nav_badges);
      updateKpis(data);
      renderNotes(data.notes || []);
      renderSnapshot(data.telemetry);
      renderModules();
    } catch (err) {
      notesContainer.innerHTML = `
        <div class="issue-row level-alert">
          <div class="issue-body">
            <div class="issue-title-row">
              <span class="issue-sev">ERROR</span>
              <strong>Could not load live status</strong>
            </div>
            <p>${esc(err.message || "Check that python -m backend is running.")}</p>
          </div>
        </div>
      `;
    } finally {
      refreshBtn.disabled = false;
      refreshBtn.textContent = "Refresh";
    }
  }

  filterPills.forEach((pill) => {
    pill.addEventListener("click", () => {
      activeFilter = pill.dataset.filter;
      filterPills.forEach((p) => p.classList.toggle("active", p === pill));
      renderModules();
    });
  });

  if (moduleSearch) moduleSearch.addEventListener("input", renderModules);
  refreshBtn.addEventListener("click", loadOverview);

  logoutBtn.addEventListener("click", async () => {
    try {
      await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    } catch {
      // ignore
    }
    window.location.href = "../sign_in_page/";
  });

  loadOverview();
  setInterval(loadOverview, 30000);
})();
