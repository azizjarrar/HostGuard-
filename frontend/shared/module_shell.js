(() => {
  "use strict";

  const NAV_ICONS = {
    dashboard: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    ai_security_report_result_page: '<path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z"/>',
    ai_chat_page: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    ai_telemetry_page: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
    rag_lab_page: '<path d="M9 3h6"/><path d="M10 3v6.5L5.2 18a2 2 0 0 0 1.7 3h10.2a2 2 0 0 0 1.7-3L14 9.5V3"/><line x1="8" y1="15" x2="16" y2="15"/>',
    settings_page: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.604.852.997 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
    suspicious_processes_page: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    gathering_information_page: '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
    cve_intel_page: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>',
    cve_software_match_page: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
    cve_service_match_page: '<rect x="2" y="3" width="20" height="7" rx="1.5"/><rect x="2" y="14" width="20" height="7" rx="1.5"/><line x1="6" y1="6.5" x2="6.01" y2="6.5"/><line x1="6" y1="17.5" x2="6.01" y2="17.5"/>',
    open_ports_page: '<circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/>',
    firewall_page: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    network_map_page: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><line x1="10.7" y1="7.2" x2="6.3" y2="16.8"/><line x1="13.3" y1="7.2" x2="17.7" y2="16.8"/><line x1="7.5" y1="19" x2="16.5" y2="19"/>',
    running_software_page: '<rect x="3" y="4" width="18" height="16" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/>',
    system_resources_page: '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/>',
    scheduled_tasks_page: '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/>',
    user_sessions_page: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  };

  const NAV_GROUPS = [
    {
      label: "Overview",
      items: [
        { slug: "dashboard", label: "System Health", href: "../dashboard/" },
      ],
    },
    {
      label: "Security & AI",
      items: [
        { slug: "ai_security_report_result_page", label: "AI Security Report", href: "../ai_security_report_result_page/" },
        { slug: "ai_chat_page", label: "AI Chat", href: "../ai_chat_page/" },
        { slug: "ai_telemetry_page", label: "AI Telemetry", href: "../ai_telemetry_page/" },
        { slug: "rag_lab_page", label: "RAG Agent Lab", href: "../rag_lab_page/" },
        { slug: "suspicious_processes_page", label: "Suspicious Processes", href: "../suspicious_processes_page/" },
        { slug: "gathering_information_page", label: "Gathering Info", href: "../gathering_information_page/" },
      ],
    },
    {
      label: "CVE Intelligence",
      items: [
        { slug: "cve_intel_page", label: "CVE Sources & DB", href: "../cve_intel_page/" },
        { slug: "cve_software_match_page", label: "CVE ↔ Software", href: "../cve_software_match_page/" },
        { slug: "cve_service_match_page", label: "CVE ↔ Services", href: "../cve_service_match_page/" },
      ],
    },
    {
      label: "Host Inventory",
      items: [
        { slug: "open_ports_page", label: "Open Ports", href: "../open_ports_page/" },
        { slug: "firewall_page", label: "Firewall", href: "../firewall_page/" },
        { slug: "network_map_page", label: "Network Map", href: "../network_map_page/" },
        { slug: "running_software_page", label: "Running Software", href: "../running_software_page/" },
        { slug: "system_resources_page", label: "System Resources", href: "../system_resources_page/" },
        { slug: "scheduled_tasks_page", label: "Scheduled Tasks", href: "../scheduled_tasks_page/" },
        { slug: "user_sessions_page", label: "User Sessions", href: "../user_sessions_page/" },
        { slug: "settings_page", label: "Settings & Webhooks", href: "../settings_page/" },
      ],
    },
  ];

  function esc(val) {
    const div = document.createElement("div");
    div.textContent = String(val ?? "");
    return div.innerHTML;
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatAge(iso) {
    if (!iso) return "no data";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    const sec = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000));
    if (sec < 60) return `${sec}s ago`;
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    return `${Math.floor(sec / 86400)}d ago`;
  }

  function formatDateTime(iso) {
    if (!iso) return "—";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return String(iso);
    return dt.toLocaleString();
  }

  function formatDuration(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds) || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m ${s % 60}s`;
  }

  function severityBadge(sev) {
    const up = String(sev || "UNKNOWN").toUpperCase();
    let cls = "badge-muted";
    if (up === "CRITICAL" || up === "HIGH" || up === "ALERT") cls = "badge-alert";
    else if (up === "MEDIUM" || up === "WARNING" || up === "WARN") cls = "badge-warn";
    else if (up === "LOW" || up === "OK" || up === "INFO") cls = "badge-ok";
    return `<span class="badge ${cls}">${esc(up)}</span>`;
  }

  function classifyExposure(address) {
    const addr = String(address || "").trim().toLowerCase().split("%")[0];
    if (!addr || addr === "localhost" || addr === "::1" || addr.startsWith("127.")) {
      return "local";
    }
    if (addr === "0.0.0.0" || addr === "::" || addr === "*") {
      return "public";
    }
    // IPv4 RFC1918 + link-local
    const m = addr.match(/^(\d{1,3})\.(\d{1,3})\./);
    if (m) {
      const a = Number(m[1]);
      const b = Number(m[2]);
      if (a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254)) {
        return "lan";
      }
      return "public";
    }
    // IPv6 link-local / unique-local
    if (addr.startsWith("fe80:") || addr.startsWith("fc") || addr.startsWith("fd")) {
      return "lan";
    }
    return "public";
  }

  function exposureBadge(address) {
    const scope = classifyExposure(address);
    if (scope === "local") return `<span class="badge badge-ok">LOCAL</span>`;
    if (scope === "lan") return `<span class="badge badge-info">LAN</span>`;
    return `<span class="badge badge-warn">ALL / PUBLIC</span>`;
  }

  function isExternalBind(address) {
    return classifyExposure(address) === "public";
  }

  function buildShell(activeSlug) {
    const navHtml = NAV_GROUPS.map((g) => {
      const links = g.items
        .map((item) => {
          const activeCls = item.slug === activeSlug ? " active" : "";
          const iconPath = NAV_ICONS[item.slug] || NAV_ICONS.dashboard;
          return `<a href="${item.href}" class="nav-link${activeCls}"><svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${iconPath}</svg><span class="nav-label">${esc(item.label)}</span></a>`;
        })
        .join("");
      return `<div class="nav-group"><span class="nav-group-label mono">${esc(g.label)}</span>${links}</div>`;
    }).join("");

    document.body.innerHTML = `
      <div class="app-shell">
        <aside class="sidebar" id="sidebar">
          <div class="sidebar-top">
            <a href="../dashboard/" class="brand">
              <span class="brand-mark" aria-hidden="true">
                <svg width="17" height="17" viewBox="0 0 24 24" fill="none">
                  <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.3 12 22.8C16.6 21.3 20 16.8 20 11.5V5.5L12 2Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
                  <path d="M9 12.2L11.2 14.4L15.6 9.8" stroke="var(--emerald)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
                </svg>
              </span>
              <span class="brand-name">HostGuard</span>
              <span class="brand-tag">AGENT</span>
            </a>
          </div>
          <nav class="side-nav" aria-label="HostGuard sections">${navHtml}</nav>
          <div class="sidebar-footer">
            <div class="user-card">
              <div class="user-avatar mono" id="userAvatar">A</div>
              <div class="user-meta">
                <strong id="sidebarUsername">admin</strong>
                <span id="sidebarEmail" class="mono"></span>
              </div>
            </div>
            <div class="sidebar-actions">
              <a href="../sign_in_page/?edit=1" class="btn btn-ghost btn-xs">Account</a>
              <a href="../index.html" class="btn btn-ghost btn-xs">Site</a>
              <button type="button" class="btn btn-ghost btn-xs" id="logoutBtn">Sign out</button>
            </div>
          </div>
        </aside>

        <main class="main-area">
          <header class="topbar">
            <div class="topbar-left">
              <button type="button" class="menu-toggle" id="menuToggle" aria-label="Toggle menu">&#9776;</button>
              <div>
                <a href="../dashboard/" class="back-link">&larr; Back to Dashboard</a>
                <h1 id="pageTitle">Loading...</h1>
                <p class="topbar-sub" id="pageSubtitle"></p>
                <div class="topbar-meta-row" id="pageMeta"></div>
              </div>
            </div>
            <div class="topbar-right">
              <span class="last-sync mono" id="lastRefreshed">—</span>
              <button type="button" class="theme-toggle" data-theme-toggle aria-label="Switch theme">Light</button>
              <button type="button" class="btn btn-outline btn-sm" id="refreshBtn">Refresh</button>
            </div>
          </header>

          <div class="default-banner" id="defaultBanner" hidden>
            <div>
              <strong>Default admin credentials are still active.</strong>
              <span>Update your email, username, and password to secure this HostGuard console.</span>
            </div>
            <a href="../sign_in_page/?edit=1" class="btn btn-primary btn-sm">Update credentials</a>
          </div>

          <div id="pageContent">
            <div class="panel">
              <p class="panel-sub mono">Loading live module data...</p>
            </div>
          </div>

          <section class="panel raw-json-wrap" id="rawJsonPanel" hidden>
            <div class="panel-head">
              <div>
                <h3>Raw JSON Snapshot</h3>
                <p class="panel-sub mono" id="rawJsonPath"></p>
              </div>
              <div class="flex-gap-sm">
                <button type="button" class="btn btn-outline btn-sm" id="copyJsonBtn">Copy JSON</button>
                <button type="button" class="btn btn-outline btn-sm" id="toggleJsonBtn">Show Raw JSON</button>
              </div>
            </div>
            <pre class="raw-json-pre" id="rawJsonPre" hidden></pre>
          </section>
        </main>
      </div>
    `;
  }

  function init({ slug, render }) {
    buildShell(slug);
    if (window.HostGuardTheme) window.HostGuardTheme.bindAll(document);

    const sidebar = document.getElementById("sidebar");
    const menuToggle = document.getElementById("menuToggle");
    const refreshBtn = document.getElementById("refreshBtn");
    const logoutBtn = document.getElementById("logoutBtn");
    const pageTitle = document.getElementById("pageTitle");
    const pageSubtitle = document.getElementById("pageSubtitle");
    const pageMeta = document.getElementById("pageMeta");
    const pageContent = document.getElementById("pageContent");
    const rawJsonPanel = document.getElementById("rawJsonPanel");
    const rawJsonPath = document.getElementById("rawJsonPath");
    const rawJsonPre = document.getElementById("rawJsonPre");
    const toggleJsonBtn = document.getElementById("toggleJsonBtn");
    const copyJsonBtn = document.getElementById("copyJsonBtn");

    let latestRawString = "";
    let lastRenderedKey = null;
    let isLoading = false;

    menuToggle.addEventListener("click", () => sidebar.classList.toggle("open"));

    toggleJsonBtn.addEventListener("click", () => {
      const willShow = rawJsonPre.hidden;
      rawJsonPre.hidden = !willShow;
      toggleJsonBtn.textContent = willShow ? "Hide Raw JSON" : "Show Raw JSON";
    });

    copyJsonBtn.addEventListener("click", async () => {
      if (!latestRawString) return;
      try {
        await navigator.clipboard.writeText(latestRawString);
        copyJsonBtn.textContent = "Copied!";
        setTimeout(() => { copyJsonBtn.textContent = "Copy JSON"; }, 1400);
      } catch {
        copyJsonBtn.textContent = "Copy failed";
        setTimeout(() => { copyJsonBtn.textContent = "Copy JSON"; }, 1400);
      }
    });

    logoutBtn.addEventListener("click", async () => {
      try {
        await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
      } catch {
        // ignore
      }
      window.location.href = "../sign_in_page/";
    });

    function isUserInteracting() {
      if (document.body.classList.contains("hg-modal-open")) return true;
      const active = document.activeElement;
      if (active && pageContent.contains(active)) {
        const tag = active.tagName;
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
      }
      return false;
    }

    async function load(opts = {}) {
      const isAuto = Boolean(opts && opts.auto);
      if (isLoading) return;
      if (isAuto && document.hidden) return;
      isLoading = true;
      if (!isAuto) {
        refreshBtn.disabled = true;
        refreshBtn.textContent = "Refreshing...";
      }
      try {
        const res = await fetch(`/api/modules/${encodeURIComponent(slug)}`, { credentials: "same-origin" });
        if (res.status === 401 || res.status === 403) {
          window.location.href = "../sign_in_page/";
          return;
        }
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const payload = await res.json();

        const user = payload.user || {};
        const uname = user.username || "admin";
        document.getElementById("sidebarUsername").textContent = uname;
        document.getElementById("sidebarEmail").textContent = user.email || "";
        document.getElementById("userAvatar").textContent = uname.charAt(0).toUpperCase();
        document.getElementById("defaultBanner").hidden = !payload.suggest_credential_change;

        pageTitle.textContent = payload.title || slug;
        document.title = `${payload.title || slug} — HostGuard`;
        pageSubtitle.textContent = payload.subtitle || "";

        const osVal = payload.data && payload.data.os ? String(payload.data.os).toUpperCase() : null;
        const chips = [
          `<span class="meta-chip">Source: <strong>${esc(payload.source_file)}</strong></span>`,
          `<span class="meta-chip">Schedule: <strong>${esc(payload.schedule)}</strong></span>`,
          `<span class="meta-chip">Size: <strong>${esc(formatBytes(payload.size_bytes))}</strong></span>`,
          `<span class="meta-chip">Updated: <strong>${esc(formatAge(payload.generated_at))}</strong></span>`,
        ];
        if (osVal) chips.push(`<span class="meta-chip">OS: <strong>${esc(osVal)}</strong></span>`);
        pageMeta.innerHTML = chips.join("");

        const lastRefreshedEl = document.getElementById("lastRefreshed");
        const checkedLabel = `Synced ${new Date().toLocaleTimeString()}`;

        const nextRawString = payload.data ? JSON.stringify(payload.data, null, 2) : "";
        const renderKey = JSON.stringify({
          exists: Boolean(payload.exists),
          error: payload.error || null,
          data: payload.data || null,
          extras: payload.extras || null,
        });

        // Skip re-rendering the page body on background polls when nothing changed
        // (prevents wiping filters, search queries, pagination, forms, or open views).
        if (isAuto && lastRenderedKey !== null) {
          if (renderKey === lastRenderedKey) {
            lastRefreshedEl.textContent = checkedLabel;
            return;
          }
          if (isUserInteracting()) {
            lastRefreshedEl.textContent = "New data available · Refresh";
            return;
          }
        }

        lastRefreshedEl.textContent = checkedLabel;

        if (!payload.exists) {
          pageContent.innerHTML = `
            <div class="empty-state">
              <strong>No snapshot file yet</strong>
              <p>Waiting for <code>${esc(payload.source_file)}</code> to be generated by <code>python run_all.py</code>.</p>
            </div>
          `;
          rawJsonPanel.hidden = true;
          latestRawString = "";
          lastRenderedKey = renderKey;
          return;
        }

        if (payload.error || !payload.data) {
          pageContent.innerHTML = `
            <div class="note-card note-alert">
              <strong>Could not parse snapshot</strong>
              <p>${esc(payload.error || "Unknown error")}</p>
            </div>
          `;
          rawJsonPanel.hidden = true;
          latestRawString = "";
          lastRenderedKey = renderKey;
          return;
        }

        render(pageContent, payload.data, payload);

        latestRawString = nextRawString;
        lastRenderedKey = renderKey;
        rawJsonPre.textContent = latestRawString;
        rawJsonPath.textContent = `${payload.source_file} · ${formatBytes(payload.size_bytes)} · ${formatDateTime(payload.generated_at)}`;
        rawJsonPanel.hidden = false;
      } catch (err) {
        if (!isAuto) {
          pageContent.innerHTML = `
            <div class="note-card note-alert">
              <strong>Failed to load module data</strong>
              <p>${esc(err.message || "Check that python -m backend is running.")}</p>
            </div>
          `;
        }
      } finally {
        isLoading = false;
        if (!isAuto) {
          refreshBtn.disabled = false;
          refreshBtn.textContent = "Refresh";
        }
      }
    }

    refreshBtn.addEventListener("click", () => load({ auto: false }));
    load({ auto: false });
    setInterval(() => load({ auto: true }), 30000);
  }

  window.HostGuardModulePage = {
    init,
    esc,
    formatBytes,
    formatAge,
    formatDateTime,
    formatDuration,
    severityBadge,
    classifyExposure,
    exposureBadge,
    isExternalBind,
  };
})();
