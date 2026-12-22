(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  function scopeRank(scope) {
    if (scope === "public") return 2;
    if (scope === "lan") return 1;
    return 0;
  }

  function classifyPathLocation(rawPath) {
    const p = String(rawPath || "").trim().toLowerCase().replace(/\\/g, "/");
    if (!p) return "missing";
    if (
      p.includes("/appdata/") ||
      p.includes("/temp/") ||
      p.includes("/tmp/") ||
      p.includes("/downloads/") ||
      p.includes("/var/tmp/") ||
      p.includes("/dev/shm/") ||
      p.startsWith("/home/")
    ) {
      return "user_writable";
    }
    if (
      p.startsWith("c:/windows/") ||
      p.startsWith("c:/program files") ||
      p.startsWith("/usr/") ||
      p.startsWith("/bin/") ||
      p.startsWith("/sbin/") ||
      p.startsWith("/lib/") ||
      p.startsWith("/opt/")
    ) {
      return "system";
    }
    return "other";
  }

  function groupPortsByEndpoint(ports) {
    if (!Array.isArray(ports) || ports.length === 0) return [];
    const byKey = new Map();
    for (const p of ports) {
      const proto = String(p.protocol || "").toUpperCase();
      const port = Number(p.port) || 0;
      const key = `${proto}:${port}`;
      const scope = H.classifyExposure(p.address);
      let group = byKey.get(key);
      if (!group) {
        group = {
          proto,
          port,
          scope,
          addresses: [],
          pids: new Set(),
          hasPidMatch: false,
        };
        byKey.set(key, group);
      }
      if (scopeRank(scope) > scopeRank(group.scope)) group.scope = scope;
      if (p.address && !group.addresses.includes(p.address)) group.addresses.push(p.address);
      if (p.pid != null) group.pids.add(p.pid);
      if (p.match_type === "pid") group.hasPidMatch = true;
    }
    return [...byKey.values()].sort((a, b) => {
      const rDiff = scopeRank(b.scope) - scopeRank(a.scope);
      if (rDiff !== 0) return rDiff;
      if (a.port !== b.port) return a.port - b.port;
      return a.proto.localeCompare(b.proto);
    });
  }

  function renderPortBadges(ports) {
    const grouped = groupPortsByEndpoint(ports);
    if (grouped.length === 0) {
      return `<span class="text-dim">—</span>`;
    }
    const maxShown = 6;
    const list = grouped.slice(0, maxShown);
    const badges = list.map((g) => {
      const cls = g.scope === "public" ? "badge-warn" : (g.scope === "lan" ? "badge-info" : "badge-ok");
      const matchHint = g.hasPidMatch ? "exact PID match" : "name match fallback";
      const addrText = g.addresses.length ? g.addresses.join(", ") : "—";
      const pidText = g.pids.size ? [...g.pids].join(", ") : "?";
      const scopeLabel = g.scope === "public" ? "ALL / PUBLIC" : (g.scope === "lan" ? "LAN" : "LOCAL");
      const title = `${g.proto} ${g.port} [${scopeLabel}] · Bind: ${addrText} · PID: ${pidText} (${matchHint})`;
      const suffix = g.hasPidMatch ? "" : "~";
      const multi = g.addresses.length > 1 ? ` ×${g.addresses.length}` : "";
      return `<span class="badge ${cls}" title="${H.esc(title)}">${H.esc(g.proto)} ${H.esc(g.port)}${suffix}${multi}</span>`;
    }).join("");

    const remaining = grouped.length - maxShown;
    const moreBtn = remaining > 0
      ? `<button type="button" class="badge port-expand-btn" data-port-modal>+${remaining} more</button>`
      : "";
    return `<div class="inline-tags">${badges}${moreBtn}</div>`;
  }

  function openPortsModal(app) {
    const ports = Array.isArray(app.open_ports) ? app.open_ports : [];
    const grouped = groupPortsByEndpoint(ports);
    const extCount = ports.filter((p) => p.external).length;
    const wrap = document.createElement("div");
    wrap.innerHTML = `
      <div class="toolbar">
        <input type="search" class="search-input" data-modal-search placeholder="Filter by port, protocol, bind address, or PID..." />
        <span class="toolbar-count">${grouped.length} unique port(s) · ${ports.length} socket(s) · ${extCount} external</span>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Protocol</th>
              <th>Port</th>
              <th>Exposure</th>
              <th>Bind Address</th>
              <th>PID</th>
              <th>Match</th>
            </tr>
          </thead>
          <tbody data-modal-tbody></tbody>
        </table>
      </div>
    `;

    const searchInput = wrap.querySelector("[data-modal-search]");
    const tbody = wrap.querySelector("[data-modal-tbody]");

    function renderRows() {
      const q = searchInput.value.trim().toLowerCase();
      const rows = ports.filter((p) => {
        if (!q) return true;
        const scope = H.classifyExposure(p.address);
        return `${p.protocol} ${p.port} ${p.address} ${p.pid ?? ""} ${scope}`.toLowerCase().includes(q);
      });
      if (!rows.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="cell-empty">No matching sockets.</td></tr>`;
        return;
      }
      tbody.innerHTML = rows.map((p) => {
        const proto = String(p.protocol || "").toUpperCase();
        const expBadge = H.exposureBadge(p.address);
        const matchBadge = p.match_type === "pid"
          ? `<span class="badge badge-info">PID</span>`
          : `<span class="badge badge-muted">NAME ~</span>`;
        return `
          <tr>
            <td><span class="badge badge-muted">${H.esc(proto)}</span></td>
            <td class="mono"><strong>${H.esc(p.port)}</strong></td>
            <td>${expBadge}</td>
            <td class="mono">${H.esc(p.address || "—")}</td>
            <td class="mono">${H.esc(p.pid ?? "—")}</td>
            <td>${matchBadge}</td>
          </tr>
        `;
      }).join("");
    }

    searchInput.addEventListener("input", renderRows);
    renderRows();

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-outline btn-sm";
    closeBtn.textContent = "Close";
    closeBtn.addEventListener("click", () => window.HostGuardModal.close());

    window.HostGuardModal.open({
      title: `${app.name || app.executable || "Application"} — Listening Ports`,
      subtitle: `${app.executable || ""}${app.version ? ` · v${app.version}` : ""}${app.path ? ` · ${app.path}` : ""}`.replace(/^ · /, ""),
      content: wrap,
      footer: closeBtn,
      size: "lg",
    });
  }

  H.init({
    slug: "running_software_page",
    render(root, data, payload) {
      const apps = Array.isArray(data.software) ? data.software : [];
      const withVersion = apps.filter((a) => String(a.version || "").trim()).length;
      const withPorts = apps.filter((a) => Array.isArray(a.open_ports) && a.open_ports.length > 0).length;
      const totalInstances = apps.reduce((acc, a) => acc + (Number(a.instance_count) || 1), 0);
      const portsMeta = (payload.extras && payload.extras.open_ports_meta) || {};
      const vendors = [...new Set(apps.map((a) => String(a.vendor || a.package_name || "").trim()).filter(Boolean))].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
      const hasMissingVendor = apps.some((a) => !String(a.vendor || a.package_name || "").trim());
      const portsSub = portsMeta.exists
        ? `${portsMeta.matched_port_entries ?? 0} of ${portsMeta.total_open_ports ?? 0} listening sockets matched`
        : "data/open_ports.json missing (isolated safely)";

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">UNIQUE APPS</span>
            <div class="kpi-value">${data.total_apps ?? apps.length}</div>
            <span class="kpi-sub">${totalInstances} combined active PIDs</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">APPS WITH OPEN PORTS</span>
            <div class="kpi-value ${withPorts ? "val-warn" : "val-ok"}">${withPorts}</div>
            <span class="kpi-sub">${H.esc(portsSub)}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">VERSION IDENTIFIED</span>
            <div class="kpi-value val-ok">${withVersion}</div>
            <span class="kpi-sub">${apps.length ? Math.round((withVersion / apps.length) * 100) : 0}% with exact version</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">LAST SCAN</span>
            <div class="kpi-value kpi-value-md">${H.esc(H.formatAge(data.generated_at))}</div>
            <span class="kpi-sub">${H.esc(H.formatDateTime(data.generated_at))}</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <div>
              <h2>Running Applications (${apps.length})</h2>
              <p class="panel-sub mono">Grouped by protocol/port (×N = multiple bind addresses, hover for details). Amber = all/public · Blue = LAN · Green = local · ~ = name fallback.</p>
            </div>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="appSearch" placeholder="Search app, port, version, vendor..." />
            <select class="filter-select" id="appFilter">
              <option value="all">All software</option>
              <option value="ports">With open ports</option>
              <option value="external">All / public ports only</option>
              <option value="cve">With CVE matches</option>
              <option value="kev">CISA KEV matches</option>
              <option value="versioned">With version only</option>
              <option value="unversioned">Missing version</option>
              <option value="multi">Multiple instances (&gt;1)</option>
            </select>
            <select class="filter-select" id="appVendor">
              <option value="all">All vendors</option>
              ${hasMissingVendor ? `<option value="__missing__">Unknown / no vendor</option>` : ""}
              ${vendors.map((v) => `<option value="${H.esc(v)}">${H.esc(v)}</option>`).join("")}
            </select>
            <select class="filter-select" id="appLocation">
              <option value="all">All locations</option>
              <option value="user_writable">User-writable (AppData / Temp / /tmp)</option>
              <option value="system">System dirs</option>
              <option value="missing">Missing path</option>
            </select>
            <span class="toolbar-count" id="appCount">${apps.length} shown</span>
          </div>
          <div class="table-wrap">
            <table class="data-table sw-table">
              <thead>
                <tr>
                  <th class="col-app">Application</th>
                  <th class="col-ports">Listening Ports</th>
                  <th class="col-ver">Version</th>
                  <th class="col-pids">PIDs</th>
                  <th class="col-path">Executable Path</th>
                </tr>
              </thead>
              <tbody id="appBody"></tbody>
            </table>
          </div>
          <div class="pagination-bar" id="appPagination">
            <div class="mono" id="appRange">—</div>
            <div class="pagination-controls">
              <label class="mono text-dim" for="appPageSize">Rows</label>
              <select class="page-size-select" id="appPageSize" aria-label="Rows per page">
                <option value="25" selected>25</option>
                <option value="50">50</option>
                <option value="100">100</option>
                <option value="200">200</option>
              </select>
              <button type="button" class="page-btn" id="appPrev">&larr; Prev</button>
              <div class="pagination-controls" id="appPages"></div>
              <button type="button" class="page-btn" id="appNext">Next &rarr;</button>
            </div>
          </div>
        </section>
      `;

      const searchEl = document.getElementById("appSearch");
      const filterEl = document.getElementById("appFilter");
      const vendorEl = document.getElementById("appVendor");
      const locationEl = document.getElementById("appLocation");
      const countEl = document.getElementById("appCount");
      const bodyEl = document.getElementById("appBody");
      const rangeEl = document.getElementById("appRange");
      const pagesEl = document.getElementById("appPages");
      const prevBtn = document.getElementById("appPrev");
      const nextBtn = document.getElementById("appNext");
      const pageSizeEl = document.getElementById("appPageSize");

      let currentPage = 1;
      let pageSize = Number(pageSizeEl.value) || 25;
      const appByKey = new Map();

      function buildPageNumbers(current, total) {
        const out = [];
        const delta = 2;
        const start = Math.max(1, current - delta);
        const end = Math.min(total, current + delta);
        if (start > 1) {
          out.push(1);
          if (start > 2) out.push("...");
        }
        for (let i = start; i <= end; i += 1) out.push(i);
        if (end < total) {
          if (end < total - 1) out.push("...");
          out.push(total);
        }
        return out;
      }

      function draw() {
        const q = searchEl.value.trim().toLowerCase();
        const mode = filterEl.value;
        const vend = vendorEl.value;
        const loc = locationEl.value;
        const filtered = apps
          .filter((a) => {
            const hasVer = Boolean(String(a.version || "").trim());
            const ports = Array.isArray(a.open_ports) ? a.open_ports : [];
            const hasPorts = ports.length > 0;
            const hasExternal = ports.some((p) => H.classifyExposure(p.address) === "public");
            const cveCount = Number(a.cve_count) || 0;
            const kevCount = Number(a.kev_count) || 0;
            const appVendor = String(a.vendor || a.package_name || "").trim();
            const appLoc = classifyPathLocation(a.path);
            if (mode === "ports" && !hasPorts) return false;
            if (mode === "external" && !hasExternal) return false;
            if (mode === "cve" && cveCount <= 0) return false;
            if (mode === "kev" && kevCount <= 0) return false;
            if (mode === "versioned" && !hasVer) return false;
            if (mode === "unversioned" && hasVer) return false;
            if (mode === "multi" && (Number(a.instance_count) || 1) <= 1) return false;
            if (vend === "__missing__" && appVendor) return false;
            if (vend !== "all" && vend !== "__missing__" && appVendor !== vend) return false;
            if (loc !== "all" && appLoc !== loc) return false;
            if (!q) return true;
            const portText = ports.map((p) => `${p.protocol} ${p.port} ${p.address}`).join(" ");
            return `${a.name} ${a.executable} ${a.version} ${a.vendor} ${a.package_name} ${a.path} ${portText}`.toLowerCase().includes(q);
          })
          .sort((a, b) => {
            const pa = groupPortsByEndpoint(a.open_ports).length;
            const pb = groupPortsByEndpoint(b.open_ports).length;
            if (pa !== pb) return pb - pa;
            return String(a.name || "").localeCompare(String(b.name || ""));
          });

        const total = filtered.length;
        const totalPages = Math.max(1, Math.ceil(total / pageSize));
        if (currentPage > totalPages) currentPage = totalPages;
        const startIdx = (currentPage - 1) * pageSize;
        const pageRows = filtered.slice(startIdx, startIdx + pageSize);

        countEl.textContent = `${total} matched`;
        rangeEl.textContent = total
          ? `Showing ${startIdx + 1}–${startIdx + pageRows.length} of ${total} · Page ${currentPage} / ${totalPages}`
          : "Showing 0 of 0";
        prevBtn.disabled = currentPage <= 1;
        nextBtn.disabled = currentPage >= totalPages;

        pagesEl.innerHTML = buildPageNumbers(currentPage, totalPages)
          .map((tok) =>
            tok === "..."
              ? `<span class="mono text-dim">…</span>`
              : `<button type="button" class="page-btn${tok === currentPage ? " active" : ""}" data-page="${tok}">${tok}</button>`
          )
          .join("");

        pagesEl.querySelectorAll("button[data-page]").forEach((btn) => {
          btn.addEventListener("click", () => {
            currentPage = Number(btn.dataset.page);
            draw();
          });
        });

        if (!pageRows.length) {
          bodyEl.innerHTML = `<tr><td colspan="5" class="cell-empty">No matching software found.</td></tr>`;
          return;
        }
        bodyEl.innerHTML = pageRows.map((a) => {
          const appKey = `${a.name || ""}|${a.executable || ""}|${a.path || ""}`;
          appByKey.set(appKey, a);
          const pids = Array.isArray(a.pids) ? a.pids : [];
          const pidPreview = pids.slice(0, 3).join(", ") + (pids.length > 3 ? ` (+${pids.length - 3})` : "");
          const vendorLabel = a.vendor || a.package_name || "";
          const subMeta = [a.executable && a.executable !== a.name ? a.executable : "", vendorLabel].filter(Boolean).join(" · ");
          return `
            <tr data-app-key="${H.esc(appKey)}">
              <td>
                <span class="cell-primary">${H.esc(a.name || a.executable || "Unknown")}</span>
                ${(Number(a.kev_count) || 0) > 0
                  ? ` <span class="badge badge-alert" title="CISA KEV candidate(s) matched">${a.kev_count} KEV</span>`
                  : (Number(a.cve_count) || 0) > 0
                    ? ` <span class="badge badge-warn" title="CVE match(es) found">${a.cve_count} CVE</span>`
                    : ""}
                ${subMeta ? `<span class="cell-sub mono">${H.esc(subMeta)}</span>` : ""}
              </td>
              <td>${renderPortBadges(a.open_ports)}</td>
              <td class="mono">${a.version ? `<span class="badge badge-info">${H.esc(a.version)}</span>` : `<span class="text-dim">—</span>`}</td>
              <td class="mono cell-pids" title="${H.esc(pids.join(", "))}">${H.esc(pidPreview || "—")}</td>
              <td class="cell-cmd">${H.esc(a.path || "—")}</td>
            </tr>
          `;
        }).join("");

        bodyEl.querySelectorAll("[data-port-modal]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const row = btn.closest("tr");
            const key = row ? row.dataset.appKey : "";
            const app = appByKey.get(key);
            if (app) openPortsModal(app);
          });
        });
      }

      searchEl.addEventListener("input", () => { currentPage = 1; draw(); });
      filterEl.addEventListener("change", () => { currentPage = 1; draw(); });
      vendorEl.addEventListener("change", () => { currentPage = 1; draw(); });
      locationEl.addEventListener("change", () => { currentPage = 1; draw(); });
      pageSizeEl.addEventListener("change", () => {
        pageSize = Number(pageSizeEl.value) || 25;
        currentPage = 1;
        draw();
      });
      prevBtn.addEventListener("click", () => {
        if (currentPage > 1) { currentPage -= 1; draw(); }
      });
      nextBtn.addEventListener("click", () => {
        currentPage += 1;
        draw();
      });
      draw();
    },
  });
})();
