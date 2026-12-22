(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  const browserState = {
    q: "",
    source: "all",
    severity: "all",
    kev: false,
    cpe: false,
    page: 1,
    pageSize: 25,
  };

  function sourceBadges(raw) {
    return String(raw || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => `<span class="badge badge-muted">${H.esc(s)}</span>`)
      .join(" ");
  }

  function formatCpeBounds(c) {
    if (c.exact_version) return `= ${c.exact_version}`;
    const parts = [];
    if (c.version_start_inc) parts.push(`>= ${c.version_start_inc}`);
    if (c.version_start_exc) parts.push(`> ${c.version_start_exc}`);
    if (c.version_end_inc) parts.push(`<= ${c.version_end_inc}`);
    if (c.version_end_exc) parts.push(`< ${c.version_end_exc}`);
    return parts.length ? parts.join(", ") : "all versions";
  }

  function openCveModal(row) {
    const cpeRanges = Array.isArray(row.cpe_ranges) ? row.cpe_ranges : [];
    const cpeHtml = cpeRanges.length
      ? `
        <div class="table-wrap mt-sm">
          <table class="data-table">
            <thead>
              <tr><th>Vendor</th><th>Product</th><th>Affected Versions</th></tr>
            </thead>
            <tbody>
              ${cpeRanges.map((c) => `
                <tr>
                  <td class="mono">${H.esc(c.vendor || "—")}</td>
                  <td class="mono">${H.esc(c.product || "—")}</td>
                  <td class="mono">${H.esc(formatCpeBounds(c))}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>`
      : `<p class="panel-sub mono mt-sm">No structured CPE version bounds stored for this record.</p>`;

    const content = `
      <div class="meta-row mb-md">
        ${H.severityBadge(row.severity || "UNRATED")}
        ${row.in_cisa_kev ? `<span class="badge badge-alert">CISA KEV</span>` : ""}
        ${row.known_ransomware ? `<span class="badge badge-alert">RANSOMWARE</span>` : ""}
        ${sourceBadges(row.sources)}
      </div>
      <div class="section-grid-cards mb-md">
        <div class="mini-card">
          <h4>CVSS / EPSS</h4>
          <p class="mono fs-caption">CVSS: <strong>${row.cvss_score != null ? H.esc(row.cvss_score) : "—"}</strong></p>
          <p class="mono fs-caption">EPSS: <strong>${row.epss_score != null ? `${(Number(row.epss_score) * 100).toFixed(2)}%` : "—"}</strong></p>
        </div>
        <div class="mini-card">
          <h4>Vendor / Product</h4>
          <p class="mono fs-caption">${H.esc(row.vendor || "—")} / <strong>${H.esc(row.product || "—")}</strong></p>
          <p class="mono fs-caption">Published: <strong>${H.esc(row.published_at ? row.published_at.slice(0, 10) : "—")}</strong></p>
        </div>
      </div>
      ${row.title && row.title !== row.cve_id ? `<h4 class="mb-xs">${H.esc(row.title)}</h4>` : ""}
      <p class="mb-md">${H.esc(row.description || "No description stored.")}</p>
      ${row.required_action ? `
        <div class="note-card note-warn mb-md">
          <strong>CISA Required Action</strong>
          <p>${H.esc(row.required_action)}</p>
        </div>` : ""}
      <h4>Structured CPE Version Ranges (${row.cpe_count || 0}${row.cpe_count > cpeRanges.length ? `, showing first ${cpeRanges.length}` : ""})</h4>
      ${cpeHtml}
    `;

    window.HostGuardModal.open({
      title: row.cve_id,
      subtitle: `${row.vendor || "Unknown vendor"} · ${row.product || "Unknown product"}`,
      size: "lg",
      content,
    });
  }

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

  H.init({
    slug: "cve_intel_page",
    render(root, data) {
      const sources = Array.isArray(data.sources) ? data.sources : [];
      const breakdown = Array.isArray(data.source_breakdown) ? data.source_breakdown : [];
      const syncRuns = Array.isArray(data.sync_runs) ? data.sync_runs : [];
      const retention = data.retention || { critical_days: 730, standard_days: 365 };
      const totalCves = Number(data.total_cves) || 0;

      const sourceCardsHtml = sources.map((src) => {
        const lr = src.last_run;
        const statusBadge = !lr
          ? `<span class="badge badge-muted">NO RUNS</span>`
          : lr.status === "ok"
            ? `<span class="badge badge-ok">OK</span>`
            : `<span class="badge badge-alert">ERROR</span>`;
        const lastMeta = lr
          ? `Last: ${H.esc(H.formatAge(lr.ran_at))} (+${lr.added_count} new, ${lr.enriched_count} enriched, ${lr.skipped_old_count} old skipped)`
          : "Never synced yet";
        return `
          <div class="mini-card">
            <h4>${H.esc(src.name)} ${statusBadge}</h4>
            <p class="mono fs-caption">Stored: <strong>${Number(src.stored_count || 0).toLocaleString()}</strong> CVEs${src.has_cpe_ranges ? ` · <strong>${Number(data.with_cpe_ranges_count || 0).toLocaleString()}</strong> with CPE ranges` : ""}</p>
            <p class="fs-caption mt-xs">${H.esc(src.fetch_policy)}</p>
            <p class="fs-caption text-dim mt-xs">${H.esc(src.provides)}</p>
            <p class="mono fs-caption text-dim mt-xs">${lastMeta}</p>
            <p class="cell-url mt-xs" title="${H.esc(src.url)}">${H.esc(src.url)}</p>
          </div>
        `;
      }).join("");

      const breakdownHtml = breakdown.map((b) => {
        const pct = totalCves ? Math.max(1, Math.round((b.count / totalCves) * 100)) : 0;
        return `
          <tr>
            <td>${sourceBadges(b.sources)}</td>
            <td class="mono"><strong>${b.count.toLocaleString()}</strong></td>
            <td class="mono">${pct}%</td>
          </tr>
        `;
      }).join("");

      const runsHtml = syncRuns.length
        ? syncRuns.map((r) => `
            <tr>
              <td class="mono cell-nowrap">${H.esc(H.formatDateTime(r.ran_at))}</td>
              <td><span class="badge badge-muted">${H.esc(r.source)}</span></td>
              <td>${r.status === "ok" ? `<span class="badge badge-ok">OK</span>` : `<span class="badge badge-alert">ERROR</span>`}</td>
              <td class="mono">+${r.added_count}</td>
              <td class="mono">${r.enriched_count}</td>
              <td class="mono">${r.skipped_old_count}</td>
              <td class="cell-wrap mono fs-caption">${r.error ? H.esc(r.error) : "—"}</td>
            </tr>`).join("")
        : `<tr><td colspan="7" class="cell-empty">No sync runs logged yet.</td></tr>`;

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">TOTAL STORED CVES</span>
            <div class="kpi-value">${totalCves.toLocaleString()}</div>
            <span class="kpi-sub">DB size: ${H.esc(H.formatBytes(data.db_size_bytes || 0))}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">CISA KEV (EXPLOITED)</span>
            <div class="kpi-value val-alert">${Number(data.cisa_kev_count || 0).toLocaleString()}</div>
            <span class="kpi-sub">High EPSS (≥0.70): ${Number(data.high_epss_count || 0).toLocaleString()}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">NVD WITH CPE RANGES</span>
            <div class="kpi-value val-ok">${Number(data.with_cpe_ranges_count || 0).toLocaleString()}</div>
            <span class="kpi-sub">Total NVD rows: ${Number(data.nvd_count || 0).toLocaleString()}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">RETENTION TIERS</span>
            <div class="kpi-value">${Math.round(retention.critical_days / 365)}y / ${Math.round(retention.standard_days / 365)}y</div>
            <span class="kpi-sub">${Number(data.critical_tier_2y || 0).toLocaleString()} critical · ${Number(data.standard_tier_1y || 0).toLocaleString()} standard</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Active Threat Intel Sources (${sources.length})</h2>
            <span class="panel-sub mono">Published span: ${H.esc((data.earliest_published || "—").slice(0, 10))} → ${H.esc((data.latest_published || "—").slice(0, 10))}</span>
          </div>
          <div class="section-grid-cards">${sourceCardsHtml}</div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Stored CVE Database Browser</h2>
            <span class="panel-sub mono">Server-side search &amp; pagination directly over data/hostguard.db (read-only). Click a row for details &amp; CPE bounds.</span>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="ciSearch" placeholder="Search CVE ID, vendor, product, or description..." />
            <select class="filter-select" id="ciSource">
              <option value="all">All sources</option>
              <option value="nvd">NIST NVD</option>
              <option value="cisa_kev">CISA KEV</option>
              <option value="epss">FIRST EPSS</option>
            </select>
            <select class="filter-select" id="ciSeverity">
              <option value="all">All severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="UNRATED">Unrated</option>
            </select>
            <select class="filter-select" id="ciFlags">
              <option value="all">All records</option>
              <option value="kev">CISA KEV only</option>
              <option value="cpe">Has CPE ranges</option>
            </select>
            <span class="toolbar-count" id="ciCount">Loading…</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>CVE ID</th>
                  <th>Severity</th>
                  <th>Vendor / Product</th>
                  <th>CVSS / EPSS</th>
                  <th>Sources</th>
                  <th>CPE Bounds</th>
                  <th>Published</th>
                </tr>
              </thead>
              <tbody id="ciBody"></tbody>
            </table>
          </div>
          <div class="pagination-bar">
            <div class="mono" id="ciRange">—</div>
            <div class="pagination-controls">
              <label class="mono text-dim" for="ciPageSize">Rows</label>
              <select class="page-size-select" id="ciPageSize" aria-label="Rows per page">
                <option value="25">25</option>
                <option value="50">50</option>
                <option value="100">100</option>
              </select>
              <button type="button" class="page-btn" id="ciPrev">&larr; Prev</button>
              <div class="pagination-controls" id="ciPages"></div>
              <button type="button" class="page-btn" id="ciNext">Next &rarr;</button>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Source Overlap Breakdown</h2>
            <span class="panel-sub mono">Exact distribution in cves table</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Source Combination</th><th>CVEs</th><th>Share</th></tr></thead>
              <tbody>${breakdownHtml}</tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Recent Sync Runs (${syncRuns.length})</h2>
            <span class="panel-sub mono">Schedule: Daily at 03:00 local time · python -m intel</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source</th>
                  <th>Status</th>
                  <th>Added</th>
                  <th>Enriched</th>
                  <th>Skipped Old</th>
                  <th>Error</th>
                </tr>
              </thead>
              <tbody>${runsHtml}</tbody>
            </table>
          </div>
        </section>
      `;

      const searchEl = document.getElementById("ciSearch");
      const sourceEl = document.getElementById("ciSource");
      const sevEl = document.getElementById("ciSeverity");
      const flagsEl = document.getElementById("ciFlags");
      const countEl = document.getElementById("ciCount");
      const bodyEl = document.getElementById("ciBody");
      const rangeEl = document.getElementById("ciRange");
      const pagesEl = document.getElementById("ciPages");
      const prevBtn = document.getElementById("ciPrev");
      const nextBtn = document.getElementById("ciNext");
      const pageSizeEl = document.getElementById("ciPageSize");

      searchEl.value = browserState.q;
      sourceEl.value = browserState.source;
      sevEl.value = browserState.severity;
      flagsEl.value = browserState.kev ? "kev" : browserState.cpe ? "cpe" : "all";
      pageSizeEl.value = String(browserState.pageSize);

      let fetchSeq = 0;
      let searchTimer = null;

      async function fetchPage() {
        const seq = ++fetchSeq;
        const qs = new URLSearchParams({
          q: browserState.q,
          source: browserState.source,
          severity: browserState.severity,
          kev: browserState.kev ? "1" : "0",
          cpe: browserState.cpe ? "1" : "0",
          page: String(browserState.page),
          page_size: String(browserState.pageSize),
        });
        bodyEl.innerHTML = `<tr><td colspan="7" class="cell-empty mono">Querying data/hostguard.db…</td></tr>`;
        try {
          const resp = await fetch(`/api/intel/cves?${qs.toString()}`, { credentials: "same-origin" });
          if (seq !== fetchSeq) return;
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const res = await resp.json();
          const items = Array.isArray(res.items) ? res.items : [];
          const total = Number(res.total) || 0;
          const totalPages = Math.max(1, Number(res.total_pages) || 1);
          browserState.page = Number(res.page) || 1;
          const startIdx = (browserState.page - 1) * browserState.pageSize;

          countEl.textContent = `${total.toLocaleString()} matched`;
          rangeEl.textContent = total
            ? `Showing ${startIdx + 1}–${startIdx + items.length} of ${total.toLocaleString()} · Page ${browserState.page} / ${totalPages}`
            : "Showing 0 of 0";
          prevBtn.disabled = browserState.page <= 1;
          nextBtn.disabled = browserState.page >= totalPages;

          pagesEl.innerHTML = buildPageNumbers(browserState.page, totalPages)
            .map((tok) =>
              tok === "..."
                ? `<span class="mono text-dim">…</span>`
                : `<button type="button" class="page-btn${tok === browserState.page ? " active" : ""}" data-page="${tok}">${tok}</button>`
            )
            .join("");
          pagesEl.querySelectorAll("button[data-page]").forEach((btn) => {
            btn.addEventListener("click", () => {
              browserState.page = Number(btn.dataset.page);
              fetchPage();
            });
          });

          if (!items.length) {
            bodyEl.innerHTML = `<tr><td colspan="7" class="cell-empty">No matching CVEs found.</td></tr>`;
            return;
          }

          bodyEl.innerHTML = items.map((row, idx) => `
            <tr data-row-idx="${idx}" style="cursor:pointer;">
              <td class="mono cell-nowrap"><strong>${H.esc(row.cve_id)}</strong>${row.in_cisa_kev ? ` <span class="badge badge-alert">KEV</span>` : ""}</td>
              <td>${H.severityBadge(row.severity || "UNRATED")}</td>
              <td class="cell-wrap">
                <span class="cell-primary">${H.esc(row.product || "—")}</span>
                <span class="cell-sub mono">${H.esc(row.vendor || "—")}</span>
              </td>
              <td class="mono cell-nowrap">
                ${row.cvss_score != null ? `CVSS ${H.esc(row.cvss_score)}` : "CVSS —"}
                ${row.epss_score != null ? `<span class="cell-sub mono">EPSS ${(Number(row.epss_score) * 100).toFixed(1)}%</span>` : ""}
              </td>
              <td>${sourceBadges(row.sources)}</td>
              <td class="mono">${row.cpe_count ? `<span class="badge badge-ok">${row.cpe_count}</span>` : `<span class="text-dim">—</span>`}</td>
              <td class="mono cell-nowrap">${H.esc(row.published_at ? row.published_at.slice(0, 10) : "—")}</td>
            </tr>
          `).join("");

          bodyEl.querySelectorAll("tr[data-row-idx]").forEach((tr) => {
            tr.addEventListener("click", () => openCveModal(items[Number(tr.dataset.rowIdx)]));
          });
        } catch (err) {
          if (seq !== fetchSeq) return;
          bodyEl.innerHTML = `<tr><td colspan="7" class="cell-empty">Failed to query CVEs: ${H.esc(err.message)}</td></tr>`;
        }
      }

      searchEl.addEventListener("input", () => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(() => {
          browserState.q = searchEl.value.trim();
          browserState.page = 1;
          fetchPage();
        }, 250);
      });
      sourceEl.addEventListener("change", () => {
        browserState.source = sourceEl.value;
        browserState.page = 1;
        fetchPage();
      });
      sevEl.addEventListener("change", () => {
        browserState.severity = sevEl.value;
        browserState.page = 1;
        fetchPage();
      });
      flagsEl.addEventListener("change", () => {
        browserState.kev = flagsEl.value === "kev";
        browserState.cpe = flagsEl.value === "cpe";
        browserState.page = 1;
        fetchPage();
      });
      pageSizeEl.addEventListener("change", () => {
        browserState.pageSize = Number(pageSizeEl.value) || 25;
        browserState.page = 1;
        fetchPage();
      });
      prevBtn.addEventListener("click", () => {
        if (browserState.page > 1) {
          browserState.page -= 1;
          fetchPage();
        }
      });
      nextBtn.addEventListener("click", () => {
        browserState.page += 1;
        fetchPage();
      });

      fetchPage();
    },
  });
})();
