(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  function formatMatchReason(raw) {
    const map = {
      cpe_exact_service_product_match_and_version_in_range: "Exact CPE service · version in range",
      cpe_service_product_match_no_version_bounds: "CPE service match · no version bounds",
      exact_service_match_and_version_in_range: "Exact service · version in range",
      alias_service_match_and_version_in_range: "Service alias · version in range",
      text_service_match_no_version_bounds: "Service name match · unverified range",
    };
    const key = String(raw || "").trim();
    if (!key) return "—";
    return map[key] || key.replace(/_/g, " ");
  }

  H.init({
    slug: "cve_service_match_page",
    render(root, data) {
      const matches = Array.isArray(data.matches) ? data.matches : [];
      const kevCount = matches.filter((m) => m.in_cisa_kev).length;

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">SERVICES CHECKED</span>
            <div class="kpi-value">${data.total_services_checked ?? 0}</div>
            <span class="kpi-sub">vs ${data.total_cves_checked ?? 0} local CVEs</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">TOTAL MATCHES</span>
            <div class="kpi-value ${matches.length ? "val-warn" : "val-ok"}">${data.total_matches ?? matches.length}</div>
            <span class="kpi-sub">${data.high_confidence_matches ?? 0} high · ${data.medium_confidence_matches ?? 0} medium</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">HIGH CONFIDENCE</span>
            <div class="kpi-value ${data.high_confidence_matches ? "val-alert" : "val-ok"}">${data.high_confidence_matches ?? 0}</div>
            <span class="kpi-sub">Version-verified CVE hits</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">CISA KEV LISTED</span>
            <div class="kpi-value ${kevCount ? "val-alert" : "val-ok"}">${kevCount}</div>
            <span class="kpi-sub">Actively exploited in the wild</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Matched Services &amp; CVEs (${matches.length})</h2>
            <span class="panel-sub mono">Source: ${H.esc(data.services_source || "data/services.json")} &harr; ${H.esc(data.cve_db_path || "data/hostguard.db")}</span>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="svcSearch" placeholder="Search service, CVE ID, vendor, version, or description..." />
            <select class="filter-select" id="svcConf">
              <option value="all">All confidence</option>
              <option value="HIGH">HIGH (version-verified)</option>
              <option value="MEDIUM">MEDIUM (product-only)</option>
            </select>
            <select class="filter-select" id="svcSev">
              <option value="all">All severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <span class="toolbar-count" id="svcCount">${matches.length} shown</span>
          </div>
          <div class="card-stack" id="svcList"></div>
        </section>
      `;

      const searchEl = document.getElementById("svcSearch");
      const confEl = document.getElementById("svcConf");
      const sevEl = document.getElementById("svcSev");
      const countEl = document.getElementById("svcCount");
      const listEl = document.getElementById("svcList");

      function draw() {
        const q = searchEl.value.trim().toLowerCase();
        const conf = confEl.value;
        const sev = sevEl.value;
        const filtered = matches.filter((m) => {
          if (conf !== "all" && String(m.match_confidence || "").toUpperCase() !== conf) return false;
          if (sev !== "all" && String(m.severity || "").toUpperCase() !== sev) return false;
          if (!q) return true;
          return JSON.stringify(m).toLowerCase().includes(q);
        });
        countEl.textContent = `${filtered.length} shown`;
        if (!filtered.length) {
          listEl.innerHTML = `<div class="empty-state"><strong>No matching service CVEs</strong><p>${matches.length ? "Adjust your search or filters." : "Zero CVEs matched your installed services."}</p></div>`;
          return;
        }
        listEl.innerHTML = filtered.map((m) => {
          const sevLow = String(m.severity || "medium").toLowerCase();
          return `
            <article class="detail-card sev-${H.esc(sevLow)}">
              <div class="detail-card-head">
                <h4 class="detail-card-title">${H.esc(m.service_display_name || m.service_name)} &mdash; <span class="mono text-sky">${H.esc(m.cve_id)}</span></h4>
                <div class="detail-badges">
                  ${H.severityBadge(m.severity)}
                  <span class="badge ${m.match_confidence === "HIGH" ? "badge-alert" : "badge-warn"}">${H.esc(m.match_confidence || "—")} CONFIDENCE</span>
                  ${m.version_verified ? `<span class="badge badge-ok">VERSION VERIFIED</span>` : `<span class="badge badge-muted">UNVERIFIED RANGE</span>`}
                  ${m.in_cisa_kev ? `<span class="badge badge-alert">CISA KEV</span>` : ""}
                  ${m.known_ransomware ? `<span class="badge badge-alert">RANSOMWARE</span>` : ""}
                </div>
              </div>
              <p class="detail-desc">${H.esc(m.description || "No description provided.")}</p>
              <div class="detail-meta-grid">
                <div class="detail-meta-item"><span>Service Name</span><strong>${H.esc(m.service_name || "—")} (${H.esc(m.service_status || "unknown")})</strong></div>
                <div class="detail-meta-item"><span>Service Version</span><strong class="mono">${H.esc(m.service_version || "unknown")}</strong></div>
                <div class="detail-meta-item"><span>Vendor</span><strong>${H.esc(m.service_vendor || m.cve_vendor || "—")}</strong></div>
                <div class="detail-meta-item"><span>CVE Product</span><strong>${H.esc(m.cve_product || "—")}</strong></div>
                <div class="detail-meta-item"><span>CVSS / EPSS</span><strong class="mono">CVSS ${m.cvss_score ?? "—"} · EPSS ${m.epss_score != null ? Number(m.epss_score).toFixed(4) : "—"}</strong></div>
                <div class="detail-meta-item"><span>Affected Range</span><strong class="mono">${H.esc(m.affected_range || "not specified")}</strong></div>
                <div class="detail-meta-item"><span>Sources</span><strong>${H.esc(m.cve_sources || "—")}</strong></div>
                <div class="detail-meta-item"><span>Match Reason</span><strong title="${H.esc(m.match_reason || "")}">${H.esc(formatMatchReason(m.match_reason))}</strong></div>
              </div>
              ${m.service_path ? `<div class="evidence-box">${H.esc(m.service_path)}</div>` : ""}
              ${m.required_action ? `<p class="detail-desc text-amber mt-sm mb-0"><strong>Required action:</strong> ${H.esc(m.required_action)}</p>` : ""}
            </article>
          `;
        }).join("");
      }

      searchEl.addEventListener("input", draw);
      confEl.addEventListener("change", draw);
      sevEl.addEventListener("change", draw);
      draw();
    },
  });
})();
