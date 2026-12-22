(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  function formatMatchReason(raw) {
    const map = {
      cpe_exact_product_match_and_version_in_range: "Exact CPE product · version in range",
      cpe_product_match_no_version_bounds: "CPE product match · no version bounds",
      exact_product_match_and_version_in_range: "Exact product · version in range",
      alias_product_match_and_version_in_range: "Product alias · version in range",
      text_product_match_no_version_bounds: "Product name match · unverified range",
    };
    const key = String(raw || "").trim();
    if (!key) return "—";
    return map[key] || key.replace(/_/g, " ");
  }

  H.init({
    slug: "cve_software_match_page",
    render(root, data) {
      const matches = Array.isArray(data.matches) ? data.matches : [];
      const kevCount = matches.filter((m) => m.in_cisa_kev).length;

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">SOFTWARE CHECKED</span>
            <div class="kpi-value">${data.total_software_checked ?? 0}</div>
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
            <h2>Matched Software &amp; CVEs (${matches.length})</h2>
            <span class="panel-sub mono">Source: ${H.esc(data.software_source || "data/running_software.json")} &harr; ${H.esc(data.cve_db_path || "data/hostguard.db")}</span>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="swSearch" placeholder="Search app name, CVE ID, vendor, version, executable..." />
            <select class="filter-select" id="swConf">
              <option value="all">All confidence</option>
              <option value="HIGH">HIGH (version-verified)</option>
              <option value="MEDIUM">MEDIUM (product-only)</option>
            </select>
            <select class="filter-select" id="swSev">
              <option value="all">All severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <span class="toolbar-count" id="swCount">${matches.length} shown</span>
          </div>
          <div class="card-stack" id="swList"></div>
        </section>
      `;

      const searchEl = document.getElementById("swSearch");
      const confEl = document.getElementById("swConf");
      const sevEl = document.getElementById("swSev");
      const countEl = document.getElementById("swCount");
      const listEl = document.getElementById("swList");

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
          listEl.innerHTML = `<div class="empty-state"><strong>No matching software CVEs</strong><p>${matches.length ? "Adjust your search or filters." : "Zero CVEs matched your running software."}</p></div>`;
          return;
        }
        listEl.innerHTML = filtered.map((m) => {
          const sevLow = String(m.severity || "medium").toLowerCase();
          return `
            <article class="detail-card sev-${H.esc(sevLow)}">
              <div class="detail-card-head">
                <h4 class="detail-card-title">${H.esc(m.software_name || m.software_executable)} <span class="mono text-dim fw-normal">v${H.esc(m.software_version || "?")}</span> &mdash; <span class="mono text-sky">${H.esc(m.cve_id)}</span></h4>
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
                <div class="detail-meta-item"><span>Executable</span><strong class="mono">${H.esc(m.software_executable || "—")}</strong></div>
                <div class="detail-meta-item"><span>Software Vendor</span><strong>${H.esc(m.software_vendor || "—")}</strong></div>
                <div class="detail-meta-item"><span>CVE Vendor / Product</span><strong>${H.esc(m.cve_vendor || "—")} / ${H.esc(m.cve_product || "—")}</strong></div>
                <div class="detail-meta-item"><span>CVSS / EPSS</span><strong class="mono">CVSS ${m.cvss_score ?? "—"} · EPSS ${m.epss_score != null ? Number(m.epss_score).toFixed(4) : "—"}</strong></div>
                <div class="detail-meta-item"><span>Affected Range</span><strong class="mono">${H.esc(m.affected_range || "not specified")}</strong></div>
                <div class="detail-meta-item"><span>Sources</span><strong>${H.esc(m.cve_sources || "—")}</strong></div>
                <div class="detail-meta-item"><span>Match Reason</span><strong title="${H.esc(m.match_reason || "")}">${H.esc(formatMatchReason(m.match_reason))}</strong></div>
              </div>
              ${m.software_path ? `<div class="evidence-box">${H.esc(m.software_path)}</div>` : ""}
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
