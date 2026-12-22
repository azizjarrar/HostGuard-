(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  H.init({
    slug: "gathering_information_page",
    render(root, data, payload) {
      const sources = Array.isArray(data.sources_loaded) ? data.sources_loaded : [];
      const extras = payload.extras || {};
      const wNew = extras.watcher_new || {};
      const wSent = extras.watcher_sent || {};

      const sp = data.suspicious_processes || {};
      const csvc = data.cve_service_matches || {};
      const csoft = data.cve_software_matches || {};
      const op = data.open_ports || {};
      const sr = data.system_resources || {};
      const us = data.user_sessions || {};
      const sw = data.running_software_summary || {};
      const svc = data.services_summary || {};
      const st = data.scheduled_tasks_summary || {};
      const startupEntries = Array.isArray(st.startup_or_cron_entries)
        ? st.startup_or_cron_entries
        : [];
      const startupCount = Array.isArray(st.startup_or_cron_entries)
        ? startupEntries.length
        : (Number(st.startup_or_cron_entries) || 0);

      const sections = [
        {
          title: "Suspicious Processes",
          badge: sp.total_suspicious ? `${sp.total_suspicious} flagged` : "0 flagged",
          cls: sp.total_suspicious ? "badge-alert" : "badge-ok",
          desc: `Scanned ${sp.total_processes_scanned ?? 0} active processes.`,
          age: sp.generated_at,
          href: "../suspicious_processes_page/",
        },
        {
          title: "CVE ↔ Services",
          badge: `${csvc.total_matches ?? 0} match(es)`,
          cls: csvc.total_matches ? "badge-warn" : "badge-ok",
          desc: `${csvc.high_confidence_matches ?? 0} high confidence · ${csvc.medium_confidence_matches ?? 0} medium confidence.`,
          age: csvc.generated_at,
          href: "../cve_service_match_page/",
        },
        {
          title: "CVE ↔ Software",
          badge: `${csoft.total_matches ?? 0} match(es)`,
          cls: csoft.high_confidence_matches ? "badge-alert" : (csoft.total_matches ? "badge-warn" : "badge-ok"),
          desc: `${csoft.high_confidence_matches ?? 0} high confidence · ${csoft.medium_confidence_matches ?? 0} medium confidence.`,
          age: csoft.generated_at,
          href: "../cve_software_match_page/",
        },
        {
          title: "Open Ports",
          badge: `${op.total_open_ports ?? 0} listening`,
          cls: op.externally_bound_count ? "badge-warn" : "badge-info",
          desc: `${op.externally_bound_count ?? 0} externally bound · ${op.localhost_only_count ?? 0} localhost only.`,
          age: op.generated_at,
          href: "../open_ports_page/",
        },
        {
          title: "System Resources",
          badge: `${(sr.anomalies || []).length} anomaly`,
          cls: (sr.anomalies || []).length ? "badge-warn" : "badge-ok",
          desc: `CPU ${sr.cpu_percent ?? "—"}% · RAM ${sr.memory_percent ?? "—"}% · ${(sr.disks || []).length} disk(s).`,
          age: sr.generated_at,
          href: "../system_resources_page/",
        },
        {
          title: "User Sessions",
          badge: `${(us.active_sessions || []).length} active`,
          cls: "badge-info",
          desc: `${(us.privileged_users || []).length} privileged/admin account(s).`,
          age: us.generated_at,
          href: "../user_sessions_page/",
        },
        {
          title: "Running Software Summary",
          badge: `${sw.total_apps ?? 0} apps`,
          cls: "badge-muted",
          desc: "Deduplicated active application inventory count included in AI bundle.",
          age: sw.generated_at,
          href: "../running_software_page/",
        },
        {
          title: "Services Summary",
          badge: `${svc.running_services ?? 0} / ${svc.total_services ?? 0}`,
          cls: "badge-muted",
          desc: "Running system services out of total discovered services.",
          age: svc.generated_at,
          href: "../cve_service_match_page/",
        },
        {
          title: "Scheduled Tasks Summary",
          badge: `${st.active_or_enabled_tasks ?? 0} / ${st.total_tasks ?? 0}`,
          cls: "badge-muted",
          desc: `${startupCount} startup or cron persistence entries.`,
          age: st.generated_at,
          href: "../scheduled_tasks_page/",
        },
      ];

      const extPorts = Array.isArray(op.externally_bound_ports) ? op.externally_bound_ports : [];
      const anomalies = Array.isArray(sr.anomalies) ? sr.anomalies : [];

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">SOURCES LOADED</span>
            <div class="kpi-value val-ok">${sources.length}</div>
            <span class="kpi-sub">Consolidated into AI bundle</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">EXTERNALLY BOUND PORTS</span>
            <div class="kpi-value ${extPorts.length ? "val-warn" : "val-ok"}">${op.externally_bound_count ?? extPorts.length}</div>
            <span class="kpi-sub">Included in AI network context</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">WATCHER PENDING DELTA</span>
            <div class="kpi-value ${(wNew.pending_sections || []).length ? "val-warn" : "val-ok"}">${(wNew.pending_sections || []).length}</div>
            <span class="kpi-sub">${H.esc(H.formatBytes(wNew.size_bytes || 0))} in gathering_information_new.json</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">SENT LOG HASHES</span>
            <div class="kpi-value">${wSent.sent_log_hashes ?? 0}</div>
            <span class="kpi-sub">FIFO cap: 2,000 hashes</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Bundle Sections (${sections.length})</h2>
            <span class="panel-sub mono">Generated ${H.esc(H.formatDateTime(data.generated_at))}</span>
          </div>
          <div class="section-grid-cards">
            ${sections.map((s) => `
              <div class="mini-card">
                <h4>${H.esc(s.title)} <span class="badge ${s.cls}">${H.esc(s.badge)}</span></h4>
                <p>${H.esc(s.desc)}</p>
                <p class="mono fs-caption text-dim">Updated ${H.esc(H.formatAge(s.age))}</p>
                <a href="${s.href}">Open detail page &rarr;</a>
              </div>
            `).join("")}
          </div>
        </section>

        <div class="two-col">
          <section class="panel">
            <div class="panel-head"><h2>Delta Watcher State</h2></div>
            <div class="detail-meta-grid">
              <div class="detail-meta-item"><span>Outbox File</span><strong>${wNew.exists ? "Present" : "Missing"} (${H.esc(H.formatBytes(wNew.size_bytes || 0))})</strong></div>
              <div class="detail-meta-item"><span>Outbox Modified</span><strong>${H.esc(H.formatAge(wNew.modified_at))}</strong></div>
              <div class="detail-meta-item"><span>Sent State File</span><strong>${wSent.exists ? "Present" : "Missing"} (${H.esc(H.formatBytes(wSent.size_bytes || 0))})</strong></div>
              <div class="detail-meta-item"><span>Sent Last Updated</span><strong>${H.esc(H.formatAge(wSent.updated_at))}</strong></div>
            </div>
            <div class="mt-md">
              <span class="kpi-label mono">Pending Delta Sections</span>
              <div class="inline-tags mt-xs">
                ${(wNew.pending_sections || []).length
                  ? wNew.pending_sections.map((k) => `<span class="badge badge-warn">${H.esc(k)}</span>`).join("")
                  : `<span class="badge badge-ok">No unsent delta sections</span>`}
              </div>
            </div>
          </section>

          <section class="panel">
            <div class="panel-head"><h2>Loaded Source Files &amp; Flags</h2></div>
            <div class="inline-tags mb-sm">
              ${sources.map((src) => `<span class="badge badge-info">${H.esc(src)}</span>`).join("")}
            </div>
            <span class="kpi-label mono">Resource Anomalies in Bundle</span>
            <div class="inline-tags mt-xs">
              ${anomalies.length
                ? anomalies.map((a) => `<span class="badge badge-alert">${H.esc(a)}</span>`).join("")
                : `<span class="badge badge-ok">None</span>`}
            </div>
          </section>
        </div>

        ${startupEntries.length ? `
          <section class="panel">
            <div class="panel-head">
              <h2>Startup &amp; Cron Entries in Bundle (${startupEntries.length})</h2>
              <a href="../scheduled_tasks_page/" class="mod-link">View all tasks &rarr;</a>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr><th>Name</th><th>Source</th><th>User</th><th>Command</th></tr>
                </thead>
                <tbody>
                  ${startupEntries.map((entry) => `
                    <tr>
                      <td class="cell-primary">${H.esc(entry.name || "—")}</td>
                      <td><span class="badge badge-info">${H.esc(entry.source || "—")}</span></td>
                      <td class="mono cell-meta-sm">${H.esc(entry.user || "—")}</td>
                      <td class="cell-cmd">${H.esc(entry.command || "—")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          </section>` : ""}

        ${extPorts.length ? `
          <section class="panel">
            <div class="panel-head">
              <h2>Externally Bound Ports in Bundle (${extPorts.length})</h2>
              <a href="../open_ports_page/" class="mod-link">View all open ports &rarr;</a>
            </div>
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr><th>Proto</th><th>Bind Address</th><th>Port</th><th>Process</th><th>PID</th></tr>
                </thead>
                <tbody>
                  ${extPorts.slice(0, 50).map((p) => `
                    <tr>
                      <td><span class="badge badge-muted">${H.esc(String(p.protocol || "").toUpperCase())}</span></td>
                      <td class="mono">${H.esc(p.address || p.bind_address || "—")}</td>
                      <td class="mono"><strong>${H.esc(p.port)}</strong></td>
                      <td>${H.esc(p.process || p.process_name || "—")}</td>
                      <td class="mono">${H.esc(p.pid ?? "—")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          </section>` : ""}
      `;
    },
  });
})();
