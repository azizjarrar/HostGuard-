(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  H.init({
    slug: "ai_security_report_result_page",
    render(root, data) {
      const risk = String(data.overall_risk || "UNKNOWN").toUpperCase();
      const riskCls =
        risk === "CRITICAL" || risk === "HIGH" ? "val-alert" :
        risk === "MEDIUM" ? "val-warn" :
        risk === "LOW" ? "val-ok" : "";

      const findings = Array.isArray(data.findings) ? data.findings : [];
      const actions = Array.isArray(data.immediate_actions) ? data.immediate_actions : [];
      const sections = Array.isArray(data.sections_analyzed) ? data.sections_analyzed : [];
      const removedCves = Array.isArray(data.unverified_cves_removed) ? data.unverified_cves_removed : [];
      const email = data.email_delivery || {};

      const emailLabel = email.sent
        ? "SENT"
        : email.dry_run
          ? "DRY RUN"
          : "NOT SENT";
      const emailCls = email.sent ? "val-ok" : email.dry_run ? "val-warn" : "";

      const findingsHtml = findings.length === 0
        ? `<div class="empty-state"><strong>No security findings reported</strong><p>The latest AI analysis did not flag any anomalies in the analyzed delta.</p></div>`
        : `<div class="card-stack">${findings.map((f) => {
            const sev = String(f.severity || "LOW").toLowerCase();
            const evidence = Array.isArray(f.evidence) ? f.evidence : [];
            const relCves = Array.isArray(f.related_cves) ? f.related_cves : [];
            const rem = Array.isArray(f.remediation) ? f.remediation : [];
            return `
              <article class="detail-card sev-${H.esc(sev)}">
                <div class="detail-card-head">
                  <h4 class="detail-card-title">${H.esc(f.title || "Untitled finding")}</h4>
                  <div class="detail-badges">
                    ${H.severityBadge(f.severity)}
                    ${f.category ? `<span class="badge badge-info">${H.esc(f.category)}</span>` : ""}
                    ${relCves.map((c) => `<span class="badge badge-alert">${H.esc(c)}</span>`).join("")}
                  </div>
                </div>
                <p class="detail-desc">${H.esc(f.explanation || "")}</p>
                ${evidence.length ? `
                  <div>
                    <span class="kpi-label mono">Evidence (${evidence.length})</span>
                    <div class="evidence-box">${evidence.map((line) => H.esc(line)).join("\n")}</div>
                  </div>` : ""}
                ${rem.length ? `
                  <div class="mt-md">
                    <span class="kpi-label mono">Remediation Steps</span>
                    <ul class="detail-list">${rem.map((r) => `<li>${H.esc(r)}</li>`).join("")}</ul>
                  </div>` : ""}
              </article>
            `;
          }).join("")}</div>`;

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">OVERALL RISK</span>
            <div class="kpi-value ${riskCls}">${H.esc(risk)}</div>
            <span class="kpi-sub">${H.esc(H.formatDateTime(data.generated_at))}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">MODEL</span>
            <div class="kpi-value kpi-value-md">${H.esc(data.model || "—")}</div>
            <span class="kpi-sub">Provider: ${H.esc(data.provider || "—")}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">FINDINGS</span>
            <div class="kpi-value ${findings.length ? "val-warn" : "val-ok"}">${findings.length}</div>
            <span class="kpi-sub">${removedCves.length} unverified CVE(s) stripped${data.trace_id ? ` · <a href="../ai_telemetry_page/">Trace ${H.esc(String(data.trace_id).slice(0, 8))}</a>` : ""}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">EMAIL ALERT</span>
            <div class="kpi-value kpi-value-md ${emailCls}">${H.esc(emailLabel)}</div>
            <span class="kpi-sub">${H.esc(email.reason || (email.sent ? "Delivered via SMTP" : "No delivery detail"))}</span>
          </div>
        </section>

        <section class="summary-hero">
          <div class="flex-between">
            <span class="kpi-label mono">EXECUTIVE SUMMARY</span>
            <div class="inline-tags">
              ${sections.map((s) => `<span class="badge badge-muted">${H.esc(s)}</span>`).join("")}
            </div>
          </div>
          <p>${H.esc(data.executive_summary || "No executive summary recorded.")}</p>
        </section>

        <div class="two-col">
          <section class="panel">
            <div class="panel-head"><h2>Immediate Actions (${actions.length})</h2></div>
            ${actions.length
              ? `<ul class="detail-list">${actions.map((a) => `<li>${H.esc(a)}</li>`).join("")}</ul>`
              : `<p class="panel-sub">No immediate actions listed.</p>`}
          </section>
          <section class="panel">
            <div class="panel-head"><h2>Grounding &amp; Delivery</h2></div>
            <div class="detail-meta-grid">
              <div class="detail-meta-item"><span>Provider</span><strong>${H.esc(data.provider || "—")}</strong></div>
              <div class="detail-meta-item"><span>Model</span><strong>${H.esc(data.model || "—")}</strong></div>
              <div class="detail-meta-item"><span>Sections Analyzed</span><strong>${H.esc(sections.join(", ") || "—")}</strong></div>
              <div class="detail-meta-item"><span>Email Sent</span><strong>${email.sent ? "Yes" : "No"}</strong></div>
              <div class="detail-meta-item"><span>Dry Run Mode</span><strong>${email.dry_run ? "Yes" : "No"}</strong></div>
              <div class="detail-meta-item"><span>Delivery Note</span><strong>${H.esc(email.reason || "—")}</strong></div>
            </div>
            ${removedCves.length ? `
              <div class="mt-md">
                <span class="kpi-label mono">Unverified CVEs Removed by Guardrail</span>
                <div class="inline-tags mt-xs">
                  ${removedCves.map((c) => `<span class="badge badge-warn">${H.esc(c)}</span>`).join("")}
                </div>
              </div>` : ""}
          </section>
        </div>

        <section class="panel">
          <div class="panel-head">
            <h2>Detailed Findings (${findings.length})</h2>
            <span class="panel-sub mono">Grounded against real host telemetry</span>
          </div>
          ${findingsHtml}
        </section>
      `;
    },
  });
})();
