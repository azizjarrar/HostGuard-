(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  function formatDurationMs(ms) {
    const n = Number(ms) || 0;
    if (n >= 1000) return `${(n / 1000).toFixed(2)} s`;
    return `${n.toFixed(1)} ms`;
  }

  function formatAttrValue(val) {
    if (Array.isArray(val)) return val.join(", ");
    if (typeof val === "object" && val !== null) return JSON.stringify(val);
    return String(val);
  }

  function buildSpanDepths(spans) {
    const byId = new Map(spans.map((s) => [s.span_id, s]));
    const depthOf = (span, guard = 0) => {
      if (!span.parent_span_id || !byId.has(span.parent_span_id) || guard > 6) return 0;
      return 1 + depthOf(byId.get(span.parent_span_id), guard + 1);
    };
    return spans.map((s) => ({ span: s, depth: Math.min(2, depthOf(s)) }));
  }

  function openTraceModal(trace) {
    if (!window.HostGuardModal) return;
    const summary = trace.summary || {};
    const status = trace.status || {};
    const spans = Array.isArray(trace.spans) ? trace.spans : [];
    const spanRows = buildSpanDepths(spans);

    const minStart = spans.reduce(
      (acc, s) => Math.min(acc, Number(s.start_time_unix_nano) || acc),
      spans.length ? Number(spans[0].start_time_unix_nano) || 0 : 0
    );
    const maxEnd = spans.reduce(
      (acc, s) => Math.max(acc, Number(s.end_time_unix_nano) || acc),
      minStart + 1
    );
    const totalNs = Math.max(1, maxEnd - minStart);

    const wfHtml = spanRows
      .map(({ span, depth }) => {
        const sStart = Number(span.start_time_unix_nano) || minStart;
        const sEnd = Math.max(sStart, Number(span.end_time_unix_nano) || sStart);
        const leftPct = Math.max(0, Math.min(99, ((sStart - minStart) / totalNs) * 100));
        const widthPct = Math.max(1, Math.min(100 - leftPct, ((sEnd - sStart) / totalNs) * 100));
        const stCode = String((span.status || {}).code || "OK").toUpperCase();
        const isErr = stCode === "ERROR";
        const kind = String(span.kind || "INTERNAL").toUpperCase();
        const attrs = Object.entries(span.attributes || {});
        const events = Array.isArray(span.events) ? span.events : [];

        return `
          <div class="wf-row ${isErr ? "wf-error" : ""}">
            <div class="wf-top">
              <div class="wf-name-wrap depth-${depth}">
                <span class="wf-name" title="${H.esc(span.name)}">${H.esc(span.name)}</span>
                <span class="wf-kind">${H.esc(kind)}</span>
              </div>
              <div class="wf-track" title="Offset ${(Math.max(0, sStart - minStart) / 1e6).toFixed(1)} ms · Duration ${formatDurationMs(span.duration_ms)}">
                <div class="wf-bar kind-${H.esc(kind)} ${isErr ? "is-error" : ""}" style="left:${leftPct.toFixed(2)}%;width:${widthPct.toFixed(2)}%"></div>
              </div>
              <span class="wf-duration">${H.esc(formatDurationMs(span.duration_ms))}</span>
            </div>
            ${(attrs.length || events.length || isErr) ? `
              <div class="wf-details">
                ${isErr && (span.status || {}).message ? `<div class="wf-error-msg">${H.esc(span.status.message)}</div>` : ""}
                ${attrs.length ? `
                  <div class="wf-attrs">
                    ${attrs.map(([k, v]) => `<span class="wf-attr-pill">${H.esc(k)}=${H.esc(formatAttrValue(v))}</span>`).join("")}
                  </div>` : ""}
                ${events.length ? `
                  <div class="wf-events">
                    ${events.map((ev) => `<div class="wf-event">• <strong>${H.esc(ev.name)}</strong> ${H.esc(formatAttrValue(ev.attributes || {}))}</div>`).join("")}
                  </div>` : ""}
              </div>` : ""}
          </div>
        `;
      })
      .join("");

    const bodyHtml = `
      <div class="trace-meta-grid">
        <div class="trace-meta-card">
          <span class="trace-meta-label">Trace ID (W3C)</span>
          <span class="trace-meta-value">${H.esc(trace.trace_id)}</span>
        </div>
        <div class="trace-meta-card">
          <span class="trace-meta-label">Status</span>
          <span class="trace-meta-value">${H.severityBadge(status.code === "ERROR" ? "ALERT" : "OK")}</span>
        </div>
        <div class="trace-meta-card">
          <span class="trace-meta-label">Total Duration</span>
          <span class="trace-meta-value">${H.esc(formatDurationMs(trace.duration_ms))}</span>
        </div>
        <div class="trace-meta-card">
          <span class="trace-meta-label">Tokens (In / Out / Total)</span>
          <span class="trace-meta-value">${summary.input_tokens ?? "—"} / ${summary.output_tokens ?? "—"} / ${summary.total_tokens ?? "—"}</span>
        </div>
        <div class="trace-meta-card">
          <span class="trace-meta-label">Model / Mode</span>
          <span class="trace-meta-value">${H.esc(summary.provider || "—")}/${H.esc(summary.model || "—")} · ${H.esc(summary.report_mode || "—")}</span>
        </div>
        <div class="trace-meta-card">
          <span class="trace-meta-label">Risk / Findings / Stripped</span>
          <span class="trace-meta-value">${H.esc(summary.overall_risk || "—")} · ${summary.findings_count ?? 0} · ${summary.unverified_cves_removed ?? 0} stripped</span>
        </div>
      </div>
      <div class="panel-title">Span Waterfall (${spans.length} span${spans.length === 1 ? "" : "s"})</div>
      <div class="waterfall">${wfHtml}</div>
    `;

    window.HostGuardModal.open({
      title: `Trace ${String(trace.trace_id || "").slice(0, 12)}`,
      subtitle: `${trace.operation_name || "ai.triage_run"} · ${H.formatDateTime(trace.started_at)}`,
      size: "lg",
      content: bodyHtml,
    });
  }

  H.init({
    slug: "ai_telemetry_page",
    render(root, data) {
      const allTraces = Array.isArray(data.traces) ? data.traces : [];
      const total = Number(data.total_traces || allTraces.length);
      const okCount = Number(data.ok_count || 0);
      const errCount = Number(data.error_count || 0);
      const successRate = total ? `${((okCount / total) * 100).toFixed(0)}%` : "—";

      const state = {
        search: "",
        status: "all",
        mode: "all",
        page: 1,
        pageSize: 25,
      };

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">TOTAL TRACES</span>
            <div class="kpi-value">${total}</div>
            <span class="kpi-sub">${okCount} OK · ${errCount} error</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">SUCCESS RATE</span>
            <div class="kpi-value ${errCount ? "val-warn" : total ? "val-ok" : ""}">${H.esc(successRate)}</div>
            <span class="kpi-sub">Latest: ${H.esc(H.formatAge(data.generated_at))}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">AVG LATENCY</span>
            <div class="kpi-value kpi-value-md">${H.esc(total ? formatDurationMs(data.avg_duration_ms) : "—")}</div>
            <span class="kpi-sub">End-to-end AI pipeline</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">TOTAL TOKENS</span>
            <div class="kpi-value kpi-value-md">${Number(data.total_tokens || 0).toLocaleString()}</div>
            <span class="kpi-sub">In ${Number(data.total_input_tokens || 0).toLocaleString()} · Out ${Number(data.total_output_tokens || 0).toLocaleString()}</span>
          </div>
        </section>

        <div class="otel-note">
          <span>
            OpenTelemetry GenAI schema (W3C <code>trace_id</code> / <code>span_id</code>) saved locally in
            <code>data/ai_traces.jsonl</code> (500 traces / 50 MB FIFO cap).
            ${data.total_cves_stripped ? ` Stripped <strong>${Number(data.total_cves_stripped)}</strong> unverified CVE(s) across all runs.` : ""}
          </span>
          <span class="badge ${data.otlp_export_configured ? "badge-ok" : "badge-muted"}">
            ${data.otlp_export_configured ? "OTLP EXPORT ACTIVE" : "LOCAL ONLY (set HOSTGUARD_OTEL_ENDPOINT)"}
          </span>
        </div>

        <section class="panel">
          <div class="toolbar">
            <input type="search" id="otelSearch" class="search-input" placeholder="Search trace ID, model, mode, risk, or error..." />
            <select id="otelStatus" class="filter-select">
              <option value="all">All statuses</option>
              <option value="OK">OK only</option>
              <option value="ERROR">Errors only</option>
            </select>
            <select id="otelMode" class="filter-select">
              <option value="all">All modes</option>
              <option value="full_snapshot">Full snapshot</option>
              <option value="delta">Delta only</option>
            </select>
            <span class="count-label" id="otelCount"></span>
          </div>

          <div class="table-wrap">
            <table class="data-table otel-table">
              <thead>
                <tr>
                  <th>Trace ID</th>
                  <th>Started</th>
                  <th>Status</th>
                  <th>Mode / Model</th>
                  <th>Duration</th>
                  <th>Tokens</th>
                  <th>Risk</th>
                  <th>Email</th>
                  <th>Spans</th>
                </tr>
              </thead>
              <tbody id="otelBody"></tbody>
            </table>
          </div>

          <div class="pagination-bar" id="otelPagination" hidden></div>
        </section>
      `;

      const searchEl = root.querySelector("#otelSearch");
      const statusEl = root.querySelector("#otelStatus");
      const modeEl = root.querySelector("#otelMode");
      const countEl = root.querySelector("#otelCount");
      const bodyEl = root.querySelector("#otelBody");
      const pagEl = root.querySelector("#otelPagination");

      function getFiltered() {
        const q = state.search.trim().toLowerCase();
        return allTraces.filter((t) => {
          const st = String((t.status || {}).code || "OK").toUpperCase();
          const s = t.summary || {};
          if (state.status !== "all" && st !== state.status) return false;
          if (state.mode !== "all" && String(s.report_mode || "") !== state.mode) return false;
          if (!q) return true;
          const hay = [
            t.trace_id,
            t.operation_name,
            st,
            (t.status || {}).message,
            s.provider,
            s.model,
            s.report_mode,
            s.overall_risk,
            s.error,
          ]
            .join(" ")
            .toLowerCase();
          return hay.includes(q);
        });
      }

      function renderPagination(totalItems) {
        const totalPages = Math.max(1, Math.ceil(totalItems / state.pageSize));
        state.page = Math.min(state.page, totalPages);
        if (totalItems === 0) {
          pagEl.hidden = true;
          return;
        }
        pagEl.hidden = false;
        const startIdx = (state.page - 1) * state.pageSize + 1;
        const endIdx = Math.min(totalItems, state.page * state.pageSize);

        pagEl.innerHTML = `
          <span class="pagination-info">Showing ${startIdx}–${endIdx} of ${totalItems}</span>
          <div class="pagination-controls">
            <select id="otelPageSize" class="filter-select">
              ${[25, 50, 100, 200]
                .map((n) => `<option value="${n}" ${state.pageSize === n ? "selected" : ""}>${n} / page</option>`)
                .join("")}
            </select>
            <button type="button" class="page-btn" id="otelPrev" ${state.page <= 1 ? "disabled" : ""}>Prev</button>
            <span class="pagination-info">${state.page} / ${totalPages}</span>
            <button type="button" class="page-btn" id="otelNext" ${state.page >= totalPages ? "disabled" : ""}>Next</button>
          </div>
        `;
        pagEl.querySelector("#otelPageSize").addEventListener("change", (e) => {
          state.pageSize = Number(e.target.value) || 25;
          state.page = 1;
          renderTable();
        });
        pagEl.querySelector("#otelPrev").addEventListener("click", () => {
          if (state.page > 1) {
            state.page -= 1;
            renderTable();
          }
        });
        pagEl.querySelector("#otelNext").addEventListener("click", () => {
          if (state.page < totalPages) {
            state.page += 1;
            renderTable();
          }
        });
      }

      function renderTable() {
        const filtered = getFiltered();
        countEl.textContent = `${filtered.length} trace(s)`;
        const totalPages = Math.max(1, Math.ceil(filtered.length / state.pageSize));
        state.page = Math.min(state.page, totalPages);
        const start = (state.page - 1) * state.pageSize;
        const slice = filtered.slice(start, start + state.pageSize);

        if (slice.length === 0) {
          bodyEl.innerHTML = `<tr><td colspan="9" class="muted-cell">No matching AI traces found. Run an AI report to populate telemetry.</td></tr>`;
          renderPagination(0);
          return;
        }

        bodyEl.innerHTML = slice
          .map((t, idx) => {
            const st = String((t.status || {}).code || "OK").toUpperCase();
            const s = t.summary || {};
            const emailLabel = s.email_sent ? "SENT" : s.email_dry_run ? "DRY RUN" : "SKIPPED";
            const emailCls = s.email_sent ? "badge-ok" : s.email_dry_run ? "badge-warn" : "badge-muted";
            const tokTxt =
              s.input_tokens != null || s.output_tokens != null
                ? `${s.input_tokens ?? "—"} / ${s.output_tokens ?? "—"}`
                : "—";
            return `
              <tr>
                <td><button type="button" class="trace-id-btn" data-idx="${start + idx}">${H.esc(String(t.trace_id || "").slice(0, 10))}</button></td>
                <td class="cell-nowrap">${H.esc(H.formatDateTime(t.started_at))}</td>
                <td>${H.severityBadge(st === "ERROR" ? "ALERT" : "OK")}</td>
                <td class="otel-model-cell" title="${H.esc(`${s.provider || "—"}/${s.model || "—"}`)}">
                  <span class="badge badge-info">${H.esc(s.report_mode || "delta")}</span>
                  <span class="cell-sub mono">${H.esc(s.provider || "—")}/${H.esc(s.model || "—")}</span>
                </td>
                <td class="mono cell-nowrap">${H.esc(formatDurationMs(t.duration_ms))}</td>
                <td class="mono cell-nowrap">${H.esc(tokTxt)}</td>
                <td class="cell-nowrap">${s.overall_risk ? H.severityBadge(s.overall_risk) : "—"} <span class="muted-cell">${s.findings_count ?? 0}</span></td>
                <td class="cell-nowrap"><span class="badge ${emailCls}">${H.esc(emailLabel)}</span></td>
                <td class="mono">${Number(t.span_count || (t.spans || []).length)}</td>
              </tr>
            `;
          })
          .join("");

        bodyEl.querySelectorAll(".trace-id-btn").forEach((btn) => {
          btn.addEventListener("click", () => {
            const item = filtered[Number(btn.dataset.idx)];
            if (item) openTraceModal(item);
          });
        });

        renderPagination(filtered.length);
      }

      searchEl.addEventListener("input", () => {
        state.search = searchEl.value;
        state.page = 1;
        renderTable();
      });
      statusEl.addEventListener("change", () => {
        state.status = statusEl.value;
        state.page = 1;
        renderTable();
      });
      modeEl.addEventListener("change", () => {
        state.mode = modeEl.value;
        state.page = 1;
        renderTable();
      });

      renderTable();
    },
  });
})();
