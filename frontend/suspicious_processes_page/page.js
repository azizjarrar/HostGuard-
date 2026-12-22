(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  H.init({
    slug: "suspicious_processes_page",
    render(root, data, payload) {
      const items = Array.isArray(data.suspicious_processes) ? data.suspicious_processes : [];
      const scanned = Number(data.total_processes_scanned || 0);
      const flagged = Number(data.total_suspicious ?? items.length);
      const highCount = items.filter((p) => ["CRITICAL", "HIGH"].includes(String(p.severity || "").toUpperCase())).length;

      const allMeta = (payload.extras && payload.extras.all_processes) || {};
      const allData = allMeta.data || null;
      const allProcs = allData && Array.isArray(allData.processes) ? allData.processes : [];
      const suspiciousByPid = new Map();
      items.forEach((p) => {
        if (p && p.pid !== undefined && p.pid !== null) suspiciousByPid.set(Number(p.pid), p);
      });

      const allProcsSection = !allMeta.exists ? `
        <section class="panel">
          <div class="panel-head">
            <h2>All Running Processes</h2>
            <span class="panel-sub mono">data/all_processes.json</span>
          </div>
          <div class="empty-state">
            <strong>Full process inventory not generated yet</strong>
            <p>Run <code>python -m suspicious_processes --once</code> (or wait for the next 5-minute scan in <code>python run_all.py</code>) to save <code>data/all_processes.json</code>.</p>
          </div>
        </section>
      ` : allMeta.error ? `
        <section class="panel">
          <div class="panel-head"><h2>All Running Processes</h2></div>
          <div class="note-card note-alert">
            <strong>Could not parse data/all_processes.json</strong>
            <p>${H.esc(allMeta.error)}</p>
          </div>
        </section>
      ` : `
        <section class="panel">
          <div class="panel-head">
            <h2>All Running Processes (${allProcs.length})</h2>
            <span class="panel-sub mono">Source: ${H.esc(allMeta.source_file || "data/all_processes.json")} · ${H.esc(H.formatBytes(allMeta.size_bytes || 0))} · Updated ${H.esc(H.formatAge(allData.generated_at || allMeta.modified_at))}</span>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="allProcSearch" placeholder="Search process name, PID, PPID, parent, user, path, or command line..." />
            <select class="filter-select" id="allProcFilter">
              <option value="all">All processes</option>
              <option value="suspicious">Suspicious only</option>
              <option value="clean">Clean only</option>
              <option value="cmdline">With command line</option>
              <option value="path">With executable path</option>
            </select>
            <span class="toolbar-count" id="allProcCount">${allProcs.length} shown</span>
          </div>
          <div class="table-wrap">
            <table class="data-table procs-table">
              <thead>
                <tr>
                  <th class="col-status">Status</th>
                  <th class="col-proc">Process</th>
                  <th class="col-pid">PID / PPID</th>
                  <th class="col-user">User</th>
                  <th class="col-cmd">Command Line</th>
                </tr>
              </thead>
              <tbody id="allProcBody"></tbody>
            </table>
          </div>
          <div class="pagination-bar" id="allProcPagination">
            <div class="mono" id="allProcRange">—</div>
            <div class="pagination-controls">
              <label class="mono text-dim" for="allProcPageSize">Rows</label>
              <select class="page-size-select" id="allProcPageSize" aria-label="Rows per page">
                <option value="25" selected>25</option>
                <option value="50">50</option>
                <option value="100">100</option>
                <option value="200">200</option>
              </select>
              <button type="button" class="page-btn" id="allProcPrev">&larr; Prev</button>
              <div class="pagination-controls" id="allProcPages"></div>
              <button type="button" class="page-btn" id="allProcNext">Next &rarr;</button>
            </div>
          </div>
        </section>
      `;

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">PROCESSES SCANNED</span>
            <div class="kpi-value">${scanned || allProcs.length}</div>
            <span class="kpi-sub">Active processes captured</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">SUSPICIOUS FLAGGED</span>
            <div class="kpi-value ${flagged ? "val-alert" : "val-ok"}">${flagged}</div>
            <span class="kpi-sub">${flagged ? "Review detections below" : "All processes clean"}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">HIGH / CRITICAL</span>
            <div class="kpi-value ${highCount ? "val-alert" : "val-ok"}">${highCount}</div>
            <span class="kpi-sub">Highest-priority rule hits</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">LAST SCAN</span>
            <div class="kpi-value kpi-value-md">${H.esc(H.formatAge(data.generated_at))}</div>
            <span class="kpi-sub">${H.esc(H.formatDateTime(data.generated_at))}</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Flagged Suspicious Processes (${items.length})</h2>
            <span class="panel-sub mono">Fed to AI · Filters: encoded PowerShell, reverse shells, temp-dir execution, LOLBins, parent anomalies</span>
          </div>
          ${items.length === 0 ? `
            <div class="empty-state">
              <strong>No suspicious processes detected</strong>
              <p>Scanned <strong>${scanned || allProcs.length}</strong> running processes cleanly with zero rule hits.</p>
            </div>
          ` : `
            <div class="toolbar">
              <input type="search" class="search-input" id="procSearch" placeholder="Search flagged name, PID, command line, user, or reason..." />
              <select class="filter-select" id="procSev">
                <option value="all">All severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
              <span class="toolbar-count" id="procCount">${items.length} shown</span>
            </div>
            <div class="card-stack" id="procList"></div>
          `}
        </section>

        ${allProcsSection}
      `;

      // Bind Flagged Processes filter
      if (items.length > 0) {
        const searchEl = document.getElementById("procSearch");
        const sevEl = document.getElementById("procSev");
        const countEl = document.getElementById("procCount");
        const listEl = document.getElementById("procList");

        function drawFlagged() {
          const q = searchEl.value.trim().toLowerCase();
          const sev = sevEl.value;
          const filtered = items.filter((p) => {
            if (sev !== "all" && String(p.severity || "").toUpperCase() !== sev) return false;
            if (!q) return true;
            return JSON.stringify(p).toLowerCase().includes(q);
          });
          countEl.textContent = `${filtered.length} shown`;
          if (!filtered.length) {
            listEl.innerHTML = `<div class="empty-state"><strong>No matching detections</strong><p>Adjust your search or severity filter.</p></div>`;
            return;
          }
          listEl.innerHTML = filtered.map((p) => {
            const reasons = Array.isArray(p.reasons) ? p.reasons : [];
            const rules = Array.isArray(p.matched_rules) ? p.matched_rules : [];
            const sevLow = String(p.severity || "medium").toLowerCase();
            return `
              <article class="detail-card sev-${H.esc(sevLow)}">
                <div class="detail-card-head">
                  <h4 class="detail-card-title">${H.esc(p.name || "Process")} <span class="mono text-dim fw-normal">PID ${H.esc(p.pid ?? "?")}</span></h4>
                  <div class="detail-badges">
                    ${H.severityBadge(p.severity)}
                    ${rules.map((r) => `<span class="badge badge-info">${H.esc(r)}</span>`).join("")}
                  </div>
                </div>
                <div class="detail-meta-grid">
                  <div class="detail-meta-item"><span>User</span><strong>${H.esc(p.user || "—")}</strong></div>
                  <div class="detail-meta-item"><span>Parent Process</span><strong>${H.esc(p.parent_name || "—")} ${p.ppid != null ? `(PPID ${H.esc(p.ppid)})` : ""}</strong></div>
                  <div class="detail-meta-item"><span>Executable Path</span><strong>${H.esc(p.executable_path || "—")}</strong></div>
                </div>
                ${p.command_line ? `
                  <div class="mt-sm">
                    <span class="kpi-label mono">Command Line</span>
                    <div class="evidence-box">${H.esc(p.command_line)}</div>
                  </div>` : ""}
                ${reasons.length ? `
                  <div class="mt-sm">
                    <span class="kpi-label mono">Reasons</span>
                    <div class="inline-tags mt-xs">
                      ${reasons.map((r) => `<span class="badge badge-warn">${H.esc(r)}</span>`).join("")}
                    </div>
                  </div>` : ""}
              </article>
            `;
          }).join("");
        }

        searchEl.addEventListener("input", drawFlagged);
        sevEl.addEventListener("change", drawFlagged);
        drawFlagged();
      }

      // Bind All Running Processes table with pagination & expandable command lines
      if (allMeta.exists && !allMeta.error && allProcs.length > 0) {
        const allSearch = document.getElementById("allProcSearch");
        const allFilter = document.getElementById("allProcFilter");
        const allCount = document.getElementById("allProcCount");
        const allBody = document.getElementById("allProcBody");
        const allRange = document.getElementById("allProcRange");
        const allPages = document.getElementById("allProcPages");
        const allPrev = document.getElementById("allProcPrev");
        const allNext = document.getElementById("allProcNext");
        const allPageSize = document.getElementById("allProcPageSize");

        let currentPage = 1;
        let pageSize = Number(allPageSize.value) || 25;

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

        function drawAll() {
          const q = allSearch.value.trim().toLowerCase();
          const mode = allFilter.value;
          const filtered = allProcs.filter((p) => {
            const hit = suspiciousByPid.get(Number(p.pid));
            if (mode === "suspicious" && !hit) return false;
            if (mode === "clean" && hit) return false;
            if (mode === "cmdline" && !String(p.command_line || "").trim()) return false;
            if (mode === "path" && !String(p.executable_path || "").trim()) return false;
            if (!q) return true;
            return `${p.name} ${p.pid} ${p.ppid ?? ""} ${p.parent_name || ""} ${p.user || ""} ${p.executable_path || ""} ${p.command_line || ""}`.toLowerCase().includes(q);
          });

          const total = filtered.length;
          const totalPages = Math.max(1, Math.ceil(total / pageSize));
          if (currentPage > totalPages) currentPage = totalPages;
          const startIdx = (currentPage - 1) * pageSize;
          const pageRows = filtered.slice(startIdx, startIdx + pageSize);

          allCount.textContent = `${total} matched`;
          allRange.textContent = total
            ? `Showing ${startIdx + 1}–${startIdx + pageRows.length} of ${total} · Page ${currentPage} / ${totalPages}`
            : "Showing 0 of 0";

          allPrev.disabled = currentPage <= 1;
          allNext.disabled = currentPage >= totalPages;

          allPages.innerHTML = buildPageNumbers(currentPage, totalPages)
            .map((tok) =>
              tok === "..."
                ? `<span class="mono text-dim">…</span>`
                : `<button type="button" class="page-btn${tok === currentPage ? " active" : ""}" data-page="${tok}">${tok}</button>`
            )
            .join("");

          allPages.querySelectorAll("button[data-page]").forEach((btn) => {
            btn.addEventListener("click", () => {
              currentPage = Number(btn.dataset.page);
              drawAll();
            });
          });

          if (!pageRows.length) {
            allBody.innerHTML = `<tr><td colspan="5" class="cell-empty">No matching processes found.</td></tr>`;
            return;
          }

          allBody.innerHTML = pageRows.map((p) => {
            const hit = suspiciousByPid.get(Number(p.pid));
            const statusBadge = hit
              ? H.severityBadge(hit.severity)
              : `<span class="badge badge-ok">CLEAN</span>`;
            const parentLine = p.ppid != null
              ? `PPID ${p.ppid}${p.parent_name ? ` · ${p.parent_name}` : ""}`
              : (p.parent_name || "—");
            const cmd = String(p.command_line || "").trim();
            const isLong = cmd.length > 260;
            const cmdHtml = cmd
              ? `<div class="${isLong ? "cmd-clamp" : ""}">${H.esc(cmd)}</div>${isLong ? `<button type="button" class="cmd-toggle">Show full</button>` : ""}`
              : `<span class="text-dim">—</span>`;
            return `
              <tr>
                <td>${statusBadge}</td>
                <td>
                  <span class="cell-primary">${H.esc(p.name || "Unknown")}</span>
                  ${p.executable_path ? `<span class="cell-sub mono">${H.esc(p.executable_path)}</span>` : ""}
                </td>
                <td class="mono cell-nowrap">
                  <span>${H.esc(p.pid)}</span>
                  <span class="cell-sub cell-sub-flat">${H.esc(parentLine)}</span>
                </td>
                <td class="mono cell-meta-sm">${H.esc(p.user || "—")}</td>
                <td class="cell-cmd">${cmdHtml}</td>
              </tr>
            `;
          }).join("");

          allBody.querySelectorAll(".cmd-toggle").forEach((btn) => {
            btn.addEventListener("click", () => {
              const box = btn.previousElementSibling;
              const collapsed = box.classList.toggle("cmd-clamp");
              btn.textContent = collapsed ? "Show full" : "Collapse";
            });
          });
        }

        allSearch.addEventListener("input", () => { currentPage = 1; drawAll(); });
        allFilter.addEventListener("change", () => { currentPage = 1; drawAll(); });
        allPageSize.addEventListener("change", () => {
          pageSize = Number(allPageSize.value) || 25;
          currentPage = 1;
          drawAll();
        });
        allPrev.addEventListener("click", () => {
          if (currentPage > 1) { currentPage -= 1; drawAll(); }
        });
        allNext.addEventListener("click", () => {
          currentPage += 1;
          drawAll();
        });
        drawAll();
      }
    },
  });
})();
