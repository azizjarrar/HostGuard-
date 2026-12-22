(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  H.init({
    slug: "scheduled_tasks_page",
    render(root, data) {
      const tasks = Array.isArray(data.scheduled_tasks) ? data.scheduled_tasks : [];
      const facets = data.facets || {};
      const sources = Array.isArray(facets.sources) && facets.sources.length
        ? facets.sources
        : [...new Set(tasks.map((t) => String(t.source || "unknown")))].sort();
      const states = Array.isArray(facets.states) && facets.states.length
        ? facets.states
        : [...new Set(tasks.map((t) => String(t.state || "unknown").toLowerCase()))].sort();
      const triggers = Array.isArray(facets.triggers) && facets.triggers.length
        ? facets.triggers
        : [...new Set(tasks.flatMap((t) => Array.isArray(t.trigger_types) ? t.trigger_types : []))].sort();
      const users = Array.isArray(facets.users) && facets.users.length
        ? facets.users
        : [...new Set(tasks.map((t) => String(t.user || "").trim()).filter(Boolean))].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
      const enabledCount = tasks.filter((t) => ["enabled", "ready", "running", "active"].includes(String(t.state || "").toLowerCase())).length;
      const startupCount = tasks.filter((t) => /run|startup|cron/i.test(String(t.source || ""))).length;

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">TOTAL ENTRIES</span>
            <div class="kpi-value">${data.total_tasks ?? tasks.length}</div>
            <span class="kpi-sub">All persistence mechanisms</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">ACTIVE / ENABLED</span>
            <div class="kpi-value val-ok">${data.active_or_enabled_tasks ?? enabledCount}</div>
            <span class="kpi-sub">Currently armed tasks</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">STARTUP / CRON</span>
            <div class="kpi-value ${startupCount ? "val-warn" : ""}">${startupCount}</div>
            <span class="kpi-sub">Autostart keys &amp; cron entries</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">SOURCES</span>
            <div class="kpi-value">${sources.length}</div>
            <span class="kpi-sub">${H.esc(sources.join(", ") || "—")}</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Scheduled Tasks &amp; Autostart Entries (${tasks.length})</h2>
            <span class="panel-sub mono">Updated ${H.esc(H.formatDateTime(data.generated_at))}</span>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="taskSearch" placeholder="Search task, command, user..." />
            <select class="filter-select" id="taskSource">
              <option value="all">All sources</option>
              ${sources.map((s) => `<option value="${H.esc(s)}">${H.esc(s)}</option>`).join("")}
            </select>
            <select class="filter-select" id="taskState">
              <option value="all">All states</option>
              <option value="active_any">Active / Enabled / Ready</option>
              ${states.map((s) => `<option value="${H.esc(s)}">${H.esc(s)}</option>`).join("")}
            </select>
            <select class="filter-select" id="taskTrigger">
              <option value="all">All triggers</option>
              ${triggers.map((tr) => `<option value="${H.esc(tr)}">${H.esc(tr.replace(/_/g, " "))}</option>`).join("")}
            </select>
            <select class="filter-select" id="taskUser">
              <option value="all">All users</option>
              ${users.map((u) => `<option value="${H.esc(u)}">${H.esc(u)}</option>`).join("")}
            </select>
            <span class="toolbar-count" id="taskCount">${tasks.length} shown</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Source</th>
                  <th>State</th>
                  <th>Schedule</th>
                  <th>User</th>
                  <th>Command</th>
                </tr>
              </thead>
              <tbody id="taskBody"></tbody>
            </table>
          </div>
          <div class="pagination-bar" id="taskPagination">
            <div class="mono" id="taskRange">—</div>
            <div class="pagination-controls">
              <label class="mono text-dim" for="taskPageSize">Rows</label>
              <select class="page-size-select" id="taskPageSize" aria-label="Rows per page">
                <option value="25" selected>25</option>
                <option value="50">50</option>
                <option value="100">100</option>
                <option value="200">200</option>
              </select>
              <button type="button" class="page-btn" id="taskPrev">&larr; Prev</button>
              <div class="pagination-controls" id="taskPages"></div>
              <button type="button" class="page-btn" id="taskNext">Next &rarr;</button>
            </div>
          </div>
        </section>
      `;

      const searchEl = document.getElementById("taskSearch");
      const sourceEl = document.getElementById("taskSource");
      const stateEl = document.getElementById("taskState");
      const triggerEl = document.getElementById("taskTrigger");
      const userEl = document.getElementById("taskUser");
      const countEl = document.getElementById("taskCount");
      const bodyEl = document.getElementById("taskBody");
      const rangeEl = document.getElementById("taskRange");
      const pagesEl = document.getElementById("taskPages");
      const prevBtn = document.getElementById("taskPrev");
      const nextBtn = document.getElementById("taskNext");
      const pageSizeEl = document.getElementById("taskPageSize");

      let currentPage = 1;
      let pageSize = Number(pageSizeEl.value) || 25;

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
        const src = sourceEl.value;
        const st = stateEl.value;
        const tr = triggerEl.value;
        const usr = userEl.value;
        const filtered = tasks.filter((t) => {
          if (src !== "all" && String(t.source || "unknown") !== src) return false;
          const sLow = String(t.state || "unknown").toLowerCase();
          const isEn = ["enabled", "ready", "running", "active"].includes(sLow);
          if (st === "active_any" && !isEn) return false;
          if (st !== "all" && st !== "active_any" && sLow !== st) return false;
          const tTags = Array.isArray(t.trigger_types) ? t.trigger_types : [];
          if (tr !== "all" && !tTags.includes(tr)) return false;
          if (usr !== "all" && String(t.user || "").trim() !== usr) return false;
          if (!q) return true;
          return `${t.name} ${t.source} ${t.schedule} ${tTags.join(" ")} ${t.command} ${t.user} ${t.path} ${t.state}`.toLowerCase().includes(q);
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
          bodyEl.innerHTML = `<tr><td colspan="6" class="cell-empty">No matching tasks found.</td></tr>`;
          return;
        }
        bodyEl.innerHTML = pageRows.map((t) => {
          const sLow = String(t.state || "").toLowerCase();
          const badgeCls = ["enabled", "ready", "running", "active"].includes(sLow) ? "badge-ok" : "badge-muted";
          const cmd = String(t.command || "").trim();
          const isLong = cmd.length > 220;
          const cmdHtml = cmd
            ? `<div class="${isLong ? "cmd-clamp" : ""}">${H.esc(cmd)}</div>${isLong ? `<button type="button" class="cmd-toggle">Show full</button>` : ""}`
            : `<span class="text-dim">—</span>`;
          return `
            <tr>
              <td>
                <span class="cell-primary">${H.esc(t.name || "Unnamed")}</span>
                ${t.path ? `<span class="cell-sub mono">${H.esc(t.path)}</span>` : ""}
              </td>
              <td><span class="badge badge-info">${H.esc(t.source || "—")}</span></td>
              <td><span class="badge ${badgeCls}">${H.esc(t.state || "unknown")}</span></td>
              <td class="mono cell-meta-sm">
                <div>${H.esc(t.schedule || "—")}</div>
                ${Array.isArray(t.trigger_types) && t.trigger_types.length
                  ? `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px;">${t.trigger_types.map((tag) => `<span class="badge badge-muted">${H.esc(tag.replace(/_/g, " "))}</span>`).join("")}</div>`
                  : ""}
              </td>
              <td class="mono cell-meta-sm">${H.esc(t.user || "—")}</td>
              <td class="cell-cmd">${cmdHtml}</td>
            </tr>
          `;
        }).join("");

        bodyEl.querySelectorAll(".cmd-toggle").forEach((btn) => {
          btn.addEventListener("click", () => {
            const box = btn.previousElementSibling;
            const collapsed = box.classList.toggle("cmd-clamp");
            btn.textContent = collapsed ? "Show full" : "Collapse";
          });
        });
      }

      searchEl.addEventListener("input", () => { currentPage = 1; draw(); });
      sourceEl.addEventListener("change", () => { currentPage = 1; draw(); });
      stateEl.addEventListener("change", () => { currentPage = 1; draw(); });
      triggerEl.addEventListener("change", () => { currentPage = 1; draw(); });
      userEl.addEventListener("change", () => { currentPage = 1; draw(); });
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
