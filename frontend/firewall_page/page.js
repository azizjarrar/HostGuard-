(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  function isAnyRemote(val) {
    const t = String(val || "").trim().toLowerCase();
    return !t || t === "any" || t === "*" || t === "0.0.0.0/0" || t === "::/0";
  }

  const filterState = {
    search: "",
    action: "all",
    listening: "all",
    profile: "all",
    page: 1,
    pageSize: 25,
  };

  H.init({
    slug: "firewall_page",
    render(root, data, payload) {
      const profiles = Array.isArray(data.profiles) ? data.profiles : [];
      const rules = Array.isArray(data.inbound_rules) ? data.inbound_rules : [];
      const warnings = Array.isArray(data.warnings) ? data.warnings : [];
      const allowCount = data.total_inbound_allow_rules ?? rules.filter((r) => r.action === "allow").length;
      const openRemoteCount = data.total_open_remote_allow_rules ?? rules.filter((r) => r.action === "allow" && isAnyRemote(r.remote_address)).length;
      const listeningCount = rules.filter((r) => Boolean(r.is_listening_now)).length;
      const portsMeta = (payload && payload.extras && payload.extras.open_ports_meta) || {};
      const profileTokens = [
        ...new Set(
          rules.flatMap((r) =>
            String(r.profile || "Any")
              .split(",")
              .map((p) => p.trim())
              .filter(Boolean)
          )
        ),
      ].sort();
      const anyEnabled = Boolean(data.any_enabled);

      const warningsHtml = warnings.length ? `
        <div class="note-card note-alert mb-md">
          <strong>Firewall Warnings (${warnings.length})</strong>
          <ul class="detail-list mt-xs">
            ${warnings.map((w) => `<li>${H.esc(w)}</li>`).join("")}
          </ul>
        </div>` : "";

      const profilesHtml = profiles.length ? `
        <div class="section-grid-cards">
          ${profiles.map((p) => `
            <div class="mini-card">
              <h4>${H.esc(p.name)} ${p.enabled ? `<span class="badge badge-ok">ENABLED</span>` : `<span class="badge badge-alert">DISABLED</span>`}</h4>
              <p class="mono fs-caption">Default Inbound: <strong>${H.esc(String(p.default_inbound || "unknown").toUpperCase())}</strong></p>
              <p class="mono fs-caption">Default Outbound: <strong>${H.esc(String(p.default_outbound || "unknown").toUpperCase())}</strong></p>
            </div>
          `).join("")}
        </div>` : `<div class="empty-state"><strong>No firewall profiles reported</strong><p>Check warnings above or verify permissions.</p></div>`;

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">FIREWALL STATE</span>
            <div class="kpi-value ${anyEnabled ? "val-ok" : "val-alert"}">${anyEnabled ? "ACTIVE" : "OFF"}</div>
            <span class="kpi-sub">Backend: ${H.esc(data.backend || "unknown")}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">INBOUND RULES</span>
            <div class="kpi-value">${data.total_inbound_rules ?? rules.length}</div>
            <span class="kpi-sub">${allowCount} allow rule(s) active</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">ANY-REMOTE ALLOW</span>
            <div class="kpi-value ${openRemoteCount ? "val-warn" : "val-ok"}">${openRemoteCount}</div>
            <span class="kpi-sub">Allow rules accepting Any IP</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">LISTENING NOW</span>
            <div class="kpi-value ${listeningCount ? "val-warn" : "val-ok"}">${listeningCount}</div>
            <span class="kpi-sub">${portsMeta.exists ? "Rules matching active non-local ports" : "open_ports.json missing"}</span>
          </div>
        </section>

        ${warningsHtml}

        <section class="panel">
          <div class="panel-head">
            <h2>Firewall Profiles (${profiles.length})</h2>
            <span class="panel-sub mono">Updated ${H.esc(H.formatDateTime(data.generated_at))}</span>
          </div>
          ${profilesHtml}
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Enabled Inbound Rules (${rules.length})</h2>
            <span class="panel-sub mono">Search rule name, port, protocol, remote IP, program, or profile</span>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="fwSearch" placeholder="Search rule, port, protocol, remote address, or program..." />
            <select class="filter-select" id="fwAction">
              <option value="all">All actions</option>
              <option value="allow">Allow only</option>
              <option value="block">Block / Drop / Reject</option>
            </select>
            <select class="filter-select" id="fwListening">
              <option value="all">All listener states</option>
              <option value="listening">Listening now only</option>
              <option value="idle">Idle (no active listener)</option>
            </select>
            <select class="filter-select" id="fwProfile">
              <option value="all">All profiles</option>
              ${profileTokens.map((pf) => `<option value="${H.esc(pf)}">${H.esc(pf)}</option>`).join("")}
            </select>
            <span class="toolbar-count" id="fwCount">${rules.length} shown</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Rule</th>
                  <th>Proto / Port</th>
                  <th>Remote Address</th>
                  <th>Profile</th>
                  <th>Program</th>
                </tr>
              </thead>
              <tbody id="fwBody"></tbody>
            </table>
          </div>
          <div class="pagination-bar" id="fwPagination">
            <div class="mono" id="fwRange">—</div>
            <div class="pagination-controls">
              <label class="mono text-dim" for="fwPageSize">Rows</label>
              <select class="page-size-select" id="fwPageSize" aria-label="Rows per page">
                <option value="25" selected>25</option>
                <option value="50">50</option>
                <option value="100">100</option>
                <option value="200">200</option>
              </select>
              <button type="button" class="page-btn" id="fwPrev">&larr; Prev</button>
              <div class="pagination-controls" id="fwPages"></div>
              <button type="button" class="page-btn" id="fwNext">Next &rarr;</button>
            </div>
          </div>
        </section>
      `;

      const searchEl = document.getElementById("fwSearch");
      const actionEl = document.getElementById("fwAction");
      const listeningEl = document.getElementById("fwListening");
      const profileEl = document.getElementById("fwProfile");
      const countEl = document.getElementById("fwCount");
      const bodyEl = document.getElementById("fwBody");
      const rangeEl = document.getElementById("fwRange");
      const pagesEl = document.getElementById("fwPages");
      const prevBtn = document.getElementById("fwPrev");
      const nextBtn = document.getElementById("fwNext");
      const pageSizeEl = document.getElementById("fwPageSize");

      if (filterState.profile !== "all" && !profileTokens.includes(filterState.profile)) {
        filterState.profile = "all";
      }
      searchEl.value = filterState.search;
      actionEl.value = filterState.action;
      listeningEl.value = filterState.listening;
      profileEl.value = filterState.profile;
      pageSizeEl.value = String(filterState.pageSize);

      let currentPage = filterState.page;
      let pageSize = filterState.pageSize;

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
        const act = actionEl.value;
        const listenMode = listeningEl.value;
        const profMode = profileEl.value;
        const filtered = rules
          .filter((r) => {
            const isAllow = r.action === "allow";
            const isListening = Boolean(r.is_listening_now);
            const profList = String(r.profile || "Any").split(",").map((p) => p.trim());
            if (act === "allow" && !isAllow) return false;
            if (act === "block" && isAllow) return false;
            if (listenMode === "listening" && !isListening) return false;
            if (listenMode === "idle" && isListening) return false;
            if (profMode !== "all" && !profList.includes(profMode) && !(profMode !== "Any" && profList.includes("Any"))) return false;
            if (!q) return true;
            const mp = Array.isArray(r.matching_ports) ? r.matching_ports.join(" ") : "";
            return `${r.name} ${r.action} ${r.protocol} ${r.local_port} ${r.remote_address} ${r.profile} ${r.program} ${mp}`.toLowerCase().includes(q);
          })
          .sort((a, b) => {
            const la = a.is_listening_now ? 1 : 0;
            const lb = b.is_listening_now ? 1 : 0;
            if (la !== lb) return lb - la;
            return String(a.name || "").localeCompare(String(b.name || ""));
          });

        const total = filtered.length;
        const totalPages = Math.max(1, Math.ceil(total / pageSize));
        if (currentPage > totalPages) currentPage = totalPages;
        filterState.page = currentPage;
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
          bodyEl.innerHTML = `<tr><td colspan="6" class="cell-empty">No matching firewall rules found.</td></tr>`;
          return;
        }
        bodyEl.innerHTML = pageRows.map((r) => {
          const isAllow = r.action === "allow";
          const actBadge = isAllow
            ? `<span class="badge badge-warn">ALLOW</span>`
            : `<span class="badge badge-ok">${H.esc(String(r.action || "BLOCK").toUpperCase())}</span>`;
          const anyRem = isAnyRemote(r.remote_address);
          const remBadge = anyRem
            ? `<span class="badge badge-warn">Any</span>`
            : `<span class="mono cell-meta-sm">${H.esc(r.remote_address)}</span>`;
          const mPorts = Array.isArray(r.matching_ports) ? r.matching_ports : [];
          const listenBadge = r.is_listening_now
            ? ` <span class="badge badge-alert" title="Active listener(s): ${H.esc(mPorts.join(", "))}">LISTENING (${mPorts.length})</span>`
            : "";
          return `
            <tr>
              <td>${actBadge}</td>
              <td class="cell-wrap">
                <span class="cell-primary">${H.esc(r.name || "Unnamed")}</span>${listenBadge}
                ${mPorts.length ? `<span class="cell-sub mono">Matched: ${H.esc(mPorts.join(", "))}</span>` : ""}
              </td>
              <td class="mono cell-nowrap">${H.esc(String(r.protocol || "any").toUpperCase())} / <strong>${H.esc(r.local_port || "any")}</strong></td>
              <td>${remBadge}</td>
              <td class="mono cell-meta-sm">${H.esc(r.profile || "Any")}</td>
              <td class="cell-cmd">${H.esc(r.program || "Any")}</td>
            </tr>
          `;
        }).join("");
      }

      searchEl.addEventListener("input", () => {
        filterState.search = searchEl.value;
        currentPage = 1;
        filterState.page = 1;
        draw();
      });
      actionEl.addEventListener("change", () => {
        filterState.action = actionEl.value;
        currentPage = 1;
        filterState.page = 1;
        draw();
      });
      listeningEl.addEventListener("change", () => {
        filterState.listening = listeningEl.value;
        currentPage = 1;
        filterState.page = 1;
        draw();
      });
      profileEl.addEventListener("change", () => {
        filterState.profile = profileEl.value;
        currentPage = 1;
        filterState.page = 1;
        draw();
      });
      pageSizeEl.addEventListener("change", () => {
        pageSize = Number(pageSizeEl.value) || 25;
        filterState.pageSize = pageSize;
        currentPage = 1;
        filterState.page = 1;
        draw();
      });
      prevBtn.addEventListener("click", () => {
        if (currentPage > 1) {
          currentPage -= 1;
          filterState.page = currentPage;
          draw();
        }
      });
      nextBtn.addEventListener("click", () => {
        currentPage += 1;
        filterState.page = currentPage;
        draw();
      });
      draw();
    },
  });
})();
