(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  const filterState = {
    search: "",
    proto: "all",
    scope: "all",
    range: "all",
    proc: "all",
  };

  function classifyPortRange(port) {
    const n = Number(port) || 0;
    if (n < 1024) return "system";
    if (n < 49152) return "registered";
    return "ephemeral";
  }

  H.init({
    slug: "open_ports_page",
    render(root, data) {
      const ports = Array.isArray(data.open_ports) ? data.open_ports : [];
      const publicCount = ports.filter((p) => H.classifyExposure(p.address) === "public").length;
      const lanCount = ports.filter((p) => H.classifyExposure(p.address) === "lan").length;
      const localCount = ports.length - publicCount - lanCount;
      const tcpCount = ports.filter((p) => String(p.protocol || "").toLowerCase() === "tcp").length;
      const udpCount = ports.filter((p) => String(p.protocol || "").toLowerCase() === "udp").length;
      const processNames = [
        ...new Set(ports.map((p) => String(p.process_name || "unknown"))),
      ].sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">TOTAL OPEN PORTS</span>
            <div class="kpi-value">${data.total_open_ports ?? ports.length}</div>
            <span class="kpi-sub">TCP ${tcpCount} · UDP ${udpCount}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">ALL / PUBLIC</span>
            <div class="kpi-value ${publicCount ? "val-warn" : "val-ok"}">${publicCount}</div>
            <span class="kpi-sub">0.0.0.0, ::, or public IP</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">LAN / PRIVATE</span>
            <div class="kpi-value text-sky">${lanCount}</div>
            <span class="kpi-sub">10.x, 172.16–31.x, 192.168.x</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">LOCALHOST ONLY</span>
            <div class="kpi-value val-ok">${localCount}</div>
            <span class="kpi-sub">127.0.0.1 / ::1 loopback</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Listening Endpoints (${ports.length})</h2>
            <span class="panel-sub mono">Closed ports are automatically removed on every scan</span>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="portSearch" placeholder="Search port, IP, process, PID..." />
            <select class="filter-select" id="portProto">
              <option value="all">All protocols</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <select class="filter-select" id="portScope">
              <option value="all">All exposures</option>
              <option value="public">All interfaces / public</option>
              <option value="lan">LAN / private only</option>
              <option value="local">Localhost only</option>
            </select>
            <select class="filter-select" id="portRange">
              <option value="all">All port ranges</option>
              <option value="non_ephemeral">Non-ephemeral (0–49151)</option>
              <option value="system">System / well-known (0–1023)</option>
              <option value="registered">Registered (1024–49151)</option>
              <option value="ephemeral">Ephemeral / dynamic (49152+)</option>
            </select>
            <select class="filter-select" id="portProc">
              <option value="all">All processes</option>
              ${processNames.map((name) => `<option value="${H.esc(name)}">${H.esc(name)}</option>`).join("")}
            </select>
            <span class="toolbar-count" id="portCount">${ports.length} shown</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Proto</th>
                  <th>Port</th>
                  <th>Bind Address</th>
                  <th>Exposure</th>
                  <th>Process</th>
                  <th>PID</th>
                  <th>Opened At / Source</th>
                </tr>
              </thead>
              <tbody id="portBody"></tbody>
            </table>
          </div>
        </section>
      `;

      const searchEl = document.getElementById("portSearch");
      const protoEl = document.getElementById("portProto");
      const scopeEl = document.getElementById("portScope");
      const rangeEl = document.getElementById("portRange");
      const procEl = document.getElementById("portProc");
      const countEl = document.getElementById("portCount");
      const bodyEl = document.getElementById("portBody");

      if (filterState.proc !== "all" && !processNames.includes(filterState.proc)) {
        filterState.proc = "all";
      }
      searchEl.value = filterState.search;
      protoEl.value = filterState.proto;
      scopeEl.value = filterState.scope;
      rangeEl.value = filterState.range;
      procEl.value = filterState.proc;

      function draw() {
        const q = searchEl.value.trim().toLowerCase();
        const proto = protoEl.value;
        const scope = scopeEl.value;
        const range = rangeEl.value;
        const procName = procEl.value;
        const filtered = ports
          .filter((p) => {
            if (proto !== "all" && String(p.protocol || "").toLowerCase() !== proto) return false;
            const exp = H.classifyExposure(p.address);
            if (scope !== "all" && exp !== scope) return false;
            const pr = classifyPortRange(p.port);
            if (range === "non_ephemeral" && pr === "ephemeral") return false;
            if (range !== "all" && range !== "non_ephemeral" && pr !== range) return false;
            const pName = String(p.process_name || "unknown");
            if (procName !== "all" && pName !== procName) return false;
            if (!q) return true;
            return `${p.port} ${p.address} ${pName} ${p.pid} ${p.protocol} ${exp} ${pr}`.toLowerCase().includes(q);
          })
          .sort((a, b) => (Number(a.port) || 0) - (Number(b.port) || 0));

        countEl.textContent = `${filtered.length} shown`;
        if (!filtered.length) {
          bodyEl.innerHTML = `<tr><td colspan="7" class="cell-empty">No matching ports found.</td></tr>`;
          return;
        }
        bodyEl.innerHTML = filtered.map((p) => {
          return `
            <tr>
              <td><span class="badge badge-muted">${H.esc(String(p.protocol || "").toUpperCase())}</span></td>
              <td class="mono"><strong>${H.esc(p.port)}</strong></td>
              <td class="mono">${H.esc(p.address || "—")}</td>
              <td>${H.exposureBadge(p.address)}</td>
              <td class="cell-primary">${H.esc(p.process_name || "unknown")}</td>
              <td class="mono">${H.esc(p.pid ?? "—")}</td>
              <td class="mono cell-nowrap">${H.esc(H.formatDateTime(p.opened_at))}<span class="cell-sub">${H.esc(p.opened_at_source || "—")}</span></td>
            </tr>
          `;
        }).join("");
      }

      searchEl.addEventListener("input", () => { filterState.search = searchEl.value; draw(); });
      protoEl.addEventListener("change", () => { filterState.proto = protoEl.value; draw(); });
      scopeEl.addEventListener("change", () => { filterState.scope = scopeEl.value; draw(); });
      rangeEl.addEventListener("change", () => { filterState.range = rangeEl.value; draw(); });
      procEl.addEventListener("change", () => { filterState.proc = procEl.value; draw(); });
      draw();
    },
  });
})();
