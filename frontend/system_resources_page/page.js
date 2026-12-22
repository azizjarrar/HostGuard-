(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  function meterClass(pct, warnAt, alertAt) {
    if (pct >= alertAt) return "alert";
    if (pct >= warnAt) return "warn";
    return "";
  }

  H.init({
    slug: "system_resources_page",
    render(root, data) {
      const cpu = Number(data.cpu_percent) || 0;
      const ram = Number(data.memory_percent) || 0;
      const disks = Array.isArray(data.disks) ? data.disks : [];
      const topCpu = Array.isArray(data.top_cpu_processes) ? data.top_cpu_processes : [];
      const topMem = Array.isArray(data.top_memory_processes) ? data.top_memory_processes : [];
      const anomalies = Array.isArray(data.anomalies) ? data.anomalies : [];

      const ramUsedGb = ((Number(data.memory_used_mb) || 0) / 1024).toFixed(2);
      const ramTotalGb = ((Number(data.memory_total_mb) || 0) / 1024).toFixed(2);
      const ramFreeGb = ((Number(data.memory_free_mb) || 0) / 1024).toFixed(2);

      const loadAvg = data.load_avg_1m != null
        ? `${data.load_avg_1m} / ${data.load_avg_5m ?? "—"} / ${data.load_avg_15m ?? "—"}`
        : "N/A on Windows";

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">CPU USAGE</span>
            <div class="kpi-value ${cpu >= 85 ? "val-alert" : cpu >= 70 ? "val-warn" : "val-ok"}">${cpu.toFixed(1)}%</div>
            <span class="kpi-sub">${H.esc(data.cpu_cores ?? "?")} logical cores · Load ${H.esc(loadAvg)}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">MEMORY (RAM)</span>
            <div class="kpi-value ${ram >= 85 ? "val-alert" : ram >= 70 ? "val-warn" : "val-ok"}">${ram.toFixed(1)}%</div>
            <span class="kpi-sub">${ramUsedGb} GB used / ${ramTotalGb} GB (${ramFreeGb} GB free)</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">UPTIME</span>
            <div class="kpi-value kpi-value-md">${H.esc(H.formatDuration(data.uptime_seconds))}</div>
            <span class="kpi-sub">Since last system boot</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">ANOMALIES</span>
            <div class="kpi-value ${anomalies.length ? "val-alert" : "val-ok"}">${anomalies.length}</div>
            <span class="kpi-sub">${anomalies.length ? "Threshold breached" : "CPU/RAM/disk within limits"}</span>
          </div>
        </section>

        ${anomalies.length ? `
          <div class="note-card note-alert mb-md">
            <strong>Active Resource Anomalies</strong>
            <div class="inline-tags mt-xs">
              ${anomalies.map((a) => `<span class="badge badge-alert">${H.esc(a)}</span>`).join("")}
            </div>
          </div>` : ""}

        <div class="two-col">
          <section class="panel">
            <div class="panel-head"><h2>Compute Utilization</h2></div>
            <div class="meter-row">
              <div class="meter-head">
                <strong>CPU</strong>
                <span class="mono">${cpu.toFixed(1)}% (${H.esc(data.cpu_cores ?? "?")} cores)</span>
              </div>
              <div class="meter-track"><div class="meter-fill ${meterClass(cpu, 70, 85)}" style="width:${Math.min(100, cpu)}%"></div></div>
            </div>
            <div class="meter-row">
              <div class="meter-head">
                <strong>Memory</strong>
                <span class="mono">${ram.toFixed(2)}% (${ramUsedGb} / ${ramTotalGb} GB)</span>
              </div>
              <div class="meter-track"><div class="meter-fill ${meterClass(ram, 70, 85)}" style="width:${Math.min(100, ram)}%"></div></div>
            </div>
          </section>

          <section class="panel">
            <div class="panel-head"><h2>Disk Usage (${disks.length})</h2></div>
            ${disks.length ? disks.map((d) => {
              const p = Number(d.percent_used) || 0;
              return `
                <div class="meter-row">
                  <div class="meter-head">
                    <strong class="mono">${H.esc(d.mount)} <span class="text-dim fw-normal">(${H.esc(d.filesystem || "disk")})</span></strong>
                    <span class="mono">${p.toFixed(1)}% · ${H.esc(d.free_gb)} GB free / ${H.esc(d.total_gb)} GB</span>
                  </div>
                  <div class="meter-track"><div class="meter-fill ${meterClass(p, 80, 90)}" style="width:${Math.min(100, p)}%"></div></div>
                </div>
              `;
            }).join("") : `<p class="panel-sub">No disks reported.</p>`}
          </section>
        </div>

        <div class="two-col">
          <section class="panel">
            <div class="panel-head"><h2>Top CPU Processes</h2></div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Process</th><th>PID</th><th>CPU</th><th>Memory</th></tr></thead>
                <tbody>
                  ${topCpu.length ? topCpu.map((p) => `
                    <tr>
                      <td class="cell-primary">${H.esc(p.name)}</td>
                      <td class="mono">${H.esc(p.pid)}</td>
                      <td class="mono">${H.esc(p.cpu_seconds_or_percent)}</td>
                      <td class="mono">${H.esc(p.memory_mb)} MB</td>
                    </tr>
                  `).join("") : `<tr><td colspan="4" class="cell-empty-compact">No data.</td></tr>`}
                </tbody>
              </table>
            </div>
          </section>

          <section class="panel">
            <div class="panel-head"><h2>Top Memory Processes</h2></div>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Process</th><th>PID</th><th>Memory</th><th>CPU</th></tr></thead>
                <tbody>
                  ${topMem.length ? topMem.map((p) => `
                    <tr>
                      <td class="cell-primary">${H.esc(p.name)}</td>
                      <td class="mono">${H.esc(p.pid)}</td>
                      <td class="mono"><strong>${H.esc(p.memory_mb)} MB</strong></td>
                      <td class="mono">${H.esc(p.cpu_seconds_or_percent)}</td>
                    </tr>
                  `).join("") : `<tr><td colspan="4" class="cell-empty-compact">No data.</td></tr>`}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      `;
    },
  });
})();
