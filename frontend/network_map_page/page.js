(() => {
  "use strict";
  const H = window.HostGuardModulePage;

  function roleBadge(role) {
    if (role === "gateway") return `<span class="badge badge-warn">GATEWAY</span>`;
    if (role === "peer") return `<span class="badge badge-info">PEER</span>`;
    if (role === "broadcast") return `<span class="badge badge-muted">BROADCAST</span>`;
    return `<span class="badge badge-muted">MULTICAST</span>`;
  }

  function stateBadge(state, isActive) {
    if (isActive) return `<span class="badge badge-ok">${H.esc(state || "active")}</span>`;
    return `<span class="badge badge-muted">${H.esc(state || "stale")}</span>`;
  }

  function scopeBadge(scope) {
    if (scope === "hotspot") return `<span class="badge badge-warn">HOTSPOT</span>`;
    if (scope === "virtual") return `<span class="badge badge-info">VIRTUAL</span>`;
    if (scope === "loopback") return `<span class="badge badge-ok">LOOPBACK</span>`;
    if (scope === "link_local") return `<span class="badge badge-muted">LINK-LOCAL</span>`;
    return `<span class="badge badge-ok">LAN</span>`;
  }

  function renderProbeResultHtml(probe) {
    if (!probe) {
      return `<p class="panel-sub">No on-demand probe run yet for this device. Background discovery remains 100% passive.</p>`;
    }
    if (probe.error) {
      return `<div class="note-card note-warn"><strong>Probe notice</strong><p>${H.esc(probe.error)}</p></div>`;
    }
    const open = Array.isArray(probe.open_ports) ? probe.open_ports : [];
    const header = `
      <div class="detail-meta-grid mb-sm">
        <div class="detail-meta-item"><span>Mode</span><strong>${H.esc(String(probe.mode || "quick").toUpperCase())}</strong></div>
        <div class="detail-meta-item"><span>Type Hint</span><strong>${H.esc(probe.device_type_hint || "—")}</strong></div>
        <div class="detail-meta-item"><span>Open / Checked</span><strong>${open.length} / ${H.esc(probe.ports_checked ?? "—")}</strong></div>
        <div class="detail-meta-item"><span>Scan Time</span><strong class="mono">${Number(probe.duration_ms || 0).toFixed(0)} ms</strong></div>
      </div>
    `;
    if (!open.length) {
      return `${header}<p class="panel-sub">No open TCP ports answered within the timeout (device may be firewalled or asleep).</p>`;
    }
    return `
      ${header}
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Port</th><th>Proto</th><th>Service</th><th>Banner / Title</th></tr></thead>
          <tbody>
            ${open.map((p) => `
              <tr>
                <td class="mono"><strong>${H.esc(p.port)}</strong></td>
                <td><span class="badge badge-ok">${H.esc(p.protocol || "tcp")}</span></td>
                <td>${H.esc(p.service || "—")}</td>
                <td class="mono cell-meta-sm">${H.esc(p.banner || "—")}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;
  }

  function openDeviceModal(dev, ifaceComm, globalComm) {
    const wrap = document.createElement("div");
    const ports = ifaceComm && Array.isArray(ifaceComm.all_ports) ? ifaceComm.all_ports : [];
    const fwText = globalComm && globalComm.firewall_available
      ? (globalComm.firewall_enabled ? `Active (${globalComm.firewall_backend})` : "Disabled")
      : "Unknown (run python -m firewall --once)";

    const canProbe = dev.role === "gateway" || dev.role === "peer";
    const commDesc = dev.role === "gateway"
      ? "Bidirectional routing gateway. Traffic between this PC and the broader network / internet traverses this IP."
      : dev.role === "peer"
        ? `Same-subnet peer on ${dev.interface_alias || "local interface"}. Can reach non-loopback ports bound to this interface if allowed by your OS firewall.`
        : "Multicast / broadcast discovery address (not an individual device).";

    wrap.innerHTML = `
      <div class="detail-meta-grid mb-md">
        <div class="detail-meta-item"><span>IP Address</span><strong class="mono">${H.esc(dev.ip)}</strong></div>
        <div class="detail-meta-item"><span>Hostname</span><strong>${H.esc(dev.hostname || "Not resolved")}</strong></div>
        <div class="detail-meta-item"><span>MAC Address</span><strong class="mono">${H.esc(dev.mac || "—")}</strong></div>
        <div class="detail-meta-item"><span>Vendor / Type</span><strong>${H.esc(dev.vendor_hint || "Unknown")}</strong></div>
        <div class="detail-meta-item"><span>Interface</span><strong>${H.esc(dev.interface_alias || "—")}</strong></div>
        <div class="detail-meta-item"><span>Subnet</span><strong class="mono">${H.esc(dev.subnet || "—")}</strong></div>
        <div class="detail-meta-item"><span>Role / State</span><strong>${H.esc(dev.role)} · ${H.esc(dev.state)}</strong></div>
        <div class="detail-meta-item"><span>OS Firewall</span><strong>${H.esc(fwText)}</strong></div>
      </div>

      <div class="note-card note-info mb-md">
        <strong>How this device can communicate with you</strong>
        <p>${H.esc(commDesc)}</p>
      </div>

      ${canProbe ? `
        <div class="panel mb-md" style="padding:12px;">
          <div class="panel-head" style="margin-bottom:8px;">
            <div>
              <h4 class="mono text-dim" style="margin:0;">ON-DEMAND ACTIVE PEER PROBE (ISOLATED MODULE)</h4>
              <p class="panel-sub" style="margin:2px 0 0;">Runs only when clicked on this single private LAN IP. On cloud VPS hosts, avoid probing neighbors if restricted by provider ToS.</p>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button type="button" class="btn btn-primary btn-sm" data-probe-btn="quick">Quick Probe (18 ports)</button>
              <button type="button" class="btn btn-outline btn-sm" data-probe-btn="nmap">Deep Scan (nmap)</button>
            </div>
          </div>
          <div data-probe-status class="mono text-dim" style="margin-bottom:6px;"></div>
          <div data-probe-results>${renderProbeResultHtml(null)}</div>
        </div>
      ` : ""}

      <h4 class="mono text-dim mb-sm">LISTENING PORTS ON ${H.esc(dev.interface_alias || "INTERFACE")} (${ports.length})</h4>
      ${ports.length ? `
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Proto</th><th>Port</th><th>Bind Address</th><th>Process</th></tr></thead>
            <tbody>
              ${ports.map((p) => `
                <tr>
                  <td><span class="badge badge-muted">${H.esc(p.protocol)}</span></td>
                  <td class="mono"><strong>${H.esc(p.port)}</strong></td>
                  <td class="mono">${H.esc(p.bind)}</td>
                  <td>${H.esc(p.process || "—")}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<p class="panel-sub">No non-loopback listening ports matched on this interface.</p>`}
    `;

    if (canProbe) {
      const statusEl = wrap.querySelector("[data-probe-status]");
      const resultsEl = wrap.querySelector("[data-probe-results]");
      const btns = [...wrap.querySelectorAll("[data-probe-btn]")];

      // Load any cached probe result + nmap availability without modifying network_map
      fetch("/api/peer-probe/status", { cache: "no-store" })
        .then((r) => r.json())
        .then((st) => {
          if (!st || !st.ok) return;
          const cached = st.probes && st.probes[dev.ip];
          if (cached) resultsEl.innerHTML = renderProbeResultHtml(cached);
          statusEl.textContent = st.nmap_installed
            ? "Quick Probe ready · nmap detected"
            : "Quick Probe ready · nmap not installed (optional)";
        })
        .catch(() => {});

      btns.forEach((btn) => {
        btn.addEventListener("click", async () => {
          const mode = btn.dataset.probeBtn;
          btns.forEach((b) => { b.disabled = true; });
          statusEl.textContent = mode === "nmap"
            ? `Running optional nmap -sV --top-ports 100 on ${dev.ip}...`
            : `Running Quick Probe (18 common LAN ports) on ${dev.ip}...`;
          try {
            const resp = await fetch("/api/peer-probe/scan", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ ip: dev.ip, mode }),
            });
            const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
            if (!resp.ok || !data.ok) {
              statusEl.textContent = `Blocked/failed: ${data.error || `HTTP ${resp.status}`}`;
            } else {
              resultsEl.innerHTML = renderProbeResultHtml(data.probe);
              statusEl.textContent = data.probe && data.probe.error
                ? "Probe finished with notice"
                : `Done in ${Number((data.probe && data.probe.duration_ms) || 0).toFixed(0)} ms · saved to data/peer_probes.json`;
            }
          } catch (err) {
            statusEl.textContent = `Request failed: ${err.message}`;
          } finally {
            btns.forEach((b) => { b.disabled = false; });
          }
        });
      });
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-outline btn-sm";
    closeBtn.textContent = "Close";
    closeBtn.addEventListener("click", () => window.HostGuardModal.close());

    window.HostGuardModal.open({
      title: dev.hostname || dev.ip,
      subtitle: `${dev.role.toUpperCase()} · ${dev.ip} · Interface ${dev.interface_alias || "—"}`,
      content: wrap,
      footer: closeBtn,
      size: "lg",
    });
  }

  function openInterfaceModal(iface, ifaceComm, globalComm) {
    const ports = ifaceComm && Array.isArray(ifaceComm.all_ports) ? ifaceComm.all_ports : [];
    const wrap = document.createElement("div");
    wrap.innerHTML = `
      <div class="detail-meta-grid mb-md">
        <div class="detail-meta-item"><span>Alias</span><strong>${H.esc(iface.alias)}</strong></div>
        <div class="detail-meta-item"><span>Status / Scope</span><strong>${H.esc(iface.status)} · ${H.esc(iface.scope)}</strong></div>
        <div class="detail-meta-item"><span>IPv4</span><strong class="mono">${H.esc((iface.ipv4 || []).join(", ") || "—")}</strong></div>
        <div class="detail-meta-item"><span>IPv6</span><strong class="mono">${H.esc((iface.ipv6 || []).join(", ") || "—")}</strong></div>
        <div class="detail-meta-item"><span>MAC</span><strong class="mono">${H.esc(iface.mac || "—")}</strong></div>
        <div class="detail-meta-item"><span>Gateway</span><strong class="mono">${H.esc(iface.gateway || "None")}</strong></div>
        <div class="detail-meta-item"><span>DNS Servers</span><strong class="mono">${H.esc((iface.dns_servers || []).join(", ") || "—")}</strong></div>
        <div class="detail-meta-item"><span>Visible Peers</span><strong>${H.esc(ifaceComm ? ifaceComm.peer_count : 0)}</strong></div>
      </div>

      <h4 class="mono text-dim mb-sm">PORTS BOUND TO THIS INTERFACE (${ports.length})</h4>
      ${ports.length ? `
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Proto</th><th>Port</th><th>Bind Address</th><th>Process</th></tr></thead>
            <tbody>
              ${ports.map((p) => `
                <tr>
                  <td><span class="badge badge-muted">${H.esc(p.protocol)}</span></td>
                  <td class="mono"><strong>${H.esc(p.port)}</strong></td>
                  <td class="mono">${H.esc(p.bind)}</td>
                  <td>${H.esc(p.process || "—")}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<p class="panel-sub">${globalComm && globalComm.open_ports_available ? "No non-loopback listening ports bound here." : "data/open_ports.json not available yet."}</p>`}
    `;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-outline btn-sm";
    closeBtn.textContent = "Close";
    closeBtn.addEventListener("click", () => window.HostGuardModal.close());

    window.HostGuardModal.open({
      title: `Interface: ${iface.alias}`,
      subtitle: iface.description || iface.name,
      content: wrap,
      footer: closeBtn,
      size: "lg",
    });
  }

  H.init({
    slug: "network_map_page",
    render(root, data, payload) {
      const interfaces = Array.isArray(data.interfaces) ? data.interfaces : [];
      const devices = Array.isArray(data.devices) ? data.devices : [];
      const comm = (payload.extras && payload.extras.communication) || {};
      const peerProbes = (payload.extras && payload.extras.peer_probes) || {};
      const commIfaces = Array.isArray(comm.interfaces) ? comm.interfaces : [];
      const commByAlias = new Map(commIfaces.map((c) => [c.alias, c]));

      // Map each MAC to its primary/gateway IP so duplicate IPv4/IPv6 entries are obvious
      const primaryIpByMac = new Map();
      devices.forEach((d) => {
        const mac = String(d.mac || "").trim().toUpperCase();
        if (!mac || mac === "FF:FF:FF:FF:FF:FF" || !["gateway", "peer"].includes(d.role)) return;
        const cur = primaryIpByMac.get(mac);
        if (!cur || (d.role === "gateway" && cur.role !== "gateway") || (cur.ip_version === 6 && d.ip_version === 4)) {
          primaryIpByMac.set(mac, d);
        }
      });

      const upIfaces = interfaces.filter((i) => i.status === "up" && i.scope !== "loopback").length;
      const peers = data.total_unicast_peers ?? devices.filter((d) => d.role === "gateway" || d.role === "peer").length;
      const activePeers = data.total_active_peers ?? devices.filter((d) => (d.role === "gateway" || d.role === "peer") && d.is_active).length;
      const gateways = data.total_gateways ?? devices.filter((d) => d.role === "gateway").length;
      const nonLocalPorts = (comm.ports_lan_bound || 0) + (comm.ports_wildcard_or_public || 0);

      const fwStatusLine = comm.firewall_available
        ? (comm.firewall_enabled
          ? `Firewall ACTIVE (${comm.firewall_backend}) · ${comm.firewall_allow_rules} allow rule(s)`
          : "Firewall DISABLED — listening ports may be open to peers")
        : "Firewall snapshot unavailable";

      root.innerHTML = `
        <section class="kpi-grid">
          <div class="kpi-card">
            <span class="kpi-label mono">ACTIVE INTERFACES</span>
            <div class="kpi-value val-ok">${upIfaces}</div>
            <span class="kpi-sub">Primary: ${H.esc(data.primary_ip || "—")}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">VISIBLE PEERS</span>
            <div class="kpi-value text-sky">${peers}</div>
            <span class="kpi-sub">${activePeers} reachable/active · ${devices.length} total cache entries</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">GATEWAYS</span>
            <div class="kpi-value">${gateways}</div>
            <span class="kpi-sub">Default: ${H.esc(data.default_gateway || "none")}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label mono">NETWORK-BOUND PORTS</span>
            <div class="kpi-value ${nonLocalPorts ? "val-warn" : "val-ok"}">${nonLocalPorts}</div>
            <span class="kpi-sub">${comm.ports_local_only || 0} localhost-only · ${comm.ports_lan_bound || 0} LAN · ${comm.ports_wildcard_or_public || 0} wildcard</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <div>
              <h2>Interactive Network Topology</h2>
              <p class="panel-sub mono">Hover any node to trace communication paths. Click any host, interface, or device to inspect details &amp; reachable ports.</p>
            </div>
          </div>

          <div class="nm-toolbar">
            <div class="filter-pills" id="mapFilterPills">
              <button type="button" class="pill active" data-mode="unicast">Peers &amp; Gateways</button>
              <button type="button" class="pill" data-mode="active">Active Only</button>
              <button type="button" class="pill" data-mode="gateways">Gateways Only</button>
              <button type="button" class="pill" data-mode="all">Include Multicast</button>
            </div>
            <div class="nm-controls">
              <button type="button" class="page-btn" id="zoomOutBtn" aria-label="Zoom out">&minus;</button>
              <span class="mono text-dim fs-caption" id="zoomLabel">100%</span>
              <button type="button" class="page-btn" id="zoomInBtn" aria-label="Zoom in">+</button>
              <button type="button" class="page-btn" id="zoomResetBtn">Reset</button>
            </div>
          </div>

          <div class="nm-canvas-wrap" id="topologyWrap">
            <div class="nm-tooltip" id="topologyTooltip" hidden></div>
          </div>

          <div class="nm-legend">
            <span class="nm-legend-item"><span class="nm-swatch sw-host"></span>This Device</span>
            <span class="nm-legend-item"><span class="nm-swatch sw-iface"></span>Local Interface / Subnet</span>
            <span class="nm-legend-item"><span class="nm-swatch sw-gw"></span>Gateway (Internet / Route)</span>
            <span class="nm-legend-item"><span class="nm-swatch sw-peer"></span>Active Peer</span>
            <span class="nm-legend-item"><span class="nm-swatch sw-stale"></span>Stale / Multicast</span>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <div>
              <h2>Who Can Communicate With This Host</h2>
              <p class="panel-sub mono">${H.esc(fwStatusLine)}</p>
            </div>
            <a href="../firewall_page/" class="mod-link">Inspect firewall &rarr;</a>
          </div>
          <div class="nm-comm-grid" id="commGrid"></div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Local Network Interfaces (${interfaces.length})</h2>
            <span class="panel-sub mono">IPv4, IPv6, MAC, default route, gateway &amp; DNS</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Interface</th>
                  <th>Scope</th>
                  <th>Status</th>
                  <th>IPv4 / Subnet</th>
                  <th>Gateway</th>
                  <th>MAC</th>
                  <th>DNS</th>
                </tr>
              </thead>
              <tbody>
                ${interfaces.map((i) => `
                  <tr>
                    <td>
                      <span class="cell-primary">${H.esc(i.alias)}</span>
                      <span class="cell-sub">${H.esc(i.description || i.name)}</span>
                    </td>
                    <td>${scopeBadge(i.scope)}</td>
                    <td>${i.status === "up" ? `<span class="badge badge-ok">UP</span>` : `<span class="badge badge-muted">${H.esc(i.status.toUpperCase())}</span>`} ${i.is_default_route ? `<span class="badge badge-warn">DEFAULT</span>` : ""}</td>
                    <td class="mono cell-meta-sm">${H.esc((i.subnets || i.ipv4 || []).join(", ") || "—")}</td>
                    <td class="mono cell-meta-sm">${H.esc(i.gateway || "—")}</td>
                    <td class="mono cell-meta-sm">${H.esc(i.mac || "—")}</td>
                    <td class="mono cell-meta-sm">${H.esc((i.dns_servers || []).join(", ") || "—")}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <h2>Discovered Network Devices (${devices.length})</h2>
            <span class="panel-sub mono">ARP / Neighbor cache entries visible from this host</span>
          </div>
          <div class="toolbar">
            <input type="search" class="search-input" id="devSearch" placeholder="Search IP, hostname, MAC, vendor, interface, or subnet..." />
            <select class="filter-select" id="devRole">
              <option value="unicast">Peers &amp; Gateways</option>
              <option value="all">All entries (incl. multicast)</option>
              <option value="gateway">Gateways only</option>
              <option value="peer">Peers only</option>
              <option value="multicast">Multicast / Broadcast</option>
            </select>
            <select class="filter-select" id="devState">
              <option value="all">All states</option>
              <option value="active">Active / Reachable</option>
              <option value="stale">Stale / Inactive</option>
            </select>
            <span class="toolbar-count" id="devCount">${devices.length} shown</span>
          </div>
          <div class="table-wrap">
            <table class="data-table nm-dev-table">
              <thead>
                <tr>
                  <th>Role / State</th>
                  <th>IP Address</th>
                  <th>Device / Vendor</th>
                  <th>MAC</th>
                  <th>Interface</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody id="devBody"></tbody>
            </table>
          </div>
          <div class="pagination-bar" id="devPagination">
            <div class="mono" id="devRange">—</div>
            <div class="pagination-controls">
              <label class="mono text-dim" for="devPageSize">Rows</label>
              <select class="page-size-select" id="devPageSize" aria-label="Rows per page">
                <option value="25" selected>25</option>
                <option value="50">50</option>
                <option value="100">100</option>
              </select>
              <button type="button" class="page-btn" id="devPrev">&larr; Prev</button>
              <div class="pagination-controls" id="devPages"></div>
              <button type="button" class="page-btn" id="devNext">Next &rarr;</button>
            </div>
          </div>
        </section>
      `;

      // Render communication cards per active interface
      const commGrid = document.getElementById("commGrid");
      const activeComm = commIfaces.filter((c) => c.status === "up" && c.scope !== "loopback");
      const ifaceByAlias = new Map(interfaces.map((i) => [i.alias, i]));
      commGrid.innerHTML = activeComm.length
        ? activeComm.map((c) => {
            const sample = Array.isArray(c.sample_ports) ? c.sample_ports : [];
            const chips = sample.map((p) => `<span class="badge badge-warn">${H.esc(p.protocol)} ${H.esc(p.port)}</span>`).join("");
            return `
              <div class="nm-comm-card">
                <div class="nm-comm-head">
                  <div>
                    <h4>${H.esc(c.alias)}</h4>
                    <span class="nm-comm-sub">${H.esc((c.ipv4 || []).join(", ") || "no IPv4")}${c.gateway ? ` · GW ${H.esc(c.gateway)}` : ""}</span>
                  </div>
                  ${scopeBadge(c.scope)}
                </div>
                <p class="panel-sub">${c.peer_count} visible peer(s) on this network can attempt to reach <strong>${c.exposed_port_count}</strong> listening port(s) bound here (subject to firewall rules).</p>
                ${chips ? `<div class="inline-tags">${chips}</div>` : `<span class="text-dim fs-caption">No non-loopback ports bound here.</span>`}
                <div class="nm-comm-footer">
                  <span class="mono text-dim fs-xs">${c.exposed_port_count} port(s)</span>
                  <button type="button" class="nm-row-btn" data-iface-inspect="${H.esc(c.alias)}">Inspect ports</button>
                </div>
              </div>
            `;
          }).join("")
        : `<p class="panel-sub">No active non-loopback network interfaces found.</p>`;

      commGrid.querySelectorAll("[data-iface-inspect]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const alias = btn.dataset.ifaceInspect;
          const iface = ifaceByAlias.get(alias);
          if (iface) openInterfaceModal(iface, commByAlias.get(alias), comm);
        });
      });

      // Topology map state & controls
      const topoWrap = document.getElementById("topologyWrap");
      const topoTip = document.getElementById("topologyTooltip");
      const zoomLabel = document.getElementById("zoomLabel");
      let mapMode = "unicast";
      let zoom = 1;

      function drawMap() {
        zoomLabel.textContent = `${Math.round(zoom * 100)}%`;
        window.HostGuardTopology.render({
          container: topoWrap,
          tooltip: topoTip,
          data,
          comm,
          mode: mapMode,
          zoom,
          onSelectNode({ kind, item, comm: c }) {
            if (kind === "device") openDeviceModal(item, c, comm);
            else if (kind === "interface") openInterfaceModal(item, c, comm);
          },
        });
      }

      document.querySelectorAll("#mapFilterPills .pill").forEach((pill) => {
        pill.addEventListener("click", () => {
          mapMode = pill.dataset.mode;
          document.querySelectorAll("#mapFilterPills .pill").forEach((p) => p.classList.toggle("active", p === pill));
          drawMap();
        });
      });
      document.getElementById("zoomInBtn").addEventListener("click", () => { zoom = Math.min(1.8, zoom + 0.15); drawMap(); });
      document.getElementById("zoomOutBtn").addEventListener("click", () => { zoom = Math.max(0.65, zoom - 0.15); drawMap(); });
      document.getElementById("zoomResetBtn").addEventListener("click", () => { zoom = 1; drawMap(); });
      drawMap();

      // Devices table + pagination
      const searchEl = document.getElementById("devSearch");
      const roleEl = document.getElementById("devRole");
      const stateEl = document.getElementById("devState");
      const countEl = document.getElementById("devCount");
      const bodyEl = document.getElementById("devBody");
      const rangeEl = document.getElementById("devRange");
      const pagesEl = document.getElementById("devPages");
      const prevBtn = document.getElementById("devPrev");
      const nextBtn = document.getElementById("devNext");
      const pageSizeEl = document.getElementById("devPageSize");

      let currentPage = 1;
      let pageSize = Number(pageSizeEl.value) || 25;
      const devByKey = new Map();

      function buildPageNumbers(current, total) {
        const out = [];
        const start = Math.max(1, current - 2);
        const end = Math.min(total, current + 2);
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

      function drawDevices() {
        const q = searchEl.value.trim().toLowerCase();
        const rMode = roleEl.value;
        const sMode = stateEl.value;
        const filtered = devices.filter((d) => {
          if (rMode === "unicast" && !["gateway", "peer"].includes(d.role)) return false;
          if (rMode === "gateway" && d.role !== "gateway") return false;
          if (rMode === "peer" && d.role !== "peer") return false;
          if (rMode === "multicast" && !["multicast", "broadcast"].includes(d.role)) return false;
          if (sMode === "active" && !d.is_active) return false;
          if (sMode === "stale" && d.is_active) return false;
          if (!q) return true;
          return `${d.ip} ${d.hostname || ""} ${d.mac} ${d.vendor_hint} ${d.interface_alias} ${d.subnet} ${d.role} ${d.state}`.toLowerCase().includes(q);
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
          .map((tok) => tok === "..." ? `<span class="mono text-dim">…</span>` : `<button type="button" class="page-btn${tok === currentPage ? " active" : ""}" data-page="${tok}">${tok}</button>`)
          .join("");
        pagesEl.querySelectorAll("button[data-page]").forEach((btn) => {
          btn.addEventListener("click", () => { currentPage = Number(btn.dataset.page); drawDevices(); });
        });

        if (!pageRows.length) {
          bodyEl.innerHTML = `<tr><td colspan="6" class="cell-empty">No matching network devices found.</td></tr>`;
          return;
        }
        bodyEl.innerHTML = pageRows.map((d) => {
          const key = `${d.ip}|${d.interface_alias}`;
          devByKey.set(key, d);
          const probe = peerProbes[d.ip];
          const probeOpen = probe && Array.isArray(probe.open_ports) ? probe.open_ports.length : 0;
          const probeHint = probe && probe.device_type_hint ? String(probe.device_type_hint) : "";
          const macNorm = String(d.mac || "").trim().toUpperCase();
          const primaryForMac = macNorm ? primaryIpByMac.get(macNorm) : null;
          const sameAsPrimary = primaryForMac && primaryForMac.ip !== d.ip ? primaryForMac.ip : "";
          const titleText = d.hostname || probeHint || d.vendor_hint || "Unknown";
          const subText = probeHint
            ? `Probed · ${probeOpen} open port(s)`
            : (d.vendor_hint || "Unknown");
          return `
            <tr>
              <td class="cell-nowrap">
                ${roleBadge(d.role)}
                <div class="mt-xs">${stateBadge(d.state, d.is_active)}</div>
              </td>
              <td class="mono nm-ip-cell"><strong>${H.esc(d.ip)}</strong><span class="cell-sub">IPv${H.esc(d.ip_version)}</span></td>
              <td>
                <span class="cell-primary">${H.esc(titleText)}${probeHint ? ` <span class="badge badge-ok">PROBED</span>` : ""}</span>
                <span class="cell-sub">${H.esc(subText)}</span>
              </td>
              <td class="mono cell-meta-sm nm-mac-cell">
                ${H.esc(d.mac || "—")}
                ${sameAsPrimary ? `<span class="cell-sub">Same as ${H.esc(sameAsPrimary)}</span>` : ""}
              </td>
              <td>
                <span>${H.esc(d.interface_alias || "—")}</span>
                ${d.subnet ? `<span class="cell-sub mono">${H.esc(d.subnet)}</span>` : ""}
              </td>
              <td class="cell-nowrap"><button type="button" class="nm-row-btn" data-dev-key="${H.esc(key)}">Inspect</button></td>
            </tr>
          `;
        }).join("");

        bodyEl.querySelectorAll("[data-dev-key]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const dev = devByKey.get(btn.dataset.devKey);
            if (dev) openDeviceModal(dev, commByAlias.get(dev.interface_alias), comm);
          });
        });
      }

      searchEl.addEventListener("input", () => { currentPage = 1; drawDevices(); });
      roleEl.addEventListener("change", () => { currentPage = 1; drawDevices(); });
      stateEl.addEventListener("change", () => { currentPage = 1; drawDevices(); });
      pageSizeEl.addEventListener("change", () => { pageSize = Number(pageSizeEl.value) || 25; currentPage = 1; drawDevices(); });
      prevBtn.addEventListener("click", () => { if (currentPage > 1) { currentPage -= 1; drawDevices(); } });
      nextBtn.addEventListener("click", () => { currentPage += 1; drawDevices(); });
      drawDevices();
    },
  });
})();
