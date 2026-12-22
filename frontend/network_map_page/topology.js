/* Interactive SVG Network Topology Renderer (zero external deps, theme-token native) */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  function el(tag, attrs = {}, textContent = null) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
    if (textContent !== null) node.textContent = textContent;
    return node;
  }

  function truncate(text, maxLen = 18) {
    const s = String(text || "");
    return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
  }

  function classifyInterfaceType(iface) {
    const hay = `${iface.alias || ""} ${iface.description || ""} ${iface.name || ""}`.toLowerCase();
    const scope = String(iface.scope || "").toLowerCase();
    if (/virtualbox|vbox/.test(hay)) return { icon: "VM", tag: "VirtualBox" };
    if (/docker|\bveth\b|\bbr-[0-9a-f]/.test(hay)) return { icon: "DKR", tag: "Docker" };
    if (/vmware|vmnet/.test(hay)) return { icon: "VM", tag: "VMware" };
    if (/hyper-v|\bvethernet\b|\bwsl\b/.test(hay)) return { icon: "VM", tag: "Hyper-V / WSL" };
    if (/wireguard|\btun\d|\btap\b|tap-windows|openvpn|vpn/.test(hay)) return { icon: "VPN", tag: "VPN" };
    if (/wi-?fi|wireless|802\.11|\bwlan/.test(hay)) return { icon: "WIFI", tag: "Wireless" };
    if (scope === "virtual") return { icon: "VM", tag: "Virtual" };
    if (scope === "loopback") return { icon: "LO", tag: "Loopback" };
    return { icon: "LAN", tag: "Ethernet" };
  }

  function renderTopology({
    container,
    tooltip,
    data,
    comm,
    mode = "unicast",
    zoom = 1,
    onSelectNode,
  }) {
    const W = 1020;
    const H = 580;
    const cx = W / 2;
    const cy = H / 2;
    const ifaceRadius = 122;
    const deviceRadius = 228;

    const allIfaces = Array.isArray(data.interfaces) ? data.interfaces : [];
    const activeIfaces = allIfaces.filter((i) => i.status === "up" && i.scope !== "loopback");
    const ifaceList = activeIfaces.length ? activeIfaces : allIfaces.slice(0, 6);

    const allDevices = Array.isArray(data.devices) ? data.devices : [];
    const devices = allDevices.filter((d) => {
      if (mode === "gateways") return d.role === "gateway";
      if (mode === "active") return d.role === "gateway" || (d.role === "peer" && d.is_active);
      if (mode === "all") return true;
      return d.role === "gateway" || d.role === "peer";
    }).slice(0, 36);

    const svg = el("svg", {
      class: "nm-svg",
      viewBox: `0 0 ${W} ${H}`,
      role: "img",
      "aria-label": "Network topology map",
    });

    const viewport = el("g", {
      transform: `translate(${cx} ${cy}) scale(${zoom}) translate(${-cx} ${-cy})`,
    });
    svg.appendChild(viewport);

    // Subtle concentric orbit rings
    viewport.appendChild(el("circle", { class: "nm-orbit-ring", cx, cy, r: ifaceRadius }));
    viewport.appendChild(el("circle", { class: "nm-orbit-ring", cx, cy, r: deviceRadius }));

    const edgesLayer = el("g");
    const nodesLayer = el("g");
    viewport.appendChild(edgesLayer);
    viewport.appendChild(nodesLayer);

    const commByAlias = new Map();
    if (comm && Array.isArray(comm.interfaces)) {
      comm.interfaces.forEach((ci) => commByAlias.set(ci.alias, ci));
    }

    // Place interfaces evenly on inner ring
    const ifacePositions = new Map();
    const ifaceNodes = [];
    const nIface = Math.max(1, ifaceList.length);
    ifaceList.forEach((iface, idx) => {
      const angle = (2 * Math.PI * idx) / nIface - Math.PI / 2;
      const x = cx + Math.cos(angle) * ifaceRadius;
      const y = cy + Math.sin(angle) * ifaceRadius;
      const id = `iface:${iface.alias}`;
      ifacePositions.set(iface.alias, { x, y, angle, id, iface });
      ifaceNodes.push({ id, x, y, iface });

      const edge = el("line", {
        class: "nm-edge edge-iface",
        x1: cx,
        y1: cy,
        x2: x,
        y2: y,
        "data-from": "host",
        "data-to": id,
      });
      edgesLayer.appendChild(edge);
    });

    // Group devices by interface alias so peers fan out neatly near their own interface
    const devByIface = new Map();
    devices.forEach((d) => {
      const alias = ifacePositions.has(d.interface_alias)
        ? d.interface_alias
        : (ifaceList[0] ? ifaceList[0].alias : "");
      if (!devByIface.has(alias)) devByIface.set(alias, []);
      devByIface.get(alias).push(d);
    });

    const nodeEls = [];
    const edgeEls = [...edgesLayer.querySelectorAll(".nm-edge")];

    function showTip(ev, title, lines) {
      if (!tooltip) return;
      tooltip.hidden = false;
      tooltip.innerHTML = `<strong>${window.HostGuardModulePage.esc(title)}</strong>${lines
        .map((ln) => `<span>${window.HostGuardModulePage.esc(ln)}</span>`)
        .join("")}`;
      const rect = container.getBoundingClientRect();
      const left = Math.min(rect.width - 260, Math.max(12, ev.clientX - rect.left + 14));
      const top = Math.min(rect.height - 95, Math.max(12, ev.clientY - rect.top + 14));
      tooltip.style.left = `${left}px`;
      tooltip.style.top = `${top}px`;
    }

    function hideTip() {
      if (tooltip) tooltip.hidden = true;
    }

    function highlight(nodeId) {
      if (!nodeId) {
        nodeEls.forEach((n) => n.classList.remove("is-dim"));
        edgeEls.forEach((e) => e.classList.remove("is-dim", "is-highlight"));
        return;
      }
      const connectedNodes = new Set([nodeId]);
      edgeEls.forEach((e) => {
        const f = e.getAttribute("data-from");
        const t = e.getAttribute("data-to");
        if (f === nodeId || t === nodeId) {
          connectedNodes.add(f);
          connectedNodes.add(t);
          e.classList.add("is-highlight");
          e.classList.remove("is-dim");
        } else {
          e.classList.add("is-dim");
          e.classList.remove("is-highlight");
        }
      });
      nodeEls.forEach((n) => {
        n.classList.toggle("is-dim", !connectedNodes.has(n.getAttribute("data-id")));
      });
    }

    function appendLabelPill(parentG, lx, ly, primaryText, secondaryText) {
      const pTxt = String(primaryText || "");
      const sTxt = String(secondaryText || "");
      const maxChars = Math.max(pTxt.length, sTxt.length);
      const pillW = Math.max(58, maxChars * 6.4 + 16);
      const pillH = sTxt ? 30 : 18;
      const topY = ly - 10;
      parentG.appendChild(
        el("rect", {
          class: "nm-label-pill",
          x: lx - pillW / 2,
          y: topY,
          width: pillW,
          height: pillH,
          rx: 5,
        })
      );
      parentG.appendChild(el("text", { class: "nm-node-label", x: lx, y: ly + 1 }, pTxt));
      if (sTxt) {
        parentG.appendChild(el("text", { class: "nm-node-sub", x: lx, y: ly + 13 }, sTxt));
      }
    }

    // Place device nodes along angular sectors around their parent interface
    ifaceList.forEach((iface) => {
      const group = devByIface.get(iface.alias) || [];
      if (!group.length) return;
      const parent = ifacePositions.get(iface.alias);
      const maxSpread = Math.min(Math.PI * 0.85, (2 * Math.PI) / nIface * 0.86);

      group.forEach((dev, i) => {
        const frac = group.length === 1 ? 0 : (i / (group.length - 1)) - 0.5;
        const angle = parent.angle + frac * maxSpread;
        const ringOffset = group.length > 7 && i % 2 === 1 ? 30 : 0;
        const x = cx + Math.cos(angle) * (deviceRadius + ringOffset);
        const y = cy + Math.sin(angle) * (deviceRadius + ringOffset);
        const id = `dev:${dev.ip}:${dev.interface_alias}`;

        const edgeCls = dev.role === "gateway"
          ? "edge-gateway"
          : (dev.role === "peer" ? "edge-peer" : "edge-multi");
        const staleCls = dev.is_active ? "" : " is-stale";
        const edge = el("line", {
          class: `nm-edge ${edgeCls}${staleCls}`,
          x1: parent.x,
          y1: parent.y,
          x2: x,
          y2: y,
          "data-from": parent.id,
          "data-to": id,
        });
        edgesLayer.appendChild(edge);
        edgeEls.push(edge);

        const roleCls = dev.role === "gateway"
          ? "nm-node-gateway"
          : (dev.role === "peer" ? "nm-node-peer" : "nm-node-multi");
        const r = dev.role === "gateway" ? 20 : (dev.role === "peer" ? 16 : 13);
        const iconTxt = dev.role === "gateway" ? "GW" : (dev.role === "peer" ? "P" : "M");
        const label = dev.hostname || (dev.role === "gateway" ? "Router / GW" : dev.ip);
        const subLabel = (dev.hostname || dev.role === "gateway") ? dev.ip : "";
        const placeAbove = Math.sin(angle) < -0.35;
        const labelY = placeAbove ? (y - r - (subLabel ? 26 : 14)) : (y + r + 15);

        const g = el("g", { class: `nm-node ${roleCls}${staleCls}`, "data-id": id });
        g.appendChild(el("circle", { class: "nm-node-mask", cx: x, cy: y, r: r + 2 }));
        g.appendChild(el("circle", { class: "nm-node-circle", cx: x, cy: y, r }));
        g.appendChild(el("text", { class: "nm-node-icon", x, y }, iconTxt));
        appendLabelPill(g, x, labelY, truncate(label, 20), subLabel);

        g.addEventListener("mouseenter", (ev) => {
          highlight(id);
          showTip(ev, dev.hostname || dev.ip, [
            `IP: ${dev.ip}`,
            `Role: ${dev.role.toUpperCase()} · ${dev.state}`,
            `Vendor: ${dev.vendor_hint || "Unknown"}`,
            dev.mac ? `MAC: ${dev.mac}` : "MAC: unavailable",
            `Interface: ${dev.interface_alias || "—"}`,
          ]);
        });
        g.addEventListener("mousemove", (ev) => {
          showTip(ev, dev.hostname || dev.ip, [
            `IP: ${dev.ip}`,
            `Role: ${dev.role.toUpperCase()} · ${dev.state}`,
            `Vendor: ${dev.vendor_hint || "Unknown"}`,
            dev.mac ? `MAC: ${dev.mac}` : "MAC: unavailable",
            `Interface: ${dev.interface_alias || "—"}`,
          ]);
        });
        g.addEventListener("mouseleave", () => { highlight(null); hideTip(); });
        g.addEventListener("click", () => onSelectNode && onSelectNode({ kind: "device", item: dev, comm: commByAlias.get(dev.interface_alias) }));

        nodesLayer.appendChild(g);
        nodeEls.push(g);
      });
    });

    // Draw interface nodes on inner ring
    ifaceNodes.forEach(({ id, x, y, iface }) => {
      const ci = commByAlias.get(iface.alias);
      const ipShort = (iface.ipv4 && iface.ipv4[0]) || "no IPv4";
      const kind = classifyInterfaceType(iface);
      const isVirtual = kind.icon === "VM" || kind.icon === "DKR" || kind.icon === "VPN";
      const displayLabel = isVirtual && !String(iface.alias || "").toLowerCase().includes(kind.tag.toLowerCase())
        ? `${iface.alias} · ${kind.tag}`
        : iface.alias;
      const g = el("g", { class: "nm-node nm-node-iface", "data-id": id });
      g.appendChild(el("circle", { class: "nm-node-mask", cx: x, cy: y, r: 26 }));
      g.appendChild(el("circle", { class: "nm-node-circle", cx: x, cy: y, r: 24 }));
      g.appendChild(el("text", { class: "nm-node-icon", x, y }, kind.icon));
      appendLabelPill(g, x, y + 38, truncate(displayLabel, 26), ipShort);

      g.addEventListener("mouseenter", (ev) => {
        highlight(id);
        showTip(ev, `${iface.alias} (${kind.tag})`, [
          iface.description ? `Adapter: ${iface.description}` : "",
          `IPv4: ${(iface.ipv4 || []).join(", ") || "—"}`,
          `Scope: ${iface.scope} · Status: ${iface.status}`,
          iface.gateway ? `Gateway: ${iface.gateway}` : "Gateway: none",
          ci ? `Reachable ports: ${ci.exposed_port_count} · Peers: ${ci.peer_count}` : "",
        ].filter(Boolean));
      });
      g.addEventListener("mousemove", (ev) => {
        showTip(ev, `${iface.alias} (${kind.tag})`, [
          iface.description ? `Adapter: ${iface.description}` : "",
          `IPv4: ${(iface.ipv4 || []).join(", ") || "—"}`,
          `Scope: ${iface.scope} · Status: ${iface.status}`,
          iface.gateway ? `Gateway: ${iface.gateway}` : "Gateway: none",
          ci ? `Reachable ports: ${ci.exposed_port_count} · Peers: ${ci.peer_count}` : "",
        ].filter(Boolean));
      });
      g.addEventListener("mouseleave", () => { highlight(null); hideTip(); });
      g.addEventListener("click", () => onSelectNode && onSelectNode({ kind: "interface", item: iface, comm: ci }));

      nodesLayer.appendChild(g);
      nodeEls.push(g);
    });

    // Center node: THIS HOST
    const hostG = el("g", { class: "nm-node nm-node-host", "data-id": "host" });
    hostG.appendChild(el("circle", { class: "nm-node-mask", cx, cy, r: 36 }));
    hostG.appendChild(el("circle", { class: "nm-node-circle", cx, cy, r: 34 }));
    hostG.appendChild(el("text", { class: "nm-node-icon", x: cx, y: cy - 3 }, "HOST"));
    hostG.appendChild(el("text", { class: "nm-node-sub", x: cx, y: cy + 10 }, "THIS PC"));
    appendLabelPill(hostG, cx, cy + 50, truncate(data.hostname || "This Host", 22), data.primary_ip || "—");
    hostG.addEventListener("mouseenter", (ev) => {
      highlight("host");
      showTip(ev, data.hostname || "This Host", [
        `Primary IP: ${data.primary_ip || "—"}`,
        `Default GW: ${data.default_gateway || "—"}`,
        `Interfaces: ${ifaceList.length} up`,
        `Visible devices: ${allDevices.length}`,
      ]);
    });
    hostG.addEventListener("mouseleave", () => { highlight(null); hideTip(); });
    hostG.addEventListener("click", () => onSelectNode && onSelectNode({ kind: "host", item: data, comm }));
    nodesLayer.appendChild(hostG);
    nodeEls.push(hostG);

    container.querySelectorAll("svg.nm-svg").forEach((old) => old.remove());
    container.prepend(svg);
  }

  window.HostGuardTopology = { render: renderTopology };
})();
