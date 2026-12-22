/* HostGuard Landing Page — Interactive Console, Pipeline Explorer & Micro-Interactions */

(() => {
  "use strict";

  // ---------------------------------------------------------------------------
  // 1. Subtle Cursor Spotlight & Card Magnetic Border Sheen
  // ---------------------------------------------------------------------------
  const cursorGlow = document.getElementById("cursorGlow");
  if (cursorGlow && window.matchMedia("(pointer: fine)").matches) {
    window.addEventListener("mousemove", (e) => {
      cursorGlow.style.left = `${e.clientX}px`;
      cursorGlow.style.top = `${e.clientY}px`;
      cursorGlow.style.opacity = "1";
    });
    document.addEventListener("mouseleave", () => {
      cursorGlow.style.opacity = "0";
    });
  }

  document.querySelectorAll(".bento-card").forEach((card) => {
    card.addEventListener("mousemove", (e) => {
      const rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
      card.style.setProperty("--my", `${e.clientY - rect.top}px`);
    });
  });

  // ---------------------------------------------------------------------------
  // 2. Hero Live Console Tabs & Interactive Log Filter Simulator
  // ---------------------------------------------------------------------------
  const consoleTabs = document.querySelectorAll(".console-tab");
  const tabPanels = document.querySelectorAll(".tab-panel");

  consoleTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.dataset.tab;
      consoleTabs.forEach((t) => {
        const active = t === tab;
        t.classList.toggle("active", active);
        t.setAttribute("aria-selected", String(active));
      });
      tabPanels.forEach((p) => {
        p.classList.toggle("active", p.id === `panel-${target}`);
      });
    });
  });

  const logStream = document.getElementById("logStream");
  const statDropped = document.getElementById("statDropped");
  const statKept = document.getElementById("statKept");
  let droppedCount = 142;
  let keptCount = 3;

  const SAMPLE_EVENTS = {
    benign: {
      kept: false,
      badge: "DROPPED 0.98",
      line: '10.0.0.14 "GET /assets/app.css?v=42 HTTP/1.1" 200',
      meta: "reason=benign_static_asset | source=nginx_access | cost=$0",
    },
    sqli: {
      kept: true,
      badge: "KEPT 0.00",
      line: '185.220.101.4 "GET /login?id=1%20OR%201=1-- HTTP/1.1" 200',
      meta: "reason=threat_signature:sqli (double-decoded) -> data/logs.jsonl",
    },
    lfi: {
      kept: true,
      badge: "KEPT 0.00",
      line: '91.134.88.21 "GET /%252e%252e%252fetc/passwd HTTP/1.1" 404',
      meta: "reason=threat_signature:encoding_or_null_evasion -> data/logs.jsonl",
    },
    ssh: {
      kept: true,
      badge: "KEPT 0.05",
      line: "sshd[4812]: Failed password for invalid user root from 45.155.205.9",
      meta: "reason=ssh_security_event | source=ssh_auth -> data/logs.jsonl",
    },
  };

  function appendLogEvent(evt) {
    if (!logStream) return;
    const row = document.createElement("div");
    row.className = `log-row ${evt.kept ? "kept" : "dropped"}`;

    const badge = document.createElement("span");
    badge.className = `log-badge ${evt.kept ? "badge-keep" : "badge-drop"}`;
    badge.textContent = evt.badge;

    const lineText = document.createElement("span");
    lineText.textContent = evt.line;

    const meta = document.createElement("span");
    meta.className = "log-meta";
    meta.textContent = evt.meta;

    row.appendChild(badge);
    row.appendChild(lineText);
    row.appendChild(meta);
    logStream.appendChild(row);

    while (logStream.children.length > 5) {
      logStream.removeChild(logStream.firstChild);
    }
    logStream.scrollTop = logStream.scrollHeight;
  }

  // Seed initial realistic console entries
  appendLogEvent(SAMPLE_EVENTS.benign);
  appendLogEvent(SAMPLE_EVENTS.sqli);
  appendLogEvent(SAMPLE_EVENTS.ssh);

  document.querySelectorAll("[data-inject]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.inject;
      const evt = SAMPLE_EVENTS[kind];
      if (!evt) return;
      appendLogEvent(evt);
      if (evt.kept) {
        keptCount += 1;
        if (statKept) statKept.textContent = String(keptCount);
      } else {
        droppedCount += 1;
        if (statDropped) statDropped.textContent = String(droppedCount);
      }
    });
  });

  // ---------------------------------------------------------------------------
  // 3. Interactive 5-Stage Architecture Pipeline Explorer
  // ---------------------------------------------------------------------------
  const STAGES = [
    {
      title: "01. Cross-Platform Collectors (Linux & Windows)",
      desc: "Independent lightweight watchers collect server logs (O(1) seek-to-end with rotation handling), listening TCP/UDP ports with kernel creation timestamps, running software, installed services, CPU/RAM/disks, scheduled tasks, and active user sessions.",
      meta: [
        ["Modules", "log_watchers, open_ports, software, services, system_resources"],
        ["Persistence", "scheduled_tasks, user_sessions"],
        ["Dependencies", "Python 3.11+ stdlib only"],
      ],
    },
    {
      title: "02. Fail-Safe >=90% Benign Traffic Filter",
      desc: "Runs in pure Python at $0 cost before anything touches disk or an LLM. Defaults to KEEP: only drops a line when benign confidence is >=0.90 AND zero attack/evasion signatures match after double URL-decoding.",
      meta: [
        ["Package", "log_watchers/filters/"],
        ["Output", "data/logs.jsonl (100 MB rolling FIFO)"],
        ["Webhook", "Optional fail-soft HTTP JSON POST"],
      ],
    },
    {
      title: "03. Local SQLite CVE Intel & Deterministic Matching",
      desc: "Syncs CISA KEV, FIRST EPSS (>=0.70), and recent NIST NVD CVEs daily at 03:00 with tiered 6m/2y retention. Every 2 hours, pure Python correlates installed software and services against CVEs with CPE version bounds and vendor-conflict guards.",
      meta: [
        ["Database", "data/hostguard.db (SQLite)"],
        ["Matchers", "match_cve_with_software, match_cve_with_services"],
        ["Precision", "HIGH (version verified) / MEDIUM (candidate)"],
      ],
    },
    {
      title: "04. Hourly Consolidator & Race-Free Semantic Diff",
      desc: "gathering_information builds one compact host bundle every hour. gathering_information_watcher compares it via SHA-256 + semantic diff against previously sent state, ignoring timestamp/CPU jitter and staging only real changes in an atomic outbox.",
      meta: [
        ["Source", "data/gathering_information.json"],
        ["Outbox / Sent", "_new.json -> _sent.json (2,000 log hash cap)"],
        ["Safety", "Single lock; commits only after delivery"],
      ],
    },
    {
      title: "05. Bring-Your-Own-Key AI & Smart SMTP Alerting",
      desc: "gathering_information_watcher_connector_to_ai sends each unseen delta as a clean stateless prompt using your API key in .env, strips any unverified CVE IDs not in the telemetry, saves data/ai_security_report.json, and sends SSL/STARTTLS email alerts.",
      meta: [
        ["Connector", "gathering_information_watcher_connector_to_ai/"],
        ["AI Config", "ai/config.py + ai/prompts.py (.env)"],
        ["Alerting", "data/ai_security_report.json + SMTP 465/587"],
      ],
    },
  ];

  const pipeNodes = document.querySelectorAll(".pipe-node");
  const pipelineDetail = document.getElementById("pipelineDetail");

  function renderStage(index) {
    const stage = STAGES[index];
    if (!stage || !pipelineDetail) return;

    const rowsHtml = stage.meta
      .map(([k, v]) => `<div class="kv-row"><span>${k}</span><span>${v}</span></div>`)
      .join("");

    pipelineDetail.innerHTML = `
      <div class="pipe-detail-left">
        <h3>${stage.title}</h3>
        <p>${stage.desc}</p>
      </div>
      <div class="pipe-detail-right">${rowsHtml}</div>
    `;
  }

  pipeNodes.forEach((node) => {
    node.addEventListener("click", () => {
      const idx = Number(node.dataset.stage);
      pipeNodes.forEach((n) => n.classList.toggle("active", n === node));
      renderStage(idx);
    });
  });

  renderStage(0);

  // ---------------------------------------------------------------------------
  // 4. OS Quick-Start Switcher & Clipboard Copy
  // ---------------------------------------------------------------------------
  const INSTALL_SNIPPETS = {
    linux: `# 1. Clone HostGuard (Python 3.11+ stdlib only — zero pip install required)
git clone https://github.com/your-org/hostguard.git
cd hostguard
cp .env.example .env   # Add your OpenAI / Azure / Claude / Gemini / Ollama key

# 2. Run ALL HostGuard modules together in ONE command (recommended)
#    Starts live log monitor + CVE sync (03:00) + ports/software/services/tasks (30m)
#    + resources (5m) + sessions (10m) + CVE matchers (2h) + gatherer (1h) + AI/SMTP (60s)
python3 run_all.py

#    Or run one complete ordered sweep across every module and exit:
python3 run_all.py --once --dry-run-email

# 3. Optional: run any module standalone if you want custom isolation
python3 main.py --interval 2                   # Live suspicious log monitor only
python3 -m open_ports --once                   # Open listening ports snapshot
python3 -m match_cve_with_services --once      # Deterministic service CVE match
python3 -m gathering_information_watcher_connector_to_ai --once`,
    windows: `# 1. Clone HostGuard (Python 3.11+ & PowerShell — zero pip install required)
git clone https://github.com/your-org/hostguard.git
cd hostguard
Copy-Item .env.example .env   # Add your Azure / OpenAI / Claude / Gemini / Ollama key

# 2. Run ALL HostGuard modules together in ONE command (recommended)
#    Starts live log monitor + CVE sync (03:00) + ports/software/services/tasks (30m)
#    + resources (5m) + sessions (10m) + CVE matchers (2h) + gatherer (1h) + AI/SMTP (60s)
python run_all.py --demo

#    Or run one complete ordered sweep across every module and exit:
python run_all.py --once --dry-run-email

# 3. Optional: run any module standalone if you want custom isolation
python main.py --demo                          # Live suspicious log monitor only
python -m open_ports --once                    # Windows kernel socket CreationTime
python -m match_cve_with_services --once       # Deterministic service CVE match
python -m gathering_information_watcher_connector_to_ai --once`,
  };

  const installCode = document.getElementById("installCode");
  const osTabs = document.querySelectorAll(".os-tab");
  const copyInstallBtn = document.getElementById("copyInstallBtn");
  let activeOs = "linux";

  function renderInstall(osKey) {
    activeOs = osKey;
    if (installCode) installCode.textContent = INSTALL_SNIPPETS[osKey];
  }

  osTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      osTabs.forEach((t) => t.classList.toggle("active", t === tab));
      renderInstall(tab.dataset.os);
    });
  });

  renderInstall("linux");

  async function copyText(text, labelEl, originalText) {
    try {
      await navigator.clipboard.writeText(text);
      labelEl.textContent = "Copied!";
      setTimeout(() => {
        labelEl.textContent = originalText;
      }, 1500);
    } catch {
      labelEl.textContent = "Select & copy";
    }
  }

  if (copyInstallBtn) {
    copyInstallBtn.addEventListener("click", () => {
      copyText(INSTALL_SNIPPETS[activeOs], copyInstallBtn, "Copy commands");
    });
  }

  const heroCopyBtn = document.getElementById("heroCopyBtn");
  const heroCopyBadge = document.getElementById("heroCopyBadge");
  if (heroCopyBtn && heroCopyBadge) {
    heroCopyBtn.addEventListener("click", () => {
      copyText(heroCopyBtn.dataset.copy || "python main.py --demo", heroCopyBadge, "Copy");
    });
  }

  // ---------------------------------------------------------------------------
  // 5. Module Category Filter Pills
  // ---------------------------------------------------------------------------
  const filterPills = document.querySelectorAll(".filter-pill");
  const bentoCards = document.querySelectorAll("#bentoGrid .bento-card");

  filterPills.forEach((pill) => {
    pill.addEventListener("click", () => {
      const cat = pill.dataset.filter;
      filterPills.forEach((p) => p.classList.toggle("active", p === pill));
      bentoCards.forEach((card) => {
        const match = cat === "all" || card.dataset.cat === cat;
        card.classList.toggle("is-hidden", !match);
        if (match) card.classList.add("visible");
      });
    });
  });

  // ---------------------------------------------------------------------------
  // 6. Crisp Scroll Reveal
  // ---------------------------------------------------------------------------
  const reveals = document.querySelectorAll(".reveal");
  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 }
    );
    reveals.forEach((el) => observer.observe(el));
  } else {
    reveals.forEach((el) => el.classList.add("visible"));
  }
})();
