# HostGuard

**Lightweight, cross-platform (Linux & Windows) server security agent and local observability console — built with zero runtime pip dependencies.**

HostGuard runs directly on your machine using **100% Python 3.11+ standard library**, pairing deterministic `$0` security collectors with a local SQLite CVE database (`CISA KEV`, `FIRST EPSS`, `NIST NVD 2.0`), semantic-diff AI triage, OpenTelemetry-compatible tracing, webhooks, and a modular dark/light web console.

> **Status:** All core collectors, CVE matchers, local web console, AI triage/chat/RAG/telemetry modules, settings/webhooks, unit tests, and PM2 + Caddy self-hosting scripts are live and working. See [Limitations & Security Notes](#limitations--security-notes) for honest caveats before exposing on a production VM.

---

## Screenshots

### Landing Page & Live Telemetry Inspector
![HostGuard Landing Page](docs/screenshots/landing.png)

### System Health Dashboard
![HostGuard System Health Dashboard](docs/screenshots/dashboard.png)

### CVE Sources & Local Database Browser (`5,747` CVEs)
![HostGuard CVE Sources and DB](docs/screenshots/cve_intel.png)

### AI Security Triage Report
![HostGuard AI Security Report](docs/screenshots/ai_security_report.png)

| RAG Agent Lab (BM25 + Judge) | OpenTelemetry AI Traces |
| --- | --- |
| ![RAG Agent Lab](docs/screenshots/rag_lab.png) | ![AI Telemetry](docs/screenshots/ai_telemetry.png) |

---

## Highlights

- **Zero Runtime Dependencies:** Collectors, web server, SQLite DB, AI REST client (`urllib.request`), SMTP alerts, outbound webhooks, RAG BM25 retriever, and OpenTelemetry tracing use **only the Python 3.11+ standard library** (`dependencies = []` in `pyproject.toml`). No Filebeat, Vector, Docker, or external DB required.
- **Cross-Platform (Linux & Windows):** Clean OS separation across every collector (`linux.py` / `windows.py`) with atomic temp-file JSON snapshots so crashes never corrupt `data/*.json`.
- **Fail-Safe Log Filtering (`$0` cost):** Tailing starts from EOF (bounded memory; rename and copy-truncate rotation safe; IIS directories supported) and applies an allowlist-first filter (`>= 90%` benign confidence) — keeping double-encoded payloads, SQLi, traversal, RCE, XSS/SSTI, SSRF probes, scanner User-Agents, `4xx`/`5xx`, and malformed lines.
- **Local CVE Threat Intelligence (`data/hostguard.db`):** Syncs **CISA KEV**, **FIRST EPSS** (`>= 0.70`), and **NIST NVD 2.0** (initial paginated backfill up to **5,000 `CRITICAL`/`HIGH` CVEs** with structured `cpe_ranges_json` version bounds, followed by daily `03:00` incremental `lastModStartDate` updates). Every CISA KEV entry also gets its NVD version ranges. Retention: KEV forever, **2 years** critical/`EPSS >= 0.70`, **1 year** standard.
- **Deterministic CVE Matching (Zero AI):** Correlates running software and installed services against local CVEs with numeric version-range checks (`version_verified: true/false`).
- **Network, Firewall & Exposure Visibility:** Tracks listening TCP/UDP ports, OS firewall rules (`HNetCfg.FwPolicy2` COM on Windows; `ufw`/`iptables`/`nftables` on Linux) correlated in memory with active listeners (`Listening Now`), passive LAN topology SVG map (`network_map/`), and strictly opt-in private-LAN peer probing (`peer_probe/`).
- **Grounded AI Pipeline (Optional):** Works offline with zero AI keys. When configured (OpenAI, Azure OpenAI, Anthropic, Gemini, Ollama, or any OpenAI-compatible endpoint), HostGuard sends only **semantic diffs** (`gathering_information_watcher/`), grounds CVE IDs against real input data, logs OTel-compatible traces (`ai_telemetry/`), and supports a read-only multi-conversation **AI Infrastructure Chat** (`ai_chat/` + `ai_tools/`).
- **Modular Web Console (`http://127.0.0.1:8090`):** Zero-build vanilla HTML/CSS/JS with centralized design tokens (`frontend/shared/theme.css`), light/dark mode, reusable modal/pagination, server-side CVE DB browser, RAG Agent Lab (BM25 + automated judge + JSON dataset upload), and configurable webhooks (`hostguard.webhook/v1`).

---

## Quick Start

### Prerequisites
- **Python 3.11+** (no `pip install` needed)
- **Linux:** `ss` (`iproute2`, `netstat` fallback); `ip` for Network Map; `ufw`/`iptables`/`nft` for Firewall; read access to monitored logs (`/var/log/nginx/`, `/var/log/auth.log`, `/var/log/syslog`).
- **Windows:** PowerShell (pre-installed). *Tip:* Run as Administrator for full visibility into elevated process image paths and firewall rules.

### 1. Clone & Configure (Optional)
```bash
git clone https://github.com/azizjarrar/HostGuard-.git
cd HostGuard-

# Optional — only needed for AI triage/chat/RAG, SMTP alerts, or NVD API key
cp .env.example .env
```

### 2. Sync the Local CVE Database
```bash
# Auto-backfills up to 5,000 NVD CRITICAL/HIGH CVEs on first run (~1–2 min without API key),
# then uses fast incremental lastModStartDate updates on daily 03:00 runs
python3 -m intel

# Optional: force backfill with custom target / lookback window
python3 -m intel --backfill --target 5000 --days 365
```
*(Set `HOSTGUARD_NVD_API_KEY` in `.env` for 10× faster NVD rate limits.)*

### 3. Start the Agent & Web Console
Run these in two terminals (or use PM2 / `systemd` below for background operation):

```bash
# Terminal 1 — unified background agent (all collectors, matchers, watcher, AI & live logs)
python3 -u run_all.py

# Terminal 2 — web console & local auth server (default: http://127.0.0.1:8090)
python3 -m backend --host 127.0.0.1 --port 8090
```

> **Windows:** replace `python3` with `python`.

### First Sign-In
When `users` in `data/hostguard.db` is empty, HostGuard creates one local account:
- **Username:** `admin`
- **Password:** random, stored in `data/initial_admin_password.txt` (or set `HOSTGUARD_ADMIN_PASSWORD` in `.env` first)

You must set your own password (min. 12 characters) before the console opens. The file is then deleted. Installs still using the old `admin / admin` password are asked to change it at the next sign-in.

### Quick Test (Single Sweep / Demo Logs)
```bash
# Run one complete ordered sweep across all collectors, matchers & gatherer without AI
python3 run_all.py --once --no-ai

# Run live log watcher alone against a demo nginx log
python3 main.py --demo
```
Append a sample suspicious line in another terminal to watch the filter keep it:
```bash
echo '185.220.101.4 - - [20/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"' >> data/demo_nginx_access.log
```

---

## Architecture

```text
Collectors (Linux & Windows) ──► Atomic JSON Snapshots (data/*.json) ──► Web Console (:8090)
   open_ports · firewall · network_map · software · services              (read-only in-memory joins)
   suspicious_processes · system_resources · scheduled_tasks
   user_sessions · log_watchers (data/logs.jsonl, 100 MB FIFO)
                                      │
intel/ (daily 03:00) ──► data/hostguard.db (SQLite: CVEs + Auth + Chat)
                                      │
            match_cve_with_software · match_cve_with_services
                                      │
                 gathering_information (hourly consolidated bundle)
                                      │
          gathering_information_watcher (60s SHA-256 semantic diff)
                                      │
     gathering_information_watcher_connector_to_ai (optional LLM + SMTP + webhook)
                 ├── ai_telemetry/ (OTel JSONL + optional OTLP export)
                 └── settings/webhook.py (hostguard.webhook/v1)
```

Each JSON file under `data/` has **one clear writer** (`reporter.py`), and cross-module views (such as *Running Software ↔ Open Ports ↔ CVEs* and *Firewall ↔ Listening Now*) are joined **read-only in memory** inside `backend/modules/`. If one collector fails or lacks permissions, the others keep running cleanly.

---

## Modules & Default Schedules

Every module can also be executed standalone with `python3 -m <module> --once`:

| Module | Schedule | Output File | Purpose |
| --- | --- | --- | --- |
| `log_watchers/` (`main.py`) | Continuous (2s poll) | `data/logs.jsonl` | Real-time log tailing & allowlist-first benign filter (100 MB FIFO cap) |
| `suspicious_processes/` | Every 5 min | `data/suspicious_processes.json`, `data/all_processes.json` | Reverse shells, encoded PS, miners, web/DB spawning shells, full process list |
| `system_resources/` | Every 5 min | `data/system_resources.json` | CPU, RAM, disks, uptime, top processes & threshold anomalies |
| `user_sessions/` | Every 10 min | `data/user_sessions.json` | Active logins, privileged accounts & hygiene flags (expiry, lockout, last logon) |
| `network_map/` | Every 15 min | `data/network_map.json` | Interfaces, default gateway, ARP/neighbor discovery & MAC vendor hints |
| `open_ports/` | Every 30 min | `data/open_ports.json` | Listening TCP/UDP sockets, PIDs, exposure scope & open timestamps |
| `firewall/` | Every 30 min | `data/firewall.json` | OS firewall profiles & enabled inbound rules (`HNetCfg.FwPolicy2` / `ufw` / `iptables` / `nftables`) |
| `software/` | Every 30 min | `data/running_software.json` | Active running apps & versions (Windows PE / Linux `dpkg`/`rpm`/`apk`) |
| `services/` | Every 30 min | `data/services.json` | Installed/running OS services (`Win32_Service` / `systemctl`) |
| `scheduled_tasks/` | Every 30 min | `data/scheduled_tasks.json` | Task Scheduler & Registry `Run` keys / `cron` & `systemd` timers with trigger types |
| `gathering_information/` | Every 1 hour | `data/gathering_information.json` | Consolidated 12-source snapshot for diffing & AI triage |
| `match_cve_with_software/` | Every 2 hours | `data/cve_software_match.json` | Deterministic CVE-to-running-software matcher (CPE/version checks) |
| `match_cve_with_services/` | Every 2 hours | `data/cve_service_match.json` | Deterministic CVE-to-service matcher (CPE/version checks) |
| `intel/` | Daily at 03:00 | `data/hostguard.db` | CISA KEV + FIRST EPSS + NIST NVD 2.0 (5k backfill + incremental daily sync) |
| `gathering_information_watcher/` | Every 60s | `data/gathering_information_{new,sent}.json` | SHA-256 skip + field-aware semantic diff outbox |
| `gathering_information_watcher_connector_to_ai/` | Every 60s | `data/ai_security_report.json` | Stateless delta triage (`--full-report` optional), CVE grounding & SMTP email |
| `peer_probe/` | Opt-in only | `data/peer_probes.json` | Private discovered LAN peer probe (18-port TCP quick probe + optional `nmap`) |
| `ai_tools/` | On demand | — | Read-only registry of 11 filtered JSON-schema tools over `data/` |
| `ai_chat/` | On demand | `data/hostguard.db` | Multi-conversation infra chat (20-msg sliding window, max 4 tool hops) |
| `rag_lab/` | On demand | `data/rag_runs.jsonl`, `data/rag_datasets/` | Zero-dep Okapi BM25 retriever, 3 built-in datasets, custom JSON upload & judge |
| `ai_telemetry/` | Automatic | `data/ai_traces.jsonl` | W3C OTel-compatible AI span tracing + optional `HOSTGUARD_OTEL_ENDPOINT` |
| `settings/` | On demand | `data/settings.json` | Outbound webhook URL, 14 selectable event triggers & secret-header masking |
| `backend/` | Continuous | — | Stdlib HTTP server serving `frontend/` + authenticated `/api/*` endpoints |

---

## Web Console Pages

All pages run at `http://127.0.0.1:8090/<slug>/` with light/dark theme toggle, preserved filter state across 30s background polls, and read-only raw JSON inspection:

- **Overview:** `dashboard/` (health strip, prioritized action queue, host snapshot, live runner table)
- **Security & AI:** `ai_security_report_result_page/`, `ai_chat_page/`, `ai_telemetry_page/`, `rag_lab_page/`, `suspicious_processes_page/`, `gathering_information_page/`
- **CVE Intelligence:** `cve_intel_page/` (sources, overlap, sync runs & paginated SQLite CVE browser), `cve_software_match_page/`, `cve_service_match_page/`
- **Host Inventory:** `open_ports_page/` (range/process/exposure/proto filters), `firewall_page/` (`Listening Now` + `Profile` filter), `network_map_page/` (interactive SVG + opt-in peer probe), `running_software_page/` (vendor/path/CVE filters + grouped port modal), `system_resources_page/`, `scheduled_tasks_page/` (state/trigger/user/source filters), `user_sessions_page/`, `settings_page/`

---

## CLI Cheat Sheet

```bash
# Unified runner
python3 run_all.py [--once] [--no-ai] [--skip-intel] [--demo] [--interval 2] [--dry-run-email | --send-email]

# Web console
python3 -m backend --host 127.0.0.1 --port 8090

# Threat intel sync
python3 -m intel [--schedule] [--backfill] [--target 5000] [--days 365]

# One-shot full AI report (bypasses empty delta)
python3 -m gathering_information_watcher_connector_to_ai --once --full-report --dry-run-email

# Opt-in LAN probe (strictly private discovered peers only)
python3 -m peer_probe --ip 192.168.1.1 --mode quick

# Read-only AI tools CLI / RAG evaluation / telemetry summary
python3 -m ai_tools --list
python3 -m rag_lab --list
python3 -m ai_telemetry --limit 10
```

---

## Deployment on a Linux VM (PM2 + Caddy)

HostGuard includes ready-to-use self-hosting files for a Linux VM:

- [`ecosystem.config.cjs`](ecosystem.config.cjs) — runs `hostguard-web` (`127.0.0.1:8090`) and `hostguard-agent` (`run_all.py`) under PM2.
- [`scripts/deploy.sh`](scripts/deploy.sh) — takes an online SQLite backup (`data/backups/`, keeps last 10), resets to `origin/main`, runs the tests, and reloads PM2 (or restores the previous version if they fail).
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — runs the automated unit test suite on Ubuntu & Windows (Python 3.11 & 3.12) on every push/PR.

### 1. One-Time VM Setup
```bash
git clone https://github.com/azizjarrar/HostGuard-.git ~/HostGuard-
cd ~/HostGuard-
cp .env.example .env    # add optional AI / SMTP / NVD keys
bash scripts/deploy.sh
pm2 startup             # follow printed command to persist across reboots
```

### 2. Updating Later (One Command)
```bash
bash ~/HostGuard-/scripts/deploy.sh
```

### 3. Reverse Proxy with Automatic HTTPS (Caddy)
```caddyfile
hostguard.yourdomain.com {
    reverse_proxy localhost:8090
}
```

### Alternative: `systemd` Service (Standalone Log Watcher)
```ini
[Unit]
Description=HostGuard Live Server Security Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/hostguard
ExecStart=/usr/bin/python3 -u /opt/hostguard/run_all.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

---

## Key Environment Variables (`.env`)

| Variable | Purpose |
| --- | --- |
| `HOSTGUARD_AI_PROVIDER` | `auto` \| `openai` \| `azure` \| `anthropic` \| `gemini` \| `ollama` \| `openai_compatible` \| `none` |
| `HOSTGUARD_AI_MODEL` / `HOSTGUARD_AI_API_KEY` / `HOSTGUARD_AI_BASE_URL` | Universal AI endpoint override (works with OpenRouter, Groq, DeepSeek, vLLM, etc.) |
| `OPENAI_API_KEY`, `AZURE_OPENAI_*`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OLLAMA_BASE_URL` | Provider-specific credentials (auto-detected when provider is `auto`) |
| `HOSTGUARD_HOST` / `HOSTGUARD_PORT` | Web console address (default `127.0.0.1:8090`) |
| `HOSTGUARD_ADMIN_PASSWORD` | Optional password for the first admin account (min. 12 chars; default: random password written to `data/initial_admin_password.txt`, mode `0600` on Linux/POSIX — on multi-user Windows Server, restrict `data/` folder NTFS ACLs manually) |
| `HOSTGUARD_LOG_PATHS` | Extra logs as comma-separated `kind:path` (`nginx`, `nginx_error`, `ssh`, `syslog`, `iis`) |
| `HOSTGUARD_NVD_API_KEY` | Optional free NIST NVD API key for faster rate limits during backfill/sync |
| `HOSTGUARD_EMAIL_DRY_RUN` | `true` (default, preview only) or `false` (send live SMTP emails) |
| `HOSTGUARD_ALERT_TO`, `HOSTGUARD_SMTP_HOST`, `HOSTGUARD_SMTP_PORT`, `HOSTGUARD_SMTP_USER`, `HOSTGUARD_SMTP_PASSWORD`, `HOSTGUARD_SMTP_FROM` | SMTP alert delivery (`465` SSL / `587` STARTTLS) |
| `HOSTGUARD_WEBHOOK_URL` | Default webhook URL for suspicious log batches (`log_watchers`) |
| `HOSTGUARD_OTEL_ENDPOINT` | Optional OTLP/HTTP JSON collector URL for `ai_telemetry` export |

Never commit `.env`, `data/*.db`, `data/backups/`, or `data/*.json*` — all are excluded by `.gitignore`.

---

## Limitations & Security Notes

Being transparent about what HostGuard is (and isn't) today:

- **Built-in web hardening (enabled by default):** Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Permissions-Policy`, and a strict `script-src 'self'` CSP; cross-origin `POST` requests are rejected (`403`); `/api/auth/login` locks out an address after **5 failed attempts** for 5 minutes (`429` + `Retry-After`; the real visitor address is used behind a local Caddy/Nginx); and session cookies add `; Secure` automatically behind HTTPS (`X-Forwarded-Proto: https` or `HOSTGUARD_SECURE_COOKIES=true`).
- **Still bind to `127.0.0.1`:** The built-in stdlib server doesn't terminate TLS directly. In production, always place it behind Caddy/Nginx HTTPS or access it over an SSH tunnel/VPN.
- **First account:** gets a random password and nothing else is reachable until it is changed. Changing a password signs out all other sessions.
- **Secrets & AI:** passwords, tokens, and keys are masked (`ai/redaction.py`) before any text is sent to an AI provider. Pattern matching cannot recognize every secret, so avoid putting secrets in command lines.
- **Prompt injection:** telemetry is sent as marked, untrusted data, and the AI cannot rate a report below `HIGH` when a high-severity suspicious process or a verified actively exploited CVE is present. AI text can still be wrong: check commands before running them.
- **Linux distro packages:** Ubuntu, Debian, and RHEL backport fixes without changing the version number, so their CVE matches are reported as `MEDIUM` candidates (`distro_backport_possible`), never as verified. Check with `apt changelog <pkg>` or `dnf updateinfo`.
- **Old CVEs:** CVEs older than about two years are only reported when the installed version is proven to be in the vulnerable range.
- **Log restarts:** log lines written while the agent is stopped are not read.
- **Linux permissions:** Running `hostguard-agent` without root hides PIDs on `ss -p`, `/proc/<pid>/fd` timestamps, `ufw`/`iptables`/`nft` rules, and `/var/log/auth.log`.
- **Linux `nftables`:** `firewall/linux.py` now parses `nft -j list ruleset` JSON (`hook input` policy + individual rules) with a `hook input`-scoped text fallback; still verify end-to-end on your target Linux VM distribution after deploying.
- **CVE scope:** The 5,000-CVE NVD backfill covers recent `CRITICAL`/`HIGH` CVEs (~1 year) plus the full CISA KEV catalog and top-500 EPSS (`>= 0.70`), not every historical CVE across all years.

---

## Running Tests

Zero extra dependencies required — runs directly on Python's stdlib `unittest` (or `pytest`):

```bash
python3 -m unittest discover -s tests -v
```

Covers HTTP security headers, CSRF Origin checks, HTTPS cookie detection, login rate limiting, PBKDF2 hashing, `AuthDatabase` sessions, fail-safe log filtering, `peer_probe` LAN guard, Linux `nftables` JSON & text parsing, CVE version-range boundaries, `IntelDatabase` dedup/retention + read-only `cve_intel` API, and `SchedulerSupervisor` dead-thread recovery.

---

## Project Structure

```text
.
├── .github/workflows/ci.yml       # GitHub Actions CI (unit tests on Ubuntu & Windows)
├── .gitattributes                 # Forces LF endings for .sh, .yml, .cjs
├── ecosystem.config.cjs           # PM2 config (hostguard-web :8090 + hostguard-agent)
├── scripts/deploy.sh              # VM deploy: online SQLite backup, reset, py_compile, PM2 reload
├── docs/screenshots/              # README UI screenshots (landing, dashboard, CVE DB, AI pages)
├── run_all.py                     # Unified launcher (all collectors, matchers, watcher, AI, logs)
├── main.py                        # Standalone live log watcher CLI
├── backend/                       # Modular stdlib HTTP server, auth, dashboard & page APIs
│   ├── server.py                  # Router serving frontend/ + authenticated /api/* routes
│   ├── security.py                # CSP/security headers, Origin CSRF check, HTTPS cookie & login rate limiter
│   ├── auth/                      # SQLite users/sessions (PBKDF2-HMAC-SHA256, hashed tokens)
│   ├── dashboard/                 # System health overview aggregator
│   └── modules/                   # One dedicated read-only API handler per UI page
├── tests/                         # Stdlib unittest suite (auth, security, filters, guard, nftables, CVEs, supervisor)
├── frontend/                      # Zero-build web console (SEO landing page + 17 detail pages)
│   ├── components/ui/             # Reusable HostGuardModal component
│   ├── shared/                    # Single-source theme tokens (theme.{css,js}) & module shell
│   ├── dashboard/                 # Authenticated ops overview
│   ├── sign_in_page/              # Local sign-in & credential update UI
│   └── *_page/                    # Dedicated detail pages (ports, firewall, map, CVEs, AI, settings...)
├── log_watchers/                  # Live log tailing, allowlist-first filter & 100 MB FIFO reporter
├── open_ports/                    # Listening TCP/UDP sockets collector (30m)
├── firewall/                      # Cross-platform firewall profiles & inbound rules (30m)
├── network_map/                   # Passive interface, gateway & LAN neighbor discovery (15m)
├── peer_probe/                    # Opt-in private discovered LAN peer probe (quick / nmap)
├── software/                      # Running software & version inventory (30m)
├── services/                      # Installed OS services inventory (30m)
├── scheduled_tasks/               # Scheduled jobs & startup persistence (30m)
├── user_sessions/                 # Active logins, privileged users & hygiene flags (10m)
├── suspicious_processes/          # Flagged command-line threats + full process snapshot (5m)
├── system_resources/              # CPU, RAM, disk usage & anomaly flags (5m)
├── intel/                         # Local SQLite CVE DB (CISA KEV, EPSS, NVD 2.0 backfill/sync)
├── match_cve_with_software/       # Deterministic CVE ↔ running software matcher (2h)
├── match_cve_with_services/       # Deterministic CVE ↔ services matcher (2h)
├── gathering_information/         # Consolidated 12-source telemetry bundle (1h)
├── gathering_information_watcher/ # SHA-256 semantic-diff watcher & outbox (60s)
├── gathering_information_watcher_connector_to_ai/  # LLM client, CVE grounding & SMTP alerts
├── ai/                            # Provider config, .env loader & grounded system prompt
├── ai_tools/                      # 11 read-only JSON-schema tools for AI agents
├── ai_chat/                       # Multi-conversation SQLite infra chat (20-msg window)
├── rag_lab/                       # BM25 retriever, 3 built-in datasets, upload validator & judge
├── ai_telemetry/                  # W3C OpenTelemetry-compatible tracing & optional OTLP export
├── settings/                      # Runtime settings store & hostguard.webhook/v1 dispatcher
├── .env.example                   # Environment template
├── pyproject.toml                 # Zero-runtime-dependency package metadata
└── LICENSE                        # MIT License
```

---

## Roadmap

- [x] Zero-dependency cross-platform collectors (logs, ports, firewall, network map, software, services, tasks, sessions/hygiene, suspicious processes, resources)
- [x] Local SQLite CVE DB (`CISA KEV` + `FIRST EPSS` + `NIST NVD 2.0` 5k backfill & incremental daily sync) + transparency browser (`cve_intel_page/`)
- [x] Deterministic CVE matchers (software & services) with version-range verification
- [x] Unified orchestrator (`run_all.py`), semantic-diff watcher, grounded AI triage & SMTP alerting
- [x] Modular stdlib web console (light/dark tokens, reusable modal/pagination, auto-refresh filter preservation)
- [x] AI Tools Registry, multi-conversation Infra Chat, RAG Agent Lab & OpenTelemetry AI tracing
- [x] Settings & Webhooks (`hostguard.webhook/v1`, 14 selectable triggers)
- [x] Opt-in LAN Peer Probe (`peer_probe/` quick + optional `nmap`)
- [x] PM2 + Caddy self-hosting scripts (`ecosystem.config.cjs`, `scripts/deploy.sh`) & GitHub Actions CI (`.github/workflows/ci.yml`)
- [x] Automated stdlib test suite (`tests/`, covering security, auth, HTTP server, log tailing, filters, LAN guard, `nftables`, CVE matching, AI safety & supervisor)
- [x] HTTP security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`), login rate limiting (`429`), Origin CSRF check & auto `; Secure` cookie flag
- [x] Linux `nftables` JSON & text `hook input` rule parsing (`firewall/linux.py`)
- [x] Dead-thread supervision & hourly-capped restart (`SchedulerSupervisor` in `run_all.py`)
- [ ] Live Ubuntu/Debian VM end-to-end verification after first deploy
- [x] Custom log source paths (`HOSTGUARD_LOG_PATHS`)
- [ ] Windows Event Log reader

---

## Contributing & License

Issues and pull requests are welcome — especially Linux VM test reports, `nftables` parsing, and `pytest` coverage.

Licensed under the **MIT License** — see [LICENSE](LICENSE).
