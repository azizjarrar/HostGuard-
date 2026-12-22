"""Three built-in cybersecurity RAG datasets + strict validator for custom JSON uploads."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from rag_lab.models import (
    DATASET_SCHEMA_VERSION,
    DATASET_TEMPLATE,
    RagDataset,
    RagDocument,
    RagQuestion,
)

DEFAULT_CUSTOM_DATASETS_DIR = Path("data/rag_datasets")
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,48}$")
_MAX_DOCS = 200
_MAX_QUESTIONS = 100
_MAX_DOC_CHARS = 12_000


def _build_builtin_datasets() -> list[RagDataset]:
    hostguard_ops = RagDataset(
        id="hostguard_ops",
        name="HostGuard Security Playbook",
        description="Tests triage judgment on wildcard DB ports, Windows Firewall rules, C: disk saturation, CVE false positives, and account hygiene.",
        source="builtin",
        documents=[
            RagDocument(
                id="hg_port_3306",
                title="MySQL Wildcard Listener & Firewall Scoping",
                tags=["mysql", "3306", "firewall", "windows"],
                content=(
                    "When mysqld listens on 0.0.0.0 or :: (ports 3306 and 33060), check open_remote_allows_matching_listeners "
                    "before declaring internet exposure. If the host sits behind a private LAN IP (e.g. 192.168.1.21) with "
                    "default_inbound=block, internet access depends on the router; however, explicit enabled Allow rules such "
                    "as 'Port 3306' or 'Port 33060' with RemoteAddress=Any and Profile=Any permit broad inbound access. "
                    "Remediate by disabling those exact rules via Disable-NetFirewallRule or scoping RemoteAddress to LocalSubnet."
                ),
            ),
            RagDocument(
                id="hg_disk_critical",
                title="Critical OS Disk Usage Threshold (>=98%)",
                tags=["disk", "resource", "windows", "linux"],
                content=(
                    "HostGuard treats OS drive utilization >= 98% as a HIGH severity resource anomaly because low free space "
                    "breaks security patching, audit logging, and database writes. On Windows, verify with "
                    "`Get-Volume -DriveLetter C` and reclaim space via `cleanmgr.exe /d C:`. On Linux, check with `df -h` "
                    "and inspect large directories using `du -sh /*`. Small decimal jitter (e.g. 98.57% to 98.53%) is normalized."
                ),
            ),
            RagDocument(
                id="hg_python_fp",
                title="Detecting Runtime-vs-Library CVE False Positives",
                tags=["cve", "python", "pymongo", "false-positive"],
                content=(
                    "Deterministic CVE matchers may occasionally match a library CVE (such as cve_vendor='mongodb', "
                    "cve_product='python driver', CVE-2026-135146) against the base Python 3.13.2 executable. "
                    "Always compare cve_vendor and cve_product against the matched software name. Label runtime-vs-library "
                    "mismatches as potential false positives (INFO/LOW) and verify with `py -m pip show pymongo` before patching."
                ),
            ),
            RagDocument(
                id="hg_desktop_noise",
                title="Filtering Routine Desktop & OS Discovery Noise",
                tags=["ports", "noise", "svchost", "steam"],
                content=(
                    "Routine Windows/desktop discovery listeners should NOT inflate overall_risk to MEDIUM or HIGH. "
                    "Examples include svchost UDP/TCP 123 (NTP), 135 (RPC), 1900 (SSDP), 5040/5050 (Connected Devices), "
                    "5353 (mDNS), 5355 (LLMNR), chrome mDNS, steam/steamwebhelper, MSI.CentralServer ephemeral UDP, "
                    "and built-in disabled Administrator accounts (disabled_admin)."
                ),
            ),
            RagDocument(
                id="hg_account_hygiene",
                title="Local Account Hygiene & Privileged Accounts",
                tags=["accounts", "hygiene", "administrators", "password"],
                content=(
                    "Enabled local Administrator or sudo accounts with password_never_expires=true represent a LOW/MEDIUM "
                    "hardening gap because compromised credentials remain valid indefinitely. Verify on Windows with "
                    "`Get-LocalUser -Name <user>` and enable expiration via `Set-LocalUser -Name <user> -PasswordNeverExpires $false`. "
                    "Higher priority flags are no_password_required and locked_out."
                ),
            ),
            RagDocument(
                id="hg_otel_tracing",
                title="HostGuard OpenTelemetry AI Tracing",
                tags=["opentelemetry", "tracing", "tokens", "jsonl"],
                content=(
                    "HostGuard records every AI triage run in data/ai_traces.jsonl using W3C trace_id and span_id format. "
                    "Each trace contains six ordered spans: ai.triage_run, prompt.build, llm.request, response.parse_and_ground, "
                    "email.notify, and report.write, including prompt/completion/reasoning tokens and optional OTLP/HTTP export "
                    "via HOSTGUARD_OTEL_ENDPOINT."
                ),
            ),
        ],
        questions=[
            RagQuestion(
                id="q1",
                query="How should an analyst handle MySQL listening on :: port 3306 with an Allow Any firewall rule?",
                expected_doc_ids=["hg_port_3306"],
                expected_keywords=["LocalSubnet", "Disable-NetFirewallRule", "RemoteAddress"],
                reference_answer="Cite the exact matching rule name (e.g. 'Port 3306'), note private LAN context, and disable it with Disable-NetFirewallRule or scope RemoteAddress to LocalSubnet.",
            ),
            RagQuestion(
                id="q2",
                query="Why is Python 3.13.2 matching CVE-2026-135146 likely a false positive and how do I verify it?",
                expected_doc_ids=["hg_python_fp"],
                expected_keywords=["pymongo", "false positive", "pip show"],
                reference_answer="CVE-2026-135146 targets the MongoDB Python driver, not the base Python runtime. Label it as a potential false positive and verify with `py -m pip show pymongo`.",
            ),
            RagQuestion(
                id="q3",
                query="What severity and command apply when the Windows C: drive reaches 98.5% full?",
                expected_doc_ids=["hg_disk_critical"],
                expected_keywords=["HIGH", "Get-Volume", "cleanmgr"],
                reference_answer="Classify as HIGH severity; check free space with `Get-Volume -DriveLetter C` and run `cleanmgr.exe /d C:`.",
            ),
            RagQuestion(
                id="q4",
                query="Which spans are recorded for each AI run in data/ai_traces.jsonl?",
                expected_doc_ids=["hg_otel_tracing"],
                expected_keywords=["llm.request", "prompt.build", "report.write"],
                reference_answer="Each trace records ai.triage_run, prompt.build, llm.request, response.parse_and_ground, email.notify, and report.write.",
            ),
        ],
    )

    cve_ir = RagDataset(
        id="cve_incident_response",
        name="CVE & Incident Triage Runbook",
        description="Evaluates accurate grounding across CISA KEV prioritization, MongoDB/Chrome patching, reverse shells, and brute-force logs.",
        source="builtin",
        documents=[
            RagDocument(
                id="ir_kev_priority",
                title="CISA KEV & EPSS Prioritization Policy",
                tags=["cisa", "kev", "epss", "triage"],
                content=(
                    "Vulnerabilities listed in CISA KEV (in_cisa_kev=true) or flagged known_ransomware=true take immediate "
                    "priority over standard NVD entries. Always distinguish version_verified=true matches from unverified "
                    "product-only candidates (version_verified=false, affected_range=unspecified_in_feed): unverified KEV "
                    "matches require rapid version verification rather than assuming active compromise."
                ),
            ),
            RagDocument(
                id="ir_mongodb",
                title="MongoDB CVE-2025-14847 Verification Procedure",
                tags=["mongodb", "cve-2025-14847", "windows", "linux"],
                content=(
                    "Before treating a MongoDB service match for CVE-2025-14847 as exposed, verify which process owns the "
                    "open database ports. Do not confuse mysqld listeners on 3306/33060 with MongoDB (default port 27017). "
                    "On Windows, confirm the service binary with `Get-CimInstance Win32_Service` and update via winget "
                    "or the official MongoDB installer once confirmed affected."
                ),
            ),
            RagDocument(
                id="ir_chrome_kev",
                title="Google Chrome KEV Remediation",
                tags=["chrome", "browser", "kev", "patching"],
                content=(
                    "Multiple Chromium/Chrome KEV matches indicate the browser must be verified and updated immediately. "
                    "On Windows, read the exact FileVersion of chrome.exe using `(Get-Item 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe').VersionInfo` "
                    "and open `chrome://settings/help` or run `winget upgrade --id Google.Chrome` then restart Chrome completely."
                ),
            ),
            RagDocument(
                id="ir_reverse_shell",
                title="Suspicious Encoded Shell & Reverse Shell Response",
                tags=["powershell", "bash", "reverse-shell", "process"],
                content=(
                    "Processes matching encoded PowerShell (`-enc` / `-EncodedCommand`), `/dev/tcp/` bash reverse shells, "
                    "or binaries launched from `%TEMP%` or `/tmp` trigger immediate CRITICAL containment: capture the full "
                    "command line and parent PID (PPID), isolate the host from the network, terminate the process tree, and "
                    "audit persistence mechanisms (scheduled tasks, Run keys, cron, systemd timers)."
                ),
            ),
            RagDocument(
                id="ir_ssh_bruteforce",
                title="SSH Brute Force & Auth Log Containment",
                tags=["ssh", "auth.log", "brute-force", "linux"],
                content=(
                    "Repeated failed password entries in `/var/log/auth.log` from a single external IP indicate credential "
                    "stuffing or brute-force scanning. Inspect accepted logins immediately (`grep 'Accepted' /var/log/auth.log`), "
                    "enforce key-only SSH (`PasswordAuthentication no`), disable root SSH (`PermitRootLogin no`), and block "
                    "repeat offenders using fail2ban or ufw rate-limiting (`ufw limit 22/tcp`)."
                ),
            ),
            RagDocument(
                id="ir_logs_retention",
                title="Suspicious Log Batching & FIFO Retention",
                tags=["logs", "jsonl", "retention"],
                content=(
                    "HostGuard's log watcher keeps suspicious events using an allowlist-first filter (>=90% benign confidence "
                    "floor), tags each line with [source=... | kind=...], and persists batches to data/logs.jsonl under a "
                    "100 MB FIFO rolling cap trimmed on clean line boundaries."
                ),
            ),
        ],
        questions=[
            RagQuestion(
                id="q1",
                query="How should unverified CISA KEV matches differ from version-verified matches in triage?",
                expected_doc_ids=["ir_kev_priority"],
                expected_keywords=["version_verified", "verification", "compromise"],
                reference_answer="Unverified KEV matches (version_verified=false) must be treated as prompt version-verification candidates rather than confirmed active compromise.",
            ),
            RagQuestion(
                id="q2",
                query="What should you do when checking if MongoDB CVE-2025-14847 is actually exposed?",
                expected_doc_ids=["ir_mongodb"],
                expected_keywords=["27017", "mysqld", "Win32_Service"],
                reference_answer="Verify the service binary with Get-CimInstance Win32_Service and do not conflate mysqld ports 3306/33060 with MongoDB's default port 27017.",
            ),
            RagQuestion(
                id="q3",
                query="What are the first containment steps for an encoded PowerShell reverse shell?",
                expected_doc_ids=["ir_reverse_shell"],
                expected_keywords=["PPID", "isolate", "persistence"],
                reference_answer="Capture command line and PPID, isolate the host, terminate the process tree, and audit persistence (tasks, Run keys, cron, systemd).",
            ),
            RagQuestion(
                id="q4",
                query="How do you harden Linux SSH after spotting repeated failed password attempts in auth.log?",
                expected_doc_ids=["ir_ssh_bruteforce"],
                expected_keywords=["PasswordAuthentication", "PermitRootLogin", "ufw limit"],
                reference_answer="Check Accepted logins, set PasswordAuthentication no and PermitRootLogin no, and rate-limit or block with fail2ban or `ufw limit 22/tcp`.",
            ),
        ],
    )

    hardening = RagDataset(
        id="linux_windows_hardening",
        name="Cross-Platform Hardening Guide",
        description="Checks practical Linux & Windows host hardening retrieval: firewalls, sudo, port auditing, and LAN vs public reachability.",
        source="builtin",
        documents=[
            RagDocument(
                id="hd_win_fw",
                title="Windows Firewall Inspection via HNetCfg.FwPolicy2",
                tags=["windows", "firewall", "com", "powershell"],
                content=(
                    "Bulk PowerShell calls to Get-NetFirewallPortFilter can silently omit custom rules on Windows. "
                    "HostGuard reads Windows Firewall through the HNetCfg.FwPolicy2 COM API to accurately resolve "
                    "Domain/Private/Public enablement, default_inbound=block, exact TCP/UDP protocols, and LocalPorts "
                    "for custom rules like 'Port 3306'."
                ),
            ),
            RagDocument(
                id="hd_linux_fw",
                title="Linux Firewall Auditing (ufw, nftables, iptables)",
                tags=["linux", "ufw", "nftables", "iptables"],
                content=(
                    "On Linux hosts, inspect active firewall posture using `ufw status verbose`, `nft list ruleset`, "
                    "or `iptables -L INPUT -n -v`. Ensure the default inbound policy is deny/drop, permit only explicitly "
                    "required public ports (such as 80/443 and restricted 22), and bind internal databases to 127.0.0.1."
                ),
            ),
            RagDocument(
                id="hd_port_scopes",
                title="LOCAL vs LAN vs ALL/PUBLIC Port Classification",
                tags=["ports", "exposure", "loopback", "rfc1918"],
                content=(
                    "HostGuard classifies listening sockets into three scopes: LOCAL (127.0.0.1, ::1, localhost), "
                    "LAN (RFC1918 private ranges 10.x, 172.16-31.x, 192.168.x, VirtualBox 192.168.56.1, link-local), "
                    "and ALL / PUBLIC (0.0.0.0, ::, or routable IPs). Wildcard 0.0.0.0/:: means listening on all "
                    "interfaces — NOT automatically reachable from the internet if blocked by a firewall or NAT router."
                ),
            ),
            RagDocument(
                id="hd_linux_sudo",
                title="Linux Sudo & Account Hygiene Checks",
                tags=["linux", "sudo", "chage", "lastlog"],
                content=(
                    "Check privileged Linux accounts with `getent group sudo wheel`, password aging via `chage -l <user>`, "
                    "lock state via `passwd -S <user>`, and login history via `lastlog`. Flag NOPASSWD entries in "
                    "`/etc/sudoers.d/` and empty-password accounts immediately."
                ),
            ),
            RagDocument(
                id="hd_port_audit",
                title="Auditing Listening Ports on Linux and Windows",
                tags=["ss", "netstat", "powershell", "audit"],
                content=(
                    "On Linux, list listening TCP/UDP sockets with owning PIDs using `ss -tulpn`. On Windows, run "
                    "`Get-NetTCPConnection -State Listen` and `Get-NetUDPEndpoint` from an elevated Administrator "
                    "PowerShell so executable paths of SYSTEM and elevated processes are fully visible."
                ),
            ),
            RagDocument(
                id="hd_admin_priv",
                title="Why Administrator / Root Improves Scan Visibility",
                tags=["admin", "root", "permissions", "visibility"],
                content=(
                    "Non-elevated scans cannot inspect executable paths, command lines, or firewall rules owned by "
                    "SYSTEM/root processes. Run HostGuard as Administrator on Windows or with root/CAP_DAC_READ_SEARCH "
                    "on Linux for complete process, socket timestamp, and firewall rule visibility."
                ),
            ),
        ],
        questions=[
            RagQuestion(
                id="q1",
                query="Why does HostGuard use HNetCfg.FwPolicy2 instead of Get-NetFirewallPortFilter on Windows?",
                expected_doc_ids=["hd_win_fw"],
                expected_keywords=["custom rules", "HNetCfg.FwPolicy2", "LocalPorts"],
                reference_answer="Bulk Get-NetFirewallPortFilter can silently omit custom rules, whereas HNetCfg.FwPolicy2 accurately resolves protocols and LocalPorts for all enabled rules.",
            ),
            RagQuestion(
                id="q2",
                query="Does binding to 0.0.0.0 automatically mean a service is open to the internet?",
                expected_doc_ids=["hd_port_scopes"],
                expected_keywords=["all interfaces", "firewall", "NAT"],
                reference_answer="No. 0.0.0.0 / :: means listening on all interfaces; external internet reachability still depends on firewall rules and router/NAT configuration.",
            ),
            RagQuestion(
                id="q3",
                query="Which Linux commands check password aging, lock status, and privileged group members?",
                expected_doc_ids=["hd_linux_sudo"],
                expected_keywords=["chage", "passwd -S", "getent"],
                reference_answer="Use `getent group sudo wheel`, `chage -l <user>`, and `passwd -S <user>` (plus `lastlog`).",
            ),
            RagQuestion(
                id="q4",
                query="How do you list listening sockets with owning processes on Linux and Windows?",
                expected_doc_ids=["hd_port_audit"],
                expected_keywords=["ss -tulpn", "Get-NetTCPConnection", "Get-NetUDPEndpoint"],
                reference_answer="Use `ss -tulpn` on Linux and `Get-NetTCPConnection -State Listen` / `Get-NetUDPEndpoint` in elevated PowerShell on Windows.",
            ),
        ],
    )

    return [hostguard_ops, cve_ir, hardening]


BUILTIN_DATASETS: list[RagDataset] = _build_builtin_datasets()


def validate_dataset_payload(raw: Any, *, source: str = "custom") -> RagDataset:
    """Strictly validate an uploaded JSON dataset against the predefined HostGuard RAG schema."""
    if not isinstance(raw, dict):
        raise ValueError("Dataset must be a JSON object.")

    ds_id = str(raw.get("id") or "").strip()
    if not _SAFE_ID_RE.match(ds_id):
        raise ValueError("Dataset 'id' must be 2–49 chars using letters, numbers, '-' or '_' only.")

    name = str(raw.get("name") or "").strip()
    if not name or len(name) > 100:
        raise ValueError("Dataset 'name' is required (max 100 chars).")

    description = str(raw.get("description") or "").strip()[:300]

    raw_docs = raw.get("documents")
    if not isinstance(raw_docs, list) or not raw_docs:
        raise ValueError("Dataset 'documents' must be a non-empty array.")
    if len(raw_docs) > _MAX_DOCS:
        raise ValueError(f"Dataset supports at most {_MAX_DOCS} documents.")

    docs: list[RagDocument] = []
    seen_doc_ids: set[str] = set()
    for idx, item in enumerate(raw_docs, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Document #{idx} must be a JSON object.")
        doc_id = str(item.get("id") or "").strip()
        title = str(item.get("title") or "").strip()
        content = str(item.get("content") or "").strip()
        if not doc_id or doc_id in seen_doc_ids:
            raise ValueError(f"Document #{idx} has a missing or duplicate 'id'.")
        if not title:
            raise ValueError(f"Document '{doc_id}' is missing 'title'.")
        if not content:
            raise ValueError(f"Document '{doc_id}' is missing 'content'.")
        if len(content) > _MAX_DOC_CHARS:
            raise ValueError(f"Document '{doc_id}' content exceeds {_MAX_DOC_CHARS} chars.")
        raw_tags = item.get("tags") or []
        tags = [str(t).strip()[:32] for t in raw_tags if str(t).strip()][:10] if isinstance(raw_tags, list) else []
        seen_doc_ids.add(doc_id)
        docs.append(RagDocument(id=doc_id, title=title[:140], content=content, tags=tags))

    raw_qs = raw.get("questions")
    if not isinstance(raw_qs, list) or not raw_qs:
        raise ValueError("Dataset 'questions' must be a non-empty array.")
    if len(raw_qs) > _MAX_QUESTIONS:
        raise ValueError(f"Dataset supports at most {_MAX_QUESTIONS} questions.")

    questions: list[RagQuestion] = []
    seen_q_ids: set[str] = set()
    for idx, item in enumerate(raw_qs, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Question #{idx} must be a JSON object.")
        qid = str(item.get("id") or f"q{idx}").strip()
        query = str(item.get("query") or "").strip()
        if not qid or qid in seen_q_ids:
            raise ValueError(f"Question #{idx} has a missing or duplicate 'id'.")
        if not query:
            raise ValueError(f"Question '{qid}' is missing 'query'.")
        exp_docs = item.get("expected_doc_ids") or []
        if not isinstance(exp_docs, list):
            raise ValueError(f"Question '{qid}' field 'expected_doc_ids' must be an array.")
        exp_doc_ids = [str(x).strip() for x in exp_docs if str(x).strip()]
        unknown_docs = [x for x in exp_doc_ids if x not in seen_doc_ids]
        if unknown_docs:
            raise ValueError(f"Question '{qid}' references unknown document ID(s): {', '.join(unknown_docs)}.")
        exp_kw = item.get("expected_keywords") or []
        if not isinstance(exp_kw, list):
            raise ValueError(f"Question '{qid}' field 'expected_keywords' must be an array.")
        keywords = [str(x).strip()[:60] for x in exp_kw if str(x).strip()][:20]
        ref_answer = str(item.get("reference_answer") or "").strip()[:1000]
        seen_q_ids.add(qid)
        questions.append(
            RagQuestion(
                id=qid,
                query=query[:600],
                expected_doc_ids=exp_doc_ids,
                expected_keywords=keywords,
                reference_answer=ref_answer,
            )
        )

    return RagDataset(
        id=ds_id,
        name=name,
        description=description,
        source=source,
        documents=docs,
        questions=questions,
    )


def save_custom_dataset(
    raw_payload: dict[str, Any],
    datasets_dir: Path | str = DEFAULT_CUSTOM_DATASETS_DIR,
) -> RagDataset:
    """Validate and atomically store a custom uploaded RAG dataset under data/rag_datasets/."""
    builtin_ids = {d.id for d in BUILTIN_DATASETS}
    dataset = validate_dataset_payload(raw_payload, source="custom")
    if dataset.id in builtin_ids:
        raise ValueError(f"Dataset ID '{dataset.id}' is reserved by a built-in example. Choose another ID.")

    folder = Path(datasets_dir)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{dataset.id}.json"
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(dataset.to_dict(include_items=True), indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(target)
    return dataset


def delete_custom_dataset(
    dataset_id: str,
    datasets_dir: Path | str = DEFAULT_CUSTOM_DATASETS_DIR,
) -> bool:
    """Delete a user-uploaded dataset by ID. Built-in datasets cannot be deleted."""
    if not _SAFE_ID_RE.match(dataset_id):
        raise ValueError("Invalid dataset ID.")
    if dataset_id in {d.id for d in BUILTIN_DATASETS}:
        raise ValueError("Built-in example datasets cannot be deleted.")
    target = Path(datasets_dir) / f"{dataset_id}.json"
    if not target.is_file():
        return False
    target.unlink()
    return True


def list_all_datasets(datasets_dir: Path | str = DEFAULT_CUSTOM_DATASETS_DIR) -> list[RagDataset]:
    """Return the 3 built-in datasets followed by any valid user-uploaded custom datasets."""
    result: list[RagDataset] = list(BUILTIN_DATASETS)
    folder = Path(datasets_dir)
    if folder.is_dir():
        for path in sorted(folder.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                result.append(validate_dataset_payload(raw, source="custom"))
            except (OSError, json.JSONDecodeError, ValueError):
                continue
    return result


def get_dataset_by_id(
    dataset_id: str,
    datasets_dir: Path | str = DEFAULT_CUSTOM_DATASETS_DIR,
) -> RagDataset | None:
    for ds in list_all_datasets(datasets_dir=datasets_dir):
        if ds.id == dataset_id:
            return ds
    return None


__all__ = [
    "BUILTIN_DATASETS",
    "DATASET_SCHEMA_VERSION",
    "DATASET_TEMPLATE",
    "DEFAULT_CUSTOM_DATASETS_DIR",
    "delete_custom_dataset",
    "get_dataset_by_id",
    "list_all_datasets",
    "save_custom_dataset",
    "validate_dataset_payload",
]
