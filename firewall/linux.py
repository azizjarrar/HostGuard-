"""Linux firewall collector auto-detecting ufw, nftables, and iptables (stdlib only)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

from firewall.models import FirewallProfile, FirewallRule, FirewallSnapshot

_UFW_DEFAULT_RE = re.compile(r"Default:\s*([a-z]+)\s*\(incoming\),\s*([a-z]+)\s*\(outgoing\)", re.I)
_UFW_RULE_RE = re.compile(
    r"^\[?\s*\d*\]?\s*([0-9,:a-zA-Z\-]+(?:\s+\(v6\))?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(?:IN\s+)?(.+)$",
    re.I,
)
_IPTABLES_POLICY_RE = re.compile(r"^-P\s+INPUT\s+([A-Z]+)", re.I)
_IPTABLES_OUTPUT_POLICY_RE = re.compile(r"^-P\s+OUTPUT\s+([A-Z]+)", re.I)
_IPTABLES_DPORT_RE = re.compile(r"--dports?\s+([0-9,:]+)")
_IPTABLES_PROTO_RE = re.compile(r"-p\s+([a-z0-9]+)")
_IPTABLES_SRC_RE = re.compile(r"-s\s+([0-9a-fA-F:./]+)")
_IPTABLES_TARGET_RE = re.compile(r"-j\s+(ACCEPT|DROP|REJECT)", re.I)


def _run_cmd(args: list[str], timeout: int = 10) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0 and hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo"):
            sudo_proc = subprocess.run(
                ["sudo", "-n", *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            if sudo_proc.returncode == 0:
                return sudo_proc.returncode, sudo_proc.stdout or "", sudo_proc.stderr or ""
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def _fetch_ufw() -> FirewallSnapshot | None:
    if not shutil.which("ufw"):
        return None
    rc, out, err = _run_cmd(["ufw", "status", "verbose"])
    if rc != 0:
        return FirewallSnapshot(
            os="linux",
            backend="ufw",
            any_enabled=False,
            profiles=[],
            inbound_rules=[],
            warnings=[err.strip() or "Could not query ufw status (run as root for full visibility)."],
        )

    enabled = "status: active" in out.lower()
    default_in = "unknown"
    default_out = "unknown"
    dm = _UFW_DEFAULT_RE.search(out)
    if dm:
        default_in = dm.group(1).lower()
        default_out = dm.group(2).lower()

    rules: list[FirewallRule] = []
    in_rules = False
    for raw in out.splitlines():
        line = raw.strip()
        if line.startswith("---"):
            in_rules = True
            continue
        if not in_rules or not line:
            continue
        m = _UFW_RULE_RE.match(line)
        if not m:
            continue
        target_spec, action_raw, src_raw = m.group(1).strip(), m.group(2).lower(), m.group(3).strip()
        action = "allow" if action_raw in ("allow", "limit") else ("block" if action_raw == "deny" else "reject")
        proto = "any"
        local_port = target_spec.replace("(v6)", "").strip()
        if "/" in local_port:
            local_port, proto = local_port.split("/", 1)
        rules.append(
            FirewallRule(
                name=f"ufw {action_raw.upper()} {target_spec}",
                action=action,
                direction="inbound",
                protocol=proto.lower(),
                local_port=local_port,
                remote_address="any" if "anywhere" in src_raw.lower() else src_raw,
                program="",
                profile="ufw",
                enabled=True,
            )
        )

    warnings = [] if enabled else ["ufw is installed but currently inactive."]
    return FirewallSnapshot(
        os="linux",
        backend="ufw",
        any_enabled=enabled,
        profiles=[FirewallProfile(name="ufw", enabled=enabled, default_inbound=default_in, default_outbound=default_out)],
        inbound_rules=rules,
        warnings=warnings,
    )


def _fetch_iptables() -> FirewallSnapshot | None:
    if not shutil.which("iptables"):
        return None
    rc, out, err = _run_cmd(["iptables", "-S"])
    if rc != 0:
        return FirewallSnapshot(
            os="linux",
            backend="iptables",
            any_enabled=False,
            profiles=[],
            inbound_rules=[],
            warnings=[err.strip() or "Could not read iptables rules (run as root for full visibility)."],
        )

    default_in = "unknown"
    default_out = "unknown"
    rules: list[FirewallRule] = []
    for raw in out.splitlines():
        line = raw.strip()
        pm = _IPTABLES_POLICY_RE.match(line)
        if pm:
            default_in = pm.group(1).lower()
            continue
        opm = _IPTABLES_OUTPUT_POLICY_RE.match(line)
        if opm:
            default_out = opm.group(1).lower()
            continue
        if not line.startswith("-A INPUT "):
            continue
        tm = _IPTABLES_TARGET_RE.search(line)
        if not tm:
            continue
        target = tm.group(1).lower()
        action = "allow" if target == "accept" else ("block" if target == "drop" else "reject")
        proto_m = _IPTABLES_PROTO_RE.search(line)
        port_m = _IPTABLES_DPORT_RE.search(line)
        src_m = _IPTABLES_SRC_RE.search(line)
        rules.append(
            FirewallRule(
                name=line[:80],
                action=action,
                direction="inbound",
                protocol=proto_m.group(1).lower() if proto_m else "any",
                local_port=port_m.group(1) if port_m else "any",
                remote_address=src_m.group(1) if src_m else "any",
                program="",
                profile="INPUT",
                enabled=True,
            )
        )

    enabled = default_in in ("drop", "reject") or bool(rules)
    warnings = [] if enabled else ["iptables INPUT policy is ACCEPT with no filtering rules."]
    return FirewallSnapshot(
        os="linux",
        backend="iptables",
        any_enabled=enabled,
        profiles=[FirewallProfile(name="iptables", enabled=enabled, default_inbound=default_in, default_outbound=default_out)],
        inbound_rules=rules,
        warnings=warnings,
    )


def _parse_nft_json_ruleset(raw_json: str) -> FirewallSnapshot | None:
    """Parse `nft -j list ruleset` JSON accurately (hook=input policy + individual inbound rules)."""
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError:
        return None
    entries = payload.get("nftables")
    if not isinstance(entries, list):
        return None

    input_chains: set[tuple[str, str, str]] = set()
    default_in = "unknown"
    default_out = "unknown"
    rules: list[FirewallRule] = []
    has_any_chain = False

    for entry in entries:
        chain = entry.get("chain") if isinstance(entry, dict) else None
        if not isinstance(chain, dict):
            continue
        has_any_chain = True
        hook = str(chain.get("hook") or "").lower()
        policy = str(chain.get("policy") or "").lower()
        key = (str(chain.get("family") or ""), str(chain.get("table") or ""), str(chain.get("name") or ""))
        if hook == "input":
            input_chains.add(key)
            if policy in ("drop", "accept", "reject"):
                default_in = policy
        elif hook == "output" and policy in ("drop", "accept", "reject"):
            default_out = policy

    for entry in entries:
        rule = entry.get("rule") if isinstance(entry, dict) else None
        if not isinstance(rule, dict):
            continue
        key = (str(rule.get("family") or ""), str(rule.get("table") or ""), str(rule.get("chain") or ""))
        if key not in input_chains:
            continue

        exprs = rule.get("expr") or []
        action = ""
        proto = "any"
        local_port = "any"
        remote_addr = "any"
        for ex in exprs:
            if not isinstance(ex, dict):
                continue
            if "accept" in ex:
                action = "allow"
            elif "drop" in ex:
                action = "block"
            elif "reject" in ex:
                action = "reject"
            match_expr = ex.get("match")
            if isinstance(match_expr, dict):
                left = match_expr.get("left") or {}
                right = match_expr.get("right")
                pl = left.get("payload") if isinstance(left, dict) else None
                if isinstance(pl, dict):
                    p_proto = str(pl.get("protocol") or "").lower()
                    p_field = str(pl.get("field") or "").lower()
                    if p_proto in ("tcp", "udp", "icmp", "icmpv6") and p_field == "dport":
                        proto = p_proto
                        if isinstance(right, int):
                            local_port = str(right)
                        elif isinstance(right, dict) and isinstance(right.get("set"), list):
                            local_port = ",".join(str(x) for x in right["set"][:12])
                        elif isinstance(right, dict) and isinstance(right.get("range"), list) and len(right["range"]) == 2:
                            local_port = f"{right['range'][0]}-{right['range'][1]}"
                    elif p_proto in ("ip", "ip6") and p_field == "saddr":
                        if isinstance(right, str):
                            remote_addr = right
                        elif isinstance(right, dict) and isinstance(right.get("prefix"), dict):
                            pf = right["prefix"]
                            remote_addr = f"{pf.get('addr', '')}/{pf.get('len', '')}"
        if not action:
            continue
        comment = str(rule.get("comment") or "").strip()
        name = comment or f"nft {action.upper()} {proto}/{local_port}"
        rules.append(
            FirewallRule(
                name=name[:100],
                action=action,
                direction="inbound",
                protocol=proto,
                local_port=local_port,
                remote_address=remote_addr,
                program="",
                profile=f"{key[0]}:{key[1]}:{key[2]}",
                enabled=True,
            )
        )

    enabled = default_in in ("drop", "reject") or bool(rules)
    warnings: list[str] = []
    if not has_any_chain:
        warnings.append("nftables is installed but has no active ruleset.")
    elif not input_chains:
        warnings.append("nftables ruleset found, but no chain with `hook input` detected.")
    elif not enabled:
        warnings.append("nftables input policy is ACCEPT with no filtering rules.")
    return FirewallSnapshot(
        os="linux",
        backend="nftables",
        any_enabled=enabled,
        profiles=[FirewallProfile(name="nftables", enabled=enabled, default_inbound=default_in, default_outbound=default_out)],
        inbound_rules=rules,
        warnings=warnings,
    )


def _parse_nft_text_ruleset(out: str) -> FirewallSnapshot:
    """Fallback text parser for `nft list ruleset` strictly scoped to `hook input` chains."""
    default_in = "unknown"
    default_out = "unknown"
    current_hook = ""
    rules: list[FirewallRule] = []
    brace_depth = 0
    chain_depth = -1

    for raw in out.splitlines():
        line = raw.strip()
        if "chain " in line and "{" in line:
            brace_depth += line.count("{") - line.count("}")
            chain_depth = brace_depth
            current_hook = ""
            continue
        if chain_depth > 0:
            if "hook input" in line.lower():
                current_hook = "input"
            elif "hook output" in line.lower():
                current_hook = "output"
            pm = re.search(r"policy\s+(drop|accept|reject)\b", line, re.I)
            if pm:
                if current_hook == "input":
                    default_in = pm.group(1).lower()
                elif current_hook == "output":
                    default_out = pm.group(1).lower()
            elif current_hook == "input" and re.search(r"\b(accept|drop|reject)\b", line, re.I):
                am = re.search(r"\b(accept|drop|reject)\b", line, re.I)
                raw_act = am.group(1).lower() if am else "accept"
                action = "allow" if raw_act == "accept" else ("block" if raw_act == "drop" else "reject")
                pr_m = re.search(r"\b(tcp|udp|icmpv6|icmp)\b(?:\s+dport\s+([0-9,\-{}\s]+))?", line, re.I)
                proto = pr_m.group(1).lower() if pr_m else "any"
                port = re.sub(r"[{}\s]", "", pr_m.group(2)) if pr_m and pr_m.group(2) else "any"
                src_m = re.search(r"ip6?\s+saddr\s+([0-9a-fA-F:./]+)", line, re.I)
                rules.append(
                    FirewallRule(
                        name=line[:80],
                        action=action,
                        direction="inbound",
                        protocol=proto,
                        local_port=port,
                        remote_address=src_m.group(1) if src_m else "any",
                        program="",
                        profile="nftables:input",
                        enabled=True,
                    )
                )
        brace_depth += line.count("{") - line.count("}")
        if chain_depth > 0 and brace_depth < chain_depth:
            chain_depth = -1
            current_hook = ""

    enabled = default_in in ("drop", "reject") or bool(rules)
    warnings = [] if enabled else ["nftables is installed but has no active input filtering rules."]
    return FirewallSnapshot(
        os="linux",
        backend="nftables",
        any_enabled=enabled,
        profiles=[FirewallProfile(name="nftables", enabled=enabled, default_inbound=default_in, default_outbound=default_out)],
        inbound_rules=rules,
        warnings=warnings,
    )


def _fetch_nftables() -> FirewallSnapshot | None:
    if not shutil.which("nft"):
        return None
    rc, out, _err = _run_cmd(["nft", "-j", "list", "ruleset"])
    if rc == 0 and out.strip():
        parsed = _parse_nft_json_ruleset(out)
        if parsed is not None:
            return parsed
    rc2, out2, _err2 = _run_cmd(["nft", "list", "ruleset"])
    if rc2 != 0:
        return None
    return _parse_nft_text_ruleset(out2)


def fetch_firewall_linux() -> FirewallSnapshot:
    """Auto-detect Linux firewall backend (ufw -> iptables -> nftables) and return normalized snapshot."""
    for collector in (_fetch_ufw, _fetch_iptables, _fetch_nftables):
        snap = collector()
        if snap is not None:
            return snap
    return FirewallSnapshot(
        os="linux",
        backend="none",
        any_enabled=False,
        profiles=[],
        inbound_rules=[],
        warnings=["No supported Linux firewall CLI found (ufw, iptables, or nft)."],
    )
