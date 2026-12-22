"""Connector bridging gathering_information_watcher -> ai/ -> data/ai_security_report.json + SMTP email."""

from __future__ import annotations

import argparse
import json
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai.config import AIConfig, apply_dotenv, load_ai_config
from ai.prompts import build_conversation
from ai_telemetry import DEFAULT_TRACES_PATH, TraceSession
from gathering_information_watcher.state import (
    DEFAULT_NEW_PATH,
    DEFAULT_SENT_PATH,
    DEFAULT_SOURCE_PATH,
    WatcherStatePaths,
)
from gathering_information_watcher.watcher import GatheringInformationWatcher
from gathering_information_watcher_connector_to_ai.client import (
    AIConnectorError,
    send_conversation_with_metadata,
)
from gathering_information_watcher_connector_to_ai.emailer import (
    EmailConfig,
    load_email_config,
    send_triage_email,
)
from gathering_information_watcher_connector_to_ai.reporter import (
    DEFAULT_AI_REPORT_PATH,
    report_ai_triage,
)
from settings.webhook import send_webhook_event

DEFAULT_CONNECTOR_POLL_SECONDS = 60.0
_RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_VALID_RISKS = set(_RISK_ORDER)
_VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    cleaned = _CODE_FENCE_RE.sub("", (raw_text or "").strip())
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        parsed = json.loads(cleaned[start : end + 1])
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("AI response did not contain a valid JSON object.")


def _harvest_known_cves(delta_payload: dict[str, Any]) -> set[str]:
    serialized = json.dumps(delta_payload, ensure_ascii=False)
    return {m.upper() for m in _CVE_RE.findall(serialized)}


def _minimum_risk(delta_payload: dict[str, Any]) -> str:
    """Lowest rating the deterministic evidence allows, so injected text cannot talk the AI down to LOW."""

    def _rows(section: str, key: str) -> list[dict[str, Any]]:
        data = delta_payload.get(section)
        # Full snapshots list rows under `key`; change-only payloads list them under "added"
        rows = (data.get(key) or data.get("added")) if isinstance(data, dict) else None
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    if any(str(p.get("severity", "")).upper() in ("HIGH", "CRITICAL") for p in _rows("suspicious_processes", "processes")):
        return "HIGH"
    matches = _rows("cve_software_matches", "matches") + _rows("cve_service_matches", "matches")
    if any(m.get("in_cisa_kev") and m.get("version_verified") for m in matches):
        return "HIGH"
    return "LOW"


def _validate_and_ground_response(
    raw_json: dict[str, Any],
    ai_config: AIConfig,
    delta_payload: dict[str, Any],
) -> dict[str, Any]:
    """Validate structure and strip any CVE ID not present in the sent delta payload."""
    known_cves = _harvest_known_cves(delta_payload)
    overall_risk = str(raw_json.get("overall_risk", "LOW")).upper()
    if overall_risk not in _VALID_RISKS:
        overall_risk = "MEDIUM"
    minimum_risk = _minimum_risk(delta_payload)
    if _RISK_ORDER[overall_risk] < _RISK_ORDER[minimum_risk]:
        overall_risk = minimum_risk

    findings: list[dict[str, Any]] = []
    removed_cves: list[str] = []

    raw_findings = raw_json.get("findings")
    if isinstance(raw_findings, list):
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity", "INFO")).upper()
            if sev not in _VALID_SEVERITIES:
                sev = "INFO"

            verified_cves: list[str] = []
            for cve in item.get("related_cves") or []:
                norm = str(cve).strip().upper()
                if not norm:
                    continue
                if norm in known_cves:
                    verified_cves.append(norm)
                elif norm not in removed_cves:
                    removed_cves.append(norm)

            ev = item.get("evidence") or []
            rem = item.get("remediation") or []
            findings.append(
                {
                    "title": str(item.get("title", "Security Finding")).strip(),
                    "severity": sev,
                    "category": str(item.get("category", "general")).strip().lower(),
                    "evidence": [str(e) for e in ev] if isinstance(ev, list) else [str(ev)],
                    "related_cves": verified_cves,
                    "explanation": str(item.get("explanation", "")).strip(),
                    "remediation": [str(r) for r in rem] if isinstance(rem, list) else [str(rem)],
                }
            )

    raw_actions = raw_json.get("immediate_actions") or []
    actions = [str(a).strip() for a in raw_actions if str(a).strip()] if isinstance(raw_actions, list) else []

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "provider": ai_config.provider,
        "model": ai_config.model,
        "overall_risk": overall_risk,
        "executive_summary": str(raw_json.get("executive_summary", "")).strip(),
        "findings": findings,
        "immediate_actions": actions,
        "sections_analyzed": sorted(delta_payload.keys()),
        "unverified_cves_removed": removed_cves,
    }


def _build_host_context(source_path: Path | str) -> dict[str, Any] | None:
    """Build compact static host context so delta triage always knows OS, firewall, and LAN posture."""
    path = Path(source_path)
    if not path.is_file():
        return None
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(bundle, dict):
        return None

    context: dict[str, Any] = {}
    if bundle.get("host_os"):
        context["host_os"] = bundle["host_os"]

    fw = bundle.get("firewall")
    if isinstance(fw, dict):
        context["firewall_summary"] = {
            "backend": fw.get("backend"),
            "any_enabled": fw.get("any_enabled"),
            "disabled_profiles": fw.get("disabled_profiles", []),
            "profiles": fw.get("profiles", []),
            "total_inbound_rules": fw.get("total_inbound_rules", 0),
            "total_inbound_allow_rules": fw.get("total_inbound_allow_rules", 0),
            "total_open_remote_allow_rules": fw.get("total_open_remote_allow_rules", 0),
        }

    net = bundle.get("network_map")
    if isinstance(net, dict):
        context["network_summary"] = {
            "hostname": net.get("hostname"),
            "primary_ip": net.get("primary_ip"),
            "primary_interface": net.get("primary_interface"),
            "default_gateway": net.get("default_gateway"),
            "total_unicast_peers": net.get("total_unicast_peers", 0),
            "active_interfaces": net.get("active_interfaces", []),
        }

    res = bundle.get("system_resources")
    if isinstance(res, dict) and res.get("anomalies"):
        context["resource_anomalies"] = res.get("anomalies", [])

    return context or None


def _attach_host_context(
    delta_payload: dict[str, Any],
    source_path: Path | str,
) -> dict[str, Any]:
    """Attach compact host context to delta payloads without mutating watcher state."""
    if "firewall" in delta_payload and "network_map" in delta_payload and "host_os" in delta_payload:
        return delta_payload
    ctx = _build_host_context(source_path)
    if not ctx:
        return delta_payload
    enriched = dict(delta_payload)
    enriched["host_context"] = ctx
    return enriched


def analyze_delta_and_notify(
    delta_payload: dict[str, Any],
    ai_config: AIConfig,
    email_config: EmailConfig,
    report_path: Path | str = DEFAULT_AI_REPORT_PATH,
    min_email_risk: str = "MEDIUM",
    is_full_report: bool = False,
    traces_path: Path | str = DEFAULT_TRACES_PATH,
) -> dict[str, Any]:
    """Send one stateless payload to the AI, record an OTel-compatible trace, save report, and email."""
    mode = "full_snapshot" if is_full_report else "delta"
    sections = sorted(delta_payload.keys())
    tracer = TraceSession(
        operation_name="ai.triage_run",
        service_name="hostguard-ai",
        traces_path=traces_path,
    )
    tracer.set_attribute("gen_ai.system", ai_config.provider)
    tracer.set_attribute("gen_ai.request.model", ai_config.model)
    tracer.set_attribute("hostguard.report_mode", mode)
    tracer.set_attribute("hostguard.sections_count", len(sections))
    tracer.set_attribute("hostguard.sections_analyzed", sections)
    tracer.set_attribute("hostguard.min_email_risk", min_email_risk)
    tracer.set_summary(
        provider=ai_config.provider,
        model=ai_config.model,
        report_mode=mode,
        sections_analyzed=sections,
        report_path=str(report_path),
    )

    caught_error: BaseException | None = None
    try:
        instruction = (
            "Analyze this COMPLETE HostGuard host telemetry snapshot across all available modules "
            "and return the grounded JSON security triage report:"
            if is_full_report
            else "Analyze ONLY the following newly detected HostGuard host telemetry changes "
            "(using `host_context` for OS, firewall, and network posture) and return the grounded JSON security triage report:"
        )

        with tracer.span("prompt.build", attributes={"hostguard.report_mode": mode}) as sp_prompt:
            messages = build_conversation(data=delta_payload, custom_instruction=instruction)
            system_chars = len(messages[0].get("content", "")) if messages else 0
            user_chars = len(messages[1].get("content", "")) if len(messages) > 1 else 0
            payload_bytes = sum(len(m.get("content", "").encode("utf-8")) for m in messages)
            sp_prompt.set_attribute("hostguard.prompt.system_chars", system_chars)
            sp_prompt.set_attribute("hostguard.prompt.user_chars", user_chars)
            sp_prompt.set_attribute("hostguard.payload_bytes", payload_bytes)
            sp_prompt.set_attribute("hostguard.sections_count", len(sections))
            sp_prompt.add_event("conversation_built", {"message_count": len(messages)})
            tracer.set_summary(payload_bytes=payload_bytes)

        with tracer.span(
            "llm.request",
            kind="CLIENT",
            attributes={
                "gen_ai.system": ai_config.provider,
                "gen_ai.request.model": ai_config.model,
                "gen_ai.operation.name": "chat",
            },
        ) as sp_llm:
            llm_result = send_conversation_with_metadata(ai_config, messages)
            raw_reply = llm_result.content
            sp_llm.set_attribute("gen_ai.response.model", llm_result.model)
            sp_llm.set_attribute("gen_ai.response.id", llm_result.response_id)
            sp_llm.set_attribute("gen_ai.response.finish_reasons", [llm_result.finish_reason] if llm_result.finish_reason else None)
            sp_llm.set_attribute("http.response.status_code", llm_result.http_status)
            sp_llm.set_attribute("gen_ai.usage.input_tokens", llm_result.input_tokens)
            sp_llm.set_attribute("gen_ai.usage.output_tokens", llm_result.output_tokens)
            sp_llm.set_attribute("gen_ai.usage.total_tokens", llm_result.total_tokens)
            sp_llm.set_attribute("gen_ai.usage.reasoning_tokens", llm_result.reasoning_tokens)
            sp_llm.set_attribute("hostguard.response_chars", len(raw_reply))
            sp_llm.add_event("llm_response_received", {"finish_reason": llm_result.finish_reason or "unknown"})
            tracer.set_summary(
                model=llm_result.model,
                input_tokens=llm_result.input_tokens,
                output_tokens=llm_result.output_tokens,
                total_tokens=llm_result.total_tokens,
                reasoning_tokens=llm_result.reasoning_tokens,
                http_status=llm_result.http_status,
                finish_reason=llm_result.finish_reason,
            )

        with tracer.span("response.parse_and_ground") as sp_ground:
            parsed = _extract_json_object(raw_reply)
            sp_ground.add_event("json_extracted", {"top_keys": sorted(parsed.keys())})
            grounded = _validate_and_ground_response(parsed, ai_config, delta_payload)
            grounded["report_mode"] = mode
            grounded["trace_id"] = tracer.trace_id
            removed = grounded.get("unverified_cves_removed") or []
            finding_titles = [f.get("title", "") for f in grounded.get("findings") or []][:10]
            sp_ground.set_attribute("hostguard.overall_risk", grounded["overall_risk"])
            sp_ground.set_attribute("hostguard.findings_count", len(grounded["findings"]))
            sp_ground.set_attribute("hostguard.unverified_cves_removed", len(removed))
            sp_ground.set_attribute("hostguard.finding_titles", finding_titles)
            sp_ground.add_event(
                "cve_grounding_completed",
                {"removed_cves": removed, "findings_count": len(grounded["findings"])},
            )
            tracer.set_summary(
                overall_risk=grounded["overall_risk"],
                findings_count=len(grounded["findings"]),
                unverified_cves_removed=len(removed),
            )

        with tracer.span(
            "email.notify",
            kind="PRODUCER",
            attributes={"hostguard.email.dry_run": bool(email_config.dry_run)},
        ) as sp_mail:
            email_status = send_triage_email(grounded, config=email_config, min_risk=min_email_risk)
            grounded["email_delivery"] = email_status
            sp_mail.set_attribute("hostguard.email.sent", bool(email_status.get("sent")))
            sp_mail.set_attribute("hostguard.email.dry_run", bool(email_status.get("dry_run")))
            sp_mail.set_attribute("hostguard.email.reason", email_status.get("reason"))
            sp_mail.add_event(
                "email_dry_run_preview" if email_status.get("dry_run") else "email_status_recorded",
                {"sent": bool(email_status.get("sent")), "dry_run": bool(email_status.get("dry_run"))},
            )
            tracer.set_summary(
                email_sent=bool(email_status.get("sent")),
                email_dry_run=bool(email_status.get("dry_run")),
            )

        with tracer.span("webhook.notify", kind="PRODUCER") as sp_wh:
            wh_status = send_webhook_event(
                "ai_security_report",
                {
                    "trace_id": tracer.trace_id,
                    "report_mode": mode,
                    "provider": grounded.get("provider"),
                    "model": grounded.get("model"),
                    "overall_risk": grounded.get("overall_risk"),
                    "executive_summary": grounded.get("executive_summary"),
                    "findings": grounded.get("findings", []),
                    "immediate_actions": grounded.get("immediate_actions", []),
                },
                risk_level=grounded.get("overall_risk"),
            )
            grounded["webhook_delivery"] = wh_status
            sp_wh.set_attribute("hostguard.webhook.sent", bool(wh_status.get("sent")))
            sp_wh.set_attribute("hostguard.webhook.skipped", bool(wh_status.get("skipped")))
            sp_wh.set_attribute("hostguard.webhook.status_code", wh_status.get("status_code"))

        with tracer.span("report.write", attributes={"hostguard.report_path": str(report_path)}) as sp_write:
            saved = report_ai_triage(grounded, output_path=report_path)
            sp_write.add_event("report_saved", {"path": str(report_path)})
            return saved
    except BaseException as exc:
        caught_error = exc
        raise
    finally:
        tracer.finish(error=caught_error)


def run_full_report(
    source_path: Path | str = DEFAULT_SOURCE_PATH,
    report_path: Path | str = DEFAULT_AI_REPORT_PATH,
    ai_config: AIConfig | None = None,
    email_config: EmailConfig | None = None,
    min_email_risk: str = "MEDIUM",
) -> dict[str, Any]:
    """Analyze the complete data/gathering_information.json snapshot without touching watcher state."""
    cfg_ai = ai_config or load_ai_config()
    cfg_email = email_config or load_email_config()
    if not cfg_ai.is_configured:
        raise AIConnectorError(
            f"AI provider '{cfg_ai.provider}' is not configured in .env. Add your API key first."
        )
    src = Path(source_path)
    if not src.is_file():
        raise FileNotFoundError(f"Source bundle not found: {src}")
    bundle = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(bundle, dict):
        raise ValueError(f"Expected JSON object in {src}")

    print(
        f"[AI-CONNECTOR] Running full snapshot report ({cfg_ai.provider}/{cfg_ai.model}, "
        f"sections={len(bundle)}, email_dry_run={cfg_email.dry_run})..."
    )
    report = analyze_delta_and_notify(
        delta_payload=bundle,
        ai_config=cfg_ai,
        email_config=cfg_email,
        report_path=report_path,
        min_email_risk=min_email_risk,
        is_full_report=True,
    )
    print(
        f"[AI-CONNECTOR] Full report complete: risk={report['overall_risk']}, "
        f"findings={len(report['findings'])} -> {report_path}"
    )
    return report


def run_connector(
    source_path: Path | str = DEFAULT_SOURCE_PATH,
    sent_path: Path | str = DEFAULT_SENT_PATH,
    new_path: Path | str = DEFAULT_NEW_PATH,
    report_path: Path | str = DEFAULT_AI_REPORT_PATH,
    poll_seconds: float = DEFAULT_CONNECTOR_POLL_SECONDS,
    max_cycles: int | None = None,
    ai_config: AIConfig | None = None,
    email_config: EmailConfig | None = None,
    min_email_risk: str = "MEDIUM",
) -> None:
    """Poll watcher -> send pending diffs to AI -> save report & email -> commit sent only on success."""
    if poll_seconds <= 0:
        raise ValueError("poll_seconds must be greater than 0")

    cfg_ai = ai_config or load_ai_config()
    cfg_email = email_config or load_email_config()
    if not cfg_ai.is_configured:
        raise AIConnectorError(
            f"AI provider '{cfg_ai.provider}' is not configured in .env. Add your API key first."
        )

    watcher = GatheringInformationWatcher(
        WatcherStatePaths(
            source_path=Path(source_path),
            sent_path=Path(sent_path),
            new_path=Path(new_path),
        )
    )

    last_report: dict[str, Any] | None = None

    def _deliver_to_ai(pending_diff: dict[str, Any]) -> bool:
        nonlocal last_report
        payload = _attach_host_context(pending_diff, source_path)
        last_report = analyze_delta_and_notify(
            delta_payload=payload,
            ai_config=cfg_ai,
            email_config=cfg_email,
            report_path=report_path,
            min_email_risk=min_email_risk,
        )
        print(
            f"[AI-CONNECTOR] Triage complete: risk={last_report['overall_risk']}, "
            f"findings={len(last_report['findings'])} -> {report_path}"
        )
        return True

    print(
        f"[AI-CONNECTOR] Active ({cfg_ai.provider}/{cfg_ai.model}, poll={poll_seconds:g}s, "
        f"email_dry_run={cfg_email.dry_run}; Ctrl+C to stop)"
    )

    cycles = 0
    try:
        while max_cycles is None or cycles < max_cycles:
            result = watcher.run_once(sender=_deliver_to_ai)
            if not result["has_changes"] and cycles == 0:
                print("[AI-CONNECTOR] No pending changes to send to AI.")
            elif result["has_changes"] and not result["sent"]:
                print("[AI-CONNECTOR] Delivery did not complete; pending diff preserved for retry.")
            cycles += 1
            if max_cycles is None or cycles < max_cycles:
                time.sleep(poll_seconds)
    except KeyboardInterrupt:
        print("\n[AI-CONNECTOR] Stopped cleanly.")


class WatcherToAIConnectorScheduler:
    """Optional background daemon thread polling the watcher and sending deltas to the AI."""

    def __init__(
        self,
        poll_seconds: float = DEFAULT_CONNECTOR_POLL_SECONDS,
        ai_config: AIConfig | None = None,
        email_config: EmailConfig | None = None,
        report_path: Path | str = DEFAULT_AI_REPORT_PATH,
        min_email_risk: str = "MEDIUM",
    ) -> None:
        if poll_seconds <= 0:
            raise ValueError("poll_seconds must be greater than 0")
        self.poll_seconds = poll_seconds
        self.ai_config = ai_config or load_ai_config()
        self.email_config = email_config or load_email_config()
        self.report_path = Path(report_path)
        self.min_email_risk = min_email_risk
        self.watcher = GatheringInformationWatcher()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _sender(self, pending_diff: dict[str, Any]) -> bool:
        sections = sorted(pending_diff.keys())
        print(
            f"[WATCHER] New changes detected ({sections}) -> "
            f"sending to {self.ai_config.provider}/{self.ai_config.model}..."
        )
        payload = _attach_host_context(pending_diff, self.watcher.paths.source_path)
        report = analyze_delta_and_notify(
            delta_payload=payload,
            ai_config=self.ai_config,
            email_config=self.email_config,
            report_path=self.report_path,
            min_email_risk=self.min_email_risk,
        )
        print(
            f"[AI-CONNECTOR] Triage saved: risk={report['overall_risk']}, "
            f"findings={len(report['findings'])} -> {self.report_path}"
        )
        return True

    def _loop(self) -> None:
        first_cycle = True
        while not self._stop_event.is_set():
            try:
                result = self.watcher.run_once(sender=self._sender)
                if result["sent"]:
                    print(
                        f"[WATCHER] Committed to {self.watcher.paths.sent_path} "
                        f"and cleared {self.watcher.paths.new_path}"
                    )
                elif first_cycle and not result["has_changes"]:
                    print("[WATCHER] Checked data\\gathering_information.json -> no new changes yet.")
            except Exception as exc:  # noqa: BLE001
                print(f"[AI-CONNECTOR] Warning: cycle failed: {exc}")
            first_cycle = False
            self._stop_event.wait(self.poll_seconds)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop,
            name="hostguard-watcher-to-ai",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


def main() -> None:
    apply_dotenv()
    parser = argparse.ArgumentParser(
        description="HostGuard connector: sends gathering_information_new.json deltas to AI & SMTP alerts"
    )
    parser.add_argument("--source", default=str(DEFAULT_SOURCE_PATH))
    parser.add_argument("--sent", default=str(DEFAULT_SENT_PATH))
    parser.add_argument("--new", default=str(DEFAULT_NEW_PATH))
    parser.add_argument("--report", default=str(DEFAULT_AI_REPORT_PATH))
    parser.add_argument(
        "--interval-seconds",
        type=float,
        default=DEFAULT_CONNECTOR_POLL_SECONDS,
        help=f"Polling interval in seconds (default: {DEFAULT_CONNECTOR_POLL_SECONDS:g})",
    )
    parser.add_argument(
        "--min-email-risk",
        default="MEDIUM",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum AI risk level required to send an email alert (default: MEDIUM)",
    )
    parser.add_argument(
        "--send-email",
        action="store_true",
        help="Override HOSTGUARD_EMAIL_DRY_RUN and actually send SMTP emails",
    )
    parser.add_argument(
        "--dry-run-email",
        action="store_true",
        help="Force email dry-run preview without sending SMTP messages",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one cycle and exit immediately",
    )
    parser.add_argument(
        "--full-report",
        action="store_true",
        help="Analyze the complete data/gathering_information.json snapshot without touching watcher state",
    )
    args = parser.parse_args()

    dry_override: bool | None = None
    if args.send_email:
        dry_override = False
    elif args.dry_run_email:
        dry_override = True

    email_cfg = load_email_config(dry_run_override=dry_override)
    if args.full_report:
        run_full_report(
            source_path=args.source,
            report_path=args.report,
            email_config=email_cfg,
            min_email_risk=args.min_email_risk,
        )
        return
    run_connector(
        source_path=args.source,
        sent_path=args.sent,
        new_path=args.new,
        report_path=args.report,
        poll_seconds=args.interval_seconds,
        max_cycles=1 if args.once else None,
        email_config=email_cfg,
        min_email_risk=args.min_email_risk,
    )


if __name__ == "__main__":
    main()
