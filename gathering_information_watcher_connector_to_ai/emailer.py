"""Stdlib SMTP email alert sender (supports SSL port 465 and STARTTLS port 587 + dry-run)."""

from __future__ import annotations

import os
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from ai.config import load_dotenv_file


@dataclass(frozen=True)
class EmailConfig:
    """SMTP configuration resolved from env vars / .env."""

    host: str
    port: int
    user: str
    password: str
    from_addr: str
    to_addr: str
    dry_run: bool = True

    @property
    def is_configured(self) -> bool:
        return bool(self.host and self.port and self.user and self.password and self.to_addr)


def _get_val(key: str, dotenv: dict[str, str], default: str = "") -> str:
    val = os.getenv(key)
    if val is not None and val.strip() != "":
        return val.strip()
    return dotenv.get(key, default).strip()


def load_email_config(
    env_path: Path | str = Path(".env"),
    dry_run_override: bool | None = None,
) -> EmailConfig:
    """Load SMTP settings from environment variables or .env."""
    dotenv = load_dotenv_file(env_path)
    host = _get_val("HOSTGUARD_SMTP_HOST", dotenv) or _get_val("SMTP_HOST", dotenv)
    port_raw = _get_val("HOSTGUARD_SMTP_PORT", dotenv) or _get_val("SMTP_PORT", dotenv, "465")
    port = int(port_raw) if port_raw.isdigit() else 465
    user = _get_val("HOSTGUARD_SMTP_USER", dotenv) or _get_val("SMTP_USER", dotenv)
    password = _get_val("HOSTGUARD_SMTP_PASSWORD", dotenv) or _get_val("SMTP_PASS", dotenv)
    from_addr = _get_val("HOSTGUARD_SMTP_FROM", dotenv) or user
    to_addr = _get_val("HOSTGUARD_ALERT_TO", dotenv) or user

    dry_raw = _get_val("HOSTGUARD_EMAIL_DRY_RUN", dotenv, "true").lower()
    dry_run = dry_raw not in ("false", "0", "no", "off")
    if dry_run_override is not None:
        dry_run = dry_run_override

    return EmailConfig(
        host=host,
        port=port,
        user=user,
        password=password,
        from_addr=from_addr,
        to_addr=to_addr,
        dry_run=dry_run,
    )


def format_triage_email(report: dict[str, Any]) -> tuple[str, str]:
    """Build a crisp plain-text subject and body from an AI triage report."""
    risk = str(report.get("overall_risk", "INFO")).upper()
    findings = report.get("findings") or []
    subject = f"[HostGuard {risk}] {len(findings)} security finding(s) detected"

    lines = [
        f"HostGuard Security Triage Report ({report.get('generated_at', '')})",
        f"Overall Risk: {risk}",
        f"AI Model:     {report.get('provider', '')} / {report.get('model', '')}",
        "",
        "Executive Summary:",
        str(report.get("executive_summary", "No summary provided.")),
        "",
    ]

    if findings:
        lines.append("Findings:")
        for idx, f in enumerate(findings, start=1):
            lines.append(
                f"  {idx}. [{f.get('severity', 'INFO')}] {f.get('title', 'Finding')} "
                f"({f.get('category', 'general')})"
            )
            if f.get("related_cves"):
                lines.append(f"     CVEs: {', '.join(f['related_cves'])}")
            if f.get("explanation"):
                lines.append(f"     Why:  {f['explanation']}")
            for step in f.get("remediation") or []:
                lines.append(f"     Fix:  - {step}")
            lines.append("")

    actions = report.get("immediate_actions") or []
    if actions:
        lines.append("Immediate Actions:")
        for act in actions:
            lines.append(f"  - {act}")
        lines.append("")

    return subject, "\n".join(lines)


def send_triage_email(
    report: dict[str, Any],
    config: EmailConfig | None = None,
    min_risk: str = "MEDIUM",
) -> dict[str, Any]:
    """Send a security alert email via SMTP when overall_risk meets min_risk."""
    cfg = config or load_email_config()
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    risk = str(report.get("overall_risk", "LOW")).upper()
    if order.get(risk, 0) < order.get(min_risk.upper(), 1):
        return {"sent": False, "dry_run": cfg.dry_run, "reason": f"risk_{risk.lower()}_below_{min_risk.lower()}"}

    subject, body = format_triage_email(report)
    if cfg.dry_run:
        print(f"[EMAIL DRY-RUN] Would send to {cfg.to_addr}: {subject}")
        return {"sent": False, "dry_run": True, "to": cfg.to_addr, "subject": subject}

    if not cfg.is_configured:
        print("[EMAIL] Skipped: SMTP credentials are incomplete in .env.")
        return {"sent": False, "dry_run": False, "reason": "smtp_not_configured"}

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.from_addr
    msg["To"] = cfg.to_addr
    msg.set_content(body)

    context = ssl.create_default_context()
    try:
        if cfg.port == 465:
            with smtplib.SMTP_SSL(cfg.host, cfg.port, timeout=20, context=context) as server:
                server.login(cfg.user, cfg.password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(cfg.host, cfg.port, timeout=20) as server:
                server.starttls(context=context)
                server.login(cfg.user, cfg.password)
                server.send_message(msg)
        print(f"[EMAIL] Sent alert to {cfg.to_addr}: {subject}")
        return {"sent": True, "dry_run": False, "to": cfg.to_addr, "subject": subject}
    except (smtplib.SMTPException, OSError) as exc:
        print(f"[EMAIL] Warning: failed to send email: {exc}")
        return {"sent": False, "dry_run": False, "error": str(exc)}
