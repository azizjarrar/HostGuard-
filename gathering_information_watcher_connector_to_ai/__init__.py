"""Public exports for HostGuard gathering_information_watcher -> AI + SMTP connector."""

from gathering_information_watcher_connector_to_ai.client import (
    AIConnectorError,
    send_conversation,
)
from gathering_information_watcher_connector_to_ai.connector import (
    DEFAULT_CONNECTOR_POLL_SECONDS,
    WatcherToAIConnectorScheduler,
    analyze_delta_and_notify,
    run_connector,
)
from gathering_information_watcher_connector_to_ai.emailer import (
    EmailConfig,
    format_triage_email,
    load_email_config,
    send_triage_email,
)
from gathering_information_watcher_connector_to_ai.reporter import (
    DEFAULT_AI_REPORT_PATH,
    report_ai_triage,
)

__all__ = [
    "AIConnectorError",
    "DEFAULT_AI_REPORT_PATH",
    "DEFAULT_CONNECTOR_POLL_SECONDS",
    "EmailConfig",
    "WatcherToAIConnectorScheduler",
    "analyze_delta_and_notify",
    "format_triage_email",
    "load_email_config",
    "report_ai_triage",
    "run_connector",
    "send_conversation",
    "send_triage_email",
]
