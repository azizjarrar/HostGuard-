"""HostGuard backend package — local auth, dashboard API, module APIs, and web server."""

from backend.server import DEFAULT_HOST, DEFAULT_PORT, run_web_server

__all__ = ["DEFAULT_HOST", "DEFAULT_PORT", "run_web_server"]
