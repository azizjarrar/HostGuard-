"""Thin stdlib HTTP server routing HostGuard frontend/ and backend API modules."""

from __future__ import annotations

import argparse
import http.cookies
import json
import mimetypes
import os
import signal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from ai.config import apply_dotenv
from ai_chat import DEFAULT_WINDOW_SIZE, ChatDatabase, run_chat_turn
from backend.auth.database import (
    DEFAULT_DB_PATH,
    DEFAULT_SESSION_TTL_HOURS,
    AuthDatabase,
    ensure_default_admin,
)
from backend.dashboard.api import build_dashboard_overview
from backend.modules import load_module_page_payload
from backend.security import (
    DEFAULT_MAX_ACCOUNT_ATTEMPTS,
    LoginRateLimiter,
    apply_security_headers,
    client_address_key,
    is_https_request,
    is_same_origin_post,
)
from gathering_information_watcher_connector_to_ai.client import AIConnectorError
from peer_probe import is_nmap_installed, load_peer_probes, probe_peer
from rag_lab.datasets import delete_custom_dataset, save_custom_dataset
from rag_lab.evaluator import run_rag_by_dataset_id
from settings import mask_settings_for_ui, save_settings, send_test_webhook

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8090
DEFAULT_FRONTEND_DIR = Path("frontend")
SESSION_COOKIE_NAME = "hostguard_session"
_MAX_BODY_BYTES = 65_536
_MAX_UPLOAD_BYTES = 512_000


def _render_coming_soon_html(page_name: str) -> bytes:
    """Render a clean placeholder when an empty *_page/ folder is opened."""
    pretty = page_name.replace("_", " ").title()
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{pretty} — HostGuard</title>
  <link rel="stylesheet" href="/shared/theme.css" />
  <style>
    body {{
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background: var(--bg); color: var(--text); font-family: var(--font-sans);
    }}
    .card {{
      max-width: 480px; width: calc(100% - 2rem);
      background: var(--bg-elev); border: 1px solid var(--border-strong);
      border-radius: var(--radius-lg); padding: 2rem; text-align: center;
    }}
    h1 {{ margin: 0 0 8px; font-size: var(--fs-2xl); }}
    p {{ margin: 0 0 22px; color: var(--text-muted); font-size: var(--fs-base); }}
    a {{
      display: inline-block; padding: 10px 18px; border-radius: var(--radius-sm);
      background: var(--text); color: var(--text-on-primary); font-weight: 600;
      text-decoration: none; font-size: var(--fs-base);
    }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{pretty}</h1>
    <p>This module page folder (<code>frontend/{page_name}/</code>) is ready and waiting to be built.</p>
    <a href="/dashboard/">&larr; Back to Dashboard</a>
  </div>
</body>
</html>"""
    return html.encode("utf-8")


def _make_handler(
    auth_db: AuthDatabase,
    chat_db: ChatDatabase,
    frontend_root: Path,
    login_limiter: LoginRateLimiter | None = None,
):
    root_resolved = frontend_root.resolve()
    limiter = login_limiter or LoginRateLimiter()
    account_limiter = LoginRateLimiter(max_attempts=DEFAULT_MAX_ACCOUNT_ATTEMPTS)

    class HostGuardHTTPHandler(BaseHTTPRequestHandler):
        timeout = 30    # Seconds a client may stall before its thread is freed (slow-request protection)
        server_version = "HostGuard"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            print(f"[WEB] {self.address_string()} - {format % args}")

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            apply_security_headers(self)
            if extra_headers:
                for key, val in extra_headers:
                    self.send_header(key, val)
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self, max_bytes: int = _MAX_BODY_BYTES) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length < 0 or length > max_bytes:
                raise ValueError("Request body is too large.")
            if length == 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError("Invalid JSON body.") from exc
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
            return data

        def _get_session_token(self) -> str:
            cookie_header = self.headers.get("Cookie", "")
            if not cookie_header:
                return ""
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(cookie_header)
            except http.cookies.CookieError:
                return ""
            morsel = jar.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel else ""

        def _build_session_cookie(self, token: str, max_age: int) -> str:
            secure_attr = "; Secure" if is_https_request(self) else ""
            return f"{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax{secure_attr}; Max-Age={max_age}"

        def _require_user(self, allow_initial_password: bool = False):
            token = self._get_session_token()
            user = auth_db.get_user_by_session(token)
            if not user:
                self._send_json(401, {"ok": False, "error": "Not signed in."})
                return None, ""
            if user.is_default_account and not allow_initial_password:
                self._send_json(
                    403,
                    {"ok": False, "must_change_password": True, "error": "Set your own password first."},
                )
                return None, ""
            return user, token

        def _serve_static(self, url_path: str) -> None:
            rel = unquote(url_path).lstrip("/")
            if not rel:
                rel = "index.html"
            candidate = (root_resolved / rel).resolve()
            try:
                candidate.relative_to(root_resolved)
            except ValueError:
                self._send_json(403, {"ok": False, "error": "Forbidden."})
                return

            if candidate.is_dir():
                index_file = (candidate / "index.html").resolve()
                try:
                    index_file.relative_to(root_resolved)
                except ValueError:
                    self._send_json(403, {"ok": False, "error": "Forbidden."})
                    return
                if not index_file.is_file() and candidate.parent == root_resolved and candidate.name.endswith("_page"):
                    body = _render_coming_soon_html(candidate.name)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    apply_security_headers(self)
                    self.end_headers()
                    self.wfile.write(body)
                    return
                candidate = index_file

            if not candidate.is_file():
                self._send_json(404, {"ok": False, "error": "Not found."})
                return

            mime, _ = mimetypes.guess_type(str(candidate))
            content_type = mime or "application/octet-stream"
            if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
                content_type = f"{content_type}; charset=utf-8"

            data = candidate.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            apply_security_headers(self)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/health":
                self._send_json(200, {"ok": True})
                return

            if parsed.path == "/api/auth/me":
                user = auth_db.get_user_by_session(self._get_session_token())
                if not user:
                    self._send_json(401, {"authenticated": False})
                    return
                self._send_json(
                    200,
                    {
                        "authenticated": True,
                        "user": user.to_public_dict(),
                        "suggest_credential_change": user.is_default_account,
                    },
                )
                return

            if parsed.path == "/api/dashboard/overview":
                user, _token = self._require_user()
                if not user:
                    return
                overview = build_dashboard_overview(db_path=auth_db.db_path)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "user": user.to_public_dict(),
                        "suggest_credential_change": user.is_default_account,
                        **overview,
                    },
                )
                return

            if parsed.path.startswith("/api/modules/"):
                user, _token = self._require_user()
                if not user:
                    return
                slug = unquote(parsed.path[len("/api/modules/"):]).strip("/")
                if slug == "scheduled_tasks_page":
                    from backend.modules import scheduled_tasks as _st_mod

                    qs = parse_qs(parsed.query)
                    filt = {k: (v[0] if v else "") for k, v in qs.items()}
                    payload = _st_mod.load_payload(filters=filt)
                else:
                    payload = load_module_page_payload(slug=slug)
                if payload is None:
                    self._send_json(404, {"ok": False, "error": "Unknown module page."})
                    return
                payload["user"] = user.to_public_dict()
                payload["suggest_credential_change"] = user.is_default_account
                self._send_json(200, payload)
                return

            if parsed.path == "/api/intel/cves":
                user, _token = self._require_user()
                if not user:
                    return
                from backend.modules import cve_intel as _ci_mod

                qs = parse_qs(parsed.query)
                def _qs1(key: str, default: str = "") -> str:
                    vals = qs.get(key)
                    return vals[0] if vals else default

                res = _ci_mod.query_cves(
                    q=_qs1("q"),
                    source=_qs1("source", "all"),
                    severity=_qs1("severity", "all"),
                    kev_only=_qs1("kev") in ("1", "true", "yes"),
                    cpe_only=_qs1("cpe") in ("1", "true", "yes"),
                    page=int(_qs1("page", "1")) if _qs1("page", "1").isdigit() else 1,
                    page_size=int(_qs1("page_size", "25")) if _qs1("page_size", "25").isdigit() else 25,
                )
                self._send_json(200, res)
                return

            if parsed.path == "/api/peer-probe/status":
                user, _token = self._require_user()
                if not user:
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "nmap_installed": is_nmap_installed(),
                        "probes": load_peer_probes(),
                    },
                )
                return

            if parsed.path == "/api/chat/conversations":
                user, _token = self._require_user()
                if not user:
                    return
                convs = chat_db.list_conversations(user.id)
                self._send_json(200, {"ok": True, "conversations": [c.to_dict() for c in convs]})
                return

            if parsed.path == "/api/chat/messages":
                user, _token = self._require_user()
                if not user:
                    return
                qs = parse_qs(parsed.query)
                raw_id = (qs.get("conversation_id") or [""])[0]
                if not raw_id.isdigit():
                    self._send_json(400, {"ok": False, "error": "Invalid conversation_id."})
                    return
                conv = chat_db.get_conversation(int(raw_id), user.id)
                if not conv:
                    self._send_json(404, {"ok": False, "error": "Conversation not found."})
                    return
                msgs = chat_db.get_messages(conv.id)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "conversation": conv.to_dict(),
                        "messages": [m.to_dict() for m in msgs],
                    },
                )
                return

            self._serve_static(parsed.path)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path

            if not is_same_origin_post(self):
                self._send_json(403, {"ok": False, "error": "Cross-origin POST request rejected."})
                return

            if route == "/api/auth/login":
                try:
                    body = self._read_json_body()
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                identifier = str(body.get("identifier") or body.get("email") or body.get("username") or "").strip()
                password = str(body.get("password") or "")
                ip_key = f"ip:{client_address_key(self)}"
                user_key = f"user:{identifier.lower()}" if identifier else ""

                ip_allowed, ip_wait = limiter.check(ip_key)
                account_allowed, account_wait = account_limiter.check(user_key)
                if not (ip_allowed and account_allowed):
                    retry_after = max(ip_wait, account_wait)
                    self._send_json(
                        429,
                        {"ok": False, "error": f"Too many failed login attempts. Try again in {retry_after}s."},
                        extra_headers=[("Retry-After", str(retry_after))],
                    )
                    return

                user = auth_db.authenticate(identifier, password)
                if not user:
                    lockout = max(limiter.record_failure(ip_key), account_limiter.record_failure(user_key))
                    if lockout:
                        self._send_json(
                            429,
                            {"ok": False, "error": f"Too many failed login attempts. Try again in {lockout}s."},
                            extra_headers=[("Retry-After", str(lockout))],
                        )
                        return
                    self._send_json(401, {"ok": False, "error": "Invalid email/username or password."})
                    return

                limiter.record_success(ip_key)
                account_limiter.record_success(user_key)
                raw_token, expires_at = auth_db.create_session(user.id)
                cookie = self._build_session_cookie(raw_token, DEFAULT_SESSION_TTL_HOURS * 3600)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "user": user.to_public_dict(),
                        "suggest_credential_change": user.is_default_account,
                        "expires_at": expires_at,
                    },
                    extra_headers=[("Set-Cookie", cookie)],
                )
                return

            if route == "/api/auth/logout":
                auth_db.delete_session(self._get_session_token())
                clear_cookie = self._build_session_cookie("", 0)
                self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", clear_cookie)])
                return

            if route == "/api/auth/update-credentials":
                user, token = self._require_user(allow_initial_password=True)
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    updated = auth_db.update_credentials(
                        user_id=user.id,
                        current_password=str(body.get("current_password") or ""),
                        new_email=body.get("email"),
                        new_username=body.get("username"),
                        new_password=body.get("new_password"),
                    )
                except PermissionError as exc:
                    if limiter.record_failure(f"ip:{client_address_key(self)}"):
                        auth_db.delete_session(token)
                    self._send_json(401, {"ok": False, "error": str(exc)})
                    return
                except FileExistsError as exc:
                    self._send_json(409, {"ok": False, "error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                # A password change ended every session, so this browser gets a fresh one
                auth_db.delete_session(token)
                raw_token, _expires_at = auth_db.create_session(updated.id)
                cookie = self._build_session_cookie(raw_token, DEFAULT_SESSION_TTL_HOURS * 3600)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "user": updated.to_public_dict(),
                        "suggest_credential_change": False,
                    },
                    extra_headers=[("Set-Cookie", cookie)],
                )
                return

            if route == "/api/rag/upload":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body(max_bytes=_MAX_UPLOAD_BYTES)
                    saved_ds = save_custom_dataset(body)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "dataset": saved_ds.to_dict(include_items=True)})
                return

            if route == "/api/rag/delete-dataset":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    ds_id = str(body.get("dataset_id") or "").strip()
                    deleted = delete_custom_dataset(ds_id)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                if not deleted:
                    self._send_json(404, {"ok": False, "error": "Custom dataset not found."})
                    return
                self._send_json(200, {"ok": True, "deleted_id": ds_id})
                return

            if route == "/api/rag/run":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    ds_id = str(body.get("dataset_id") or "").strip()
                    mode = str(body.get("mode") or "full_ai").strip()
                    top_k = int(body.get("top_k") or 3)
                    run = run_rag_by_dataset_id(ds_id, top_k=top_k, mode=mode)
                except FileNotFoundError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                except AIConnectorError as exc:
                    self._send_json(502, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "run": run})
                return

            if route == "/api/peer-probe/scan":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    target_ip = str(body.get("ip") or "").strip()
                    mode = str(body.get("mode") or "quick").strip().lower()
                    result = probe_peer(target_ip, mode=mode)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "nmap_installed": is_nmap_installed(),
                        "probe": result,
                    },
                )
                return

            if route == "/api/chat/conversations":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                conv = chat_db.create_conversation(user.id, title=str(body.get("title") or "New chat"))
                self._send_json(200, {"ok": True, "conversation": conv.to_dict()})
                return

            if route == "/api/chat/rename":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    conv_id = int(body.get("conversation_id") or 0)
                    updated = chat_db.rename_conversation(conv_id, user.id, str(body.get("title") or ""))
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                if not updated:
                    self._send_json(404, {"ok": False, "error": "Conversation not found."})
                    return
                self._send_json(200, {"ok": True, "conversation": updated.to_dict()})
                return

            if route == "/api/chat/delete":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    conv_id = int(body.get("conversation_id") or 0)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                deleted = chat_db.delete_conversation(conv_id, user.id)
                if not deleted:
                    self._send_json(404, {"ok": False, "error": "Conversation not found."})
                    return
                self._send_json(200, {"ok": True, "deleted_id": conv_id})
                return

            if route == "/api/chat/send":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    text = str(body.get("message") or "").strip()
                    if not text:
                        raise ValueError("Message cannot be empty.")
                    if len(text) > 4000:
                        raise ValueError("Message is too long (max 4,000 characters).")
                    raw_cid = body.get("conversation_id")
                    if raw_cid in (None, "", 0, "0"):
                        auto_title = text[:48] + ("…" if len(text) > 48 else "")
                        conv = chat_db.create_conversation(user.id, title=auto_title)
                    else:
                        conv = chat_db.get_conversation(int(raw_cid), user.id)
                        if not conv:
                            self._send_json(404, {"ok": False, "error": "Conversation not found."})
                            return
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                # Auto-title empty "New chat" conversations from first user message
                if conv.message_count == 0 and conv.title == "New chat":
                    auto_title = text[:48] + ("…" if len(text) > 48 else "")
                    conv = chat_db.rename_conversation(conv.id, user.id, auto_title) or conv

                user_msg = chat_db.add_message(conv.id, "user", text)
                window_history = chat_db.get_recent_messages(conv.id, window_size=DEFAULT_WINDOW_SIZE)

                try:
                    turn = run_chat_turn(window_history, max_history_messages=DEFAULT_WINDOW_SIZE)
                except AIConnectorError as exc:
                    self._send_json(502, {"ok": False, "error": str(exc), "user_message": user_msg.to_dict()})
                    return

                assistant_msg = chat_db.add_message(
                    conv.id,
                    "assistant",
                    turn["answer"],
                    tool_calls=turn["tool_calls"],
                    trace_id=turn["trace_id"],
                    model=turn["model"],
                    total_tokens=turn["total_tokens"],
                    duration_ms=turn["duration_ms"],
                )
                refreshed_conv = chat_db.get_conversation(conv.id, user.id) or conv
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "conversation": refreshed_conv.to_dict(),
                        "user_message": user_msg.to_dict(),
                        "assistant_message": assistant_msg.to_dict(),
                    },
                )
                return

            if route == "/api/settings/save":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    saved = save_settings(body)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "settings": mask_settings_for_ui(saved)})
                return

            if route == "/api/settings/test-webhook":
                user, _token = self._require_user()
                if not user:
                    return
                try:
                    body = self._read_json_body()
                    result = send_test_webhook(
                        override_url=str(body.get("webhook_url") or ""),
                        override_header_name=str(body.get("webhook_secret_header_name") or ""),
                        override_header_value=str(body.get("webhook_secret_header_value") or ""),
                    )
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "delivery": result})
                return

            self._send_json(404, {"ok": False, "error": "Unknown API endpoint."})

    return HostGuardHTTPHandler


def run_web_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    db_path: Path | str = DEFAULT_DB_PATH,
    frontend_dir: Path | str = DEFAULT_FRONTEND_DIR,
) -> None:
    """Ensure the first-time default admin exists and start the local HostGuard backend server."""
    auth_db = AuthDatabase(db_path=db_path)
    chat_db = ChatDatabase(db_path=db_path)
    ensure_default_admin(db_path)

    handler = _make_handler(auth_db=auth_db, chat_db=chat_db, frontend_root=Path(frontend_dir))
    server = ThreadingHTTPServer((host, port), handler)
    print(f"[WEB] HostGuard running at http://{host}:{port}/  (Sign in: http://{host}:{port}/sign_in_page/)")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"[WEB] WARNING: listening on {host} without HTTPS. Passwords and session cookies can be read in transit. "
            "Bind to 127.0.0.1 and put Caddy/Nginx with HTTPS in front."
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[WEB] Server stopped cleanly.")
    finally:
        server.server_close()


def main() -> None:
    apply_dotenv()
    os.umask(0o077)     # Files under data/ stay private to this user
    signal.signal(signal.SIGTERM, signal.default_int_handler)   # systemd/PM2 stop = clean shutdown
    parser = argparse.ArgumentParser(description="HostGuard local backend server & modular API")
    parser.add_argument("--host", default=os.getenv("HOSTGUARD_HOST") or DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=os.getenv("HOSTGUARD_PORT") or DEFAULT_PORT)
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH))
    parser.add_argument("--frontend", default=str(DEFAULT_FRONTEND_DIR))
    args = parser.parse_args()
    run_web_server(host=args.host, port=args.port, db_path=args.db, frontend_dir=args.frontend)


if __name__ == "__main__":
    main()
