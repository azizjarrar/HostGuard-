"""Universal stdlib HTTP client for calling any configured AI provider from ai.config."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from dataclasses import dataclass, field
from typing import Any

from ai.config import AIConfig
from ai.redaction import redact_secrets

USER_AGENT = "HostGuard-Connector/0.1"


@dataclass
class LLMCallResult:
    """Structured LLM reply paired with OpenTelemetry-compatible usage metadata."""

    content: str
    provider: str
    model: str
    finish_reason: str | None = None
    http_status: int | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    reasoning_tokens: int | None = None
    response_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class AIConnectorError(RuntimeError):
    """Raised when an AI provider call fails or is misconfigured."""


def _http_post_json(
    url: str,
    headers: dict[str, str],
    payload: dict,
    timeout: float,
) -> tuple[dict, int]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            **headers,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw), status
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise AIConnectorError(f"HTTP {exc.code} from AI provider: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AIConnectorError(f"Network error calling AI provider: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise AIConnectorError(f"Invalid JSON returned by AI provider: {exc}") from exc


def _extract_openai_usage(data: dict) -> dict[str, int | None]:
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    details = usage.get("completion_tokens_details") if isinstance(usage.get("completion_tokens_details"), dict) else {}
    return {
        "input_tokens": int(usage["prompt_tokens"]) if isinstance(usage.get("prompt_tokens"), int) else None,
        "output_tokens": int(usage["completion_tokens"]) if isinstance(usage.get("completion_tokens"), int) else None,
        "total_tokens": int(usage["total_tokens"]) if isinstance(usage.get("total_tokens"), int) else None,
        "reasoning_tokens": (
            int(details["reasoning_tokens"]) if isinstance(details.get("reasoning_tokens"), int) else None
        ),
    }


def _call_openai_style(
    config: AIConfig,
    messages: list[dict[str, str]],
    timeout: float,
    max_tokens: int,
) -> LLMCallResult:
    base = (config.base_url or "https://api.openai.com/v1").rstrip("/")
    url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"

    headers: dict[str, str] = {}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    elif config.provider != "ollama":
        raise AIConnectorError(f"Missing API key for provider '{config.provider}'.")

    payload = {
        "model": config.model,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_object"},
        "messages": messages,
    }
    data, http_status = _http_post_json(url, headers, payload, timeout)
    choices = data.get("choices") or []
    if not choices:
        raise AIConnectorError("AI provider returned no choices.")
    content = str(choices[0].get("message", {}).get("content", "")).strip()
    usage = _extract_openai_usage(data)
    return LLMCallResult(
        content=content,
        provider=config.provider,
        model=str(data.get("model") or config.model),
        finish_reason=choices[0].get("finish_reason"),
        http_status=http_status,
        response_id=str(data.get("id") or "") or None,
        **usage,
    )


def _call_azure_openai(
    config: AIConfig,
    messages: list[dict[str, str]],
    timeout: float,
    max_tokens: int,
) -> LLMCallResult:
    if not config.base_url:
        raise AIConnectorError("Missing AZURE_OPENAI_ENDPOINT for provider 'azure'.")
    if not config.api_key:
        raise AIConnectorError("Missing AZURE_OPENAI_API_KEY for provider 'azure'.")
    deployment = config.azure_deployment or config.model
    if not deployment:
        raise AIConnectorError("Missing AZURE_OPENAI_DEPLOYMENT for provider 'azure'.")

    endpoint = config.base_url.rstrip("/")
    api_ver = urllib.parse.quote(config.azure_api_version, safe="")
    url = (
        f"{endpoint}/openai/deployments/{urllib.parse.quote(deployment, safe='')}"
        f"/chat/completions?api-version={api_ver}"
    )

    headers = {"api-key": config.api_key}
    payload: dict = {
        "max_completion_tokens": max_tokens,
        "response_format": {"type": "json_object"},
        "messages": messages,
    }
    try:
        data, http_status = _http_post_json(url, headers, payload, timeout)
    except AIConnectorError as exc:
        # Fallback for older Azure API versions expecting `max_tokens` instead of `max_completion_tokens`
        if "max_completion_tokens" in str(exc):
            payload.pop("max_completion_tokens", None)
            payload["max_tokens"] = max_tokens
            data, http_status = _http_post_json(url, headers, payload, timeout)
        else:
            raise

    choices = data.get("choices") or []
    if not choices:
        raise AIConnectorError("Azure OpenAI returned no choices.")
    content = str(choices[0].get("message", {}).get("content") or "").strip()
    finish = choices[0].get("finish_reason")
    if not content:
        raise AIConnectorError(f"Azure OpenAI returned empty content (finish_reason={finish!r}).")
    usage = _extract_openai_usage(data)
    return LLMCallResult(
        content=content,
        provider=config.provider,
        model=str(data.get("model") or config.model),
        finish_reason=finish,
        http_status=http_status,
        response_id=str(data.get("id") or "") or None,
        extra={"deployment": deployment, "api_version": config.azure_api_version},
        **usage,
    )


def _call_anthropic(
    config: AIConfig,
    messages: list[dict[str, str]],
    timeout: float,
    max_tokens: int,
) -> LLMCallResult:
    if not config.api_key:
        raise AIConnectorError("Missing ANTHROPIC_API_KEY for provider 'anthropic'.")

    system_text = "\n".join(m["content"] for m in messages if m.get("role") == "system")
    user_msgs = [m for m in messages if m.get("role") != "system"]
    url = (config.base_url.rstrip("/") if config.base_url else "https://api.anthropic.com/v1") + "/messages"

    headers = {
        "x-api-key": config.api_key,
        "anthropic-version": "2023-06-01",
    }
    payload = {
        "model": config.model,
        "max_tokens": max_tokens,
        "system": system_text,
        "messages": user_msgs,
    }
    data, http_status = _http_post_json(url, headers, payload, timeout)
    blocks = data.get("content") or []
    parts = [str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
    if not parts:
        raise AIConnectorError("Anthropic returned empty content.")
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    in_tok = int(usage["input_tokens"]) if isinstance(usage.get("input_tokens"), int) else None
    out_tok = int(usage["output_tokens"]) if isinstance(usage.get("output_tokens"), int) else None
    tot_tok = (in_tok + out_tok) if (in_tok is not None and out_tok is not None) else None
    return LLMCallResult(
        content="\n".join(parts).strip(),
        provider=config.provider,
        model=str(data.get("model") or config.model),
        finish_reason=data.get("stop_reason"),
        http_status=http_status,
        input_tokens=in_tok,
        output_tokens=out_tok,
        total_tokens=tot_tok,
        response_id=str(data.get("id") or "") or None,
    )


def _call_gemini(
    config: AIConfig,
    messages: list[dict[str, str]],
    timeout: float,
    max_tokens: int,
) -> LLMCallResult:
    if not config.api_key:
        raise AIConnectorError("Missing GEMINI_API_KEY for provider 'gemini'.")

    system_text = "\n".join(m["content"] for m in messages if m.get("role") == "system")
    user_text = "\n\n".join(m["content"] for m in messages if m.get("role") != "system")
    model = urllib.parse.quote(config.model, safe="")
    key = urllib.parse.quote(config.api_key, safe="")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"

    payload = {
        "systemInstruction": {"parts": [{"text": system_text}]},
        "contents": [{"role": "user", "parts": [{"text": user_text}]}],
        "generationConfig": {
            "maxOutputTokens": max_tokens,
            "responseMimeType": "application/json",
        },
    }
    data, http_status = _http_post_json(url, {}, payload, timeout)
    candidates = data.get("candidates") or []
    if not candidates:
        raise AIConnectorError("Gemini returned no candidates.")
    parts = candidates[0].get("content", {}).get("parts") or []
    text_parts = [str(p.get("text", "")) for p in parts if isinstance(p, dict) and "text" in p]
    if not text_parts:
        raise AIConnectorError("Gemini returned empty content.")
    usage = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
    in_tok = int(usage["promptTokenCount"]) if isinstance(usage.get("promptTokenCount"), int) else None
    out_tok = int(usage["candidatesTokenCount"]) if isinstance(usage.get("candidatesTokenCount"), int) else None
    tot_tok = int(usage["totalTokenCount"]) if isinstance(usage.get("totalTokenCount"), int) else None
    return LLMCallResult(
        content="\n".join(text_parts).strip(),
        provider=config.provider,
        model=str(data.get("modelVersion") or config.model),
        finish_reason=candidates[0].get("finishReason"),
        http_status=http_status,
        input_tokens=in_tok,
        output_tokens=out_tok,
        total_tokens=tot_tok,
    )


def send_conversation_with_metadata(
    config: AIConfig,
    messages: list[dict[str, str]],
    timeout: float = 90.0,
    max_tokens: int = 8000,
) -> LLMCallResult:
    """Send a stateless [system, user] message list and return content + token/HTTP metadata.

    Every AI feature goes through here, so this is the one place secrets are masked.
    """
    messages = [{**m, "content": redact_secrets(str(m.get("content") or ""))} for m in messages]
    provider = config.provider.lower()
    if provider == "azure":
        return _call_azure_openai(config, messages, timeout=timeout, max_tokens=max_tokens)
    if provider in ("openai", "ollama", "openai_compatible"):
        return _call_openai_style(config, messages, timeout=timeout, max_tokens=max_tokens)
    if provider == "anthropic":
        return _call_anthropic(config, messages, timeout=timeout, max_tokens=max_tokens)
    if provider == "gemini":
        return _call_gemini(config, messages, timeout=timeout, max_tokens=max_tokens)
    raise AIConnectorError(f"AI provider '{config.provider}' is not configured for live calls.")


def send_conversation(
    config: AIConfig,
    messages: list[dict[str, str]],
    timeout: float = 90.0,
    max_tokens: int = 8000,
) -> str:
    """Send a stateless [system, user] message list to the configured AI provider."""
    return send_conversation_with_metadata(
        config,
        messages,
        timeout=timeout,
        max_tokens=max_tokens,
    ).content
