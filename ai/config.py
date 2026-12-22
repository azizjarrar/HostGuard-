"""Universal AI API key & provider configuration (passive, zero-dependency, no network calls).

Accepts API keys for OpenAI, Azure OpenAI, Anthropic, Gemini, Ollama, or any
OpenAI-compatible endpoint via function arguments, environment variables, or .env.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MODELS: dict[str, str] = {
    "openai": "gpt-4o-mini",
    "azure": "gpt-4o-mini",
    "anthropic": "claude-sonnet-4-20250514",
    "gemini": "gemini-2.5-flash",
    "ollama": "llama3.1:8b",
    "openai_compatible": "gpt-4o-mini",
    "none": "",
}

SUPPORTED_PROVIDERS = tuple(DEFAULT_MODELS.keys())


@dataclass(frozen=True)
class AIConfig:
    """Holds the user's AI provider settings and API key (ready for future integration)."""

    provider: str               # "openai" | "azure" | "anthropic" | "gemini" | "ollama" | "openai_compatible" | "none"
    model: str
    api_key: str = ""
    base_url: str = ""
    azure_api_version: str = "2024-10-21"
    azure_deployment: str = ""

    @property
    def is_configured(self) -> bool:
        """Return True when the selected provider has the required credentials/endpoint."""
        if self.provider == "none":
            return False
        if self.provider == "ollama":
            return bool(self.base_url)
        if self.provider == "azure":
            return bool(self.api_key and self.base_url and (self.azure_deployment or self.model))
        if self.provider == "openai_compatible":
            return bool(self.api_key and self.base_url)
        return bool(self.api_key)


def load_dotenv_file(env_path: Path | str = Path(".env")) -> dict[str, str]:
    """Read key=value pairs from a local .env file without external dependencies."""
    path = Path(env_path)
    values: dict[str, str] = {}
    if not path.is_file():
        return values

    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def apply_dotenv(env_path: Path | str = Path(".env")) -> None:
    """Export .env values to the process so every HOSTGUARD_* setting works (real env vars win)."""
    for key, val in load_dotenv_file(env_path).items():
        if val and not os.getenv(key):
            os.environ[key] = val


def _get_setting(key: str, dotenv_values: dict[str, str], default: str = "") -> str:
    env_val = os.getenv(key)
    if env_val is not None and env_val.strip() != "":
        return env_val.strip()
    return dotenv_values.get(key, default).strip()


def _detect_provider(dotenv_values: dict[str, str]) -> str:
    """Auto-detect provider from whichever API key the user supplied."""
    if _get_setting("AZURE_OPENAI_API_KEY", dotenv_values) and _get_setting("AZURE_OPENAI_ENDPOINT", dotenv_values):
        return "azure"
    if _get_setting("OPENAI_API_KEY", dotenv_values):
        return "openai"
    if _get_setting("ANTHROPIC_API_KEY", dotenv_values):
        return "anthropic"
    if _get_setting("GEMINI_API_KEY", dotenv_values) or _get_setting("GOOGLE_API_KEY", dotenv_values):
        return "gemini"
    if _get_setting("HOSTGUARD_AI_API_KEY", dotenv_values) and _get_setting("HOSTGUARD_AI_BASE_URL", dotenv_values):
        return "openai_compatible"
    if _get_setting("HOSTGUARD_AI_API_KEY", dotenv_values):
        return "openai"
    return "none"


def load_ai_config(
    provider: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    env_path: Path | str = Path(".env"),
) -> AIConfig:
    """Resolve AIConfig from explicit arguments -> environment variables -> .env file."""
    dotenv_values = load_dotenv_file(env_path)

    explicit_provider = (provider or _get_setting("HOSTGUARD_AI_PROVIDER", dotenv_values)).lower()
    if not explicit_provider or explicit_provider == "auto":
        resolved_provider = _detect_provider(dotenv_values)
    else:
        resolved_provider = explicit_provider

    if resolved_provider not in DEFAULT_MODELS:
        raise ValueError(
            f"Unsupported AI provider {resolved_provider!r}. "
            f"Supported: {', '.join(SUPPORTED_PROVIDERS)}"
        )

    if api_key:
        resolved_key = api_key.strip()
    elif resolved_provider == "azure":
        resolved_key = _get_setting("AZURE_OPENAI_API_KEY", dotenv_values) or _get_setting("HOSTGUARD_AI_API_KEY", dotenv_values)
    elif resolved_provider == "openai":
        resolved_key = _get_setting("OPENAI_API_KEY", dotenv_values) or _get_setting("HOSTGUARD_AI_API_KEY", dotenv_values)
    elif resolved_provider == "anthropic":
        resolved_key = _get_setting("ANTHROPIC_API_KEY", dotenv_values) or _get_setting("HOSTGUARD_AI_API_KEY", dotenv_values)
    elif resolved_provider == "gemini":
        resolved_key = (
            _get_setting("GEMINI_API_KEY", dotenv_values)
            or _get_setting("GOOGLE_API_KEY", dotenv_values)
            or _get_setting("HOSTGUARD_AI_API_KEY", dotenv_values)
        )
    elif resolved_provider == "openai_compatible":
        resolved_key = _get_setting("HOSTGUARD_AI_API_KEY", dotenv_values) or _get_setting("OPENAI_API_KEY", dotenv_values)
    else:
        resolved_key = ""

    if base_url:
        resolved_url = base_url.strip()
    elif resolved_provider == "azure":
        resolved_url = _get_setting("AZURE_OPENAI_ENDPOINT", dotenv_values)
    elif resolved_provider == "ollama":
        resolved_url = _get_setting("OLLAMA_BASE_URL", dotenv_values, "http://127.0.0.1:11434/v1")
    elif resolved_provider == "openai":
        resolved_url = _get_setting("OPENAI_BASE_URL", dotenv_values, "https://api.openai.com/v1")
    elif resolved_provider == "openai_compatible":
        resolved_url = _get_setting("HOSTGUARD_AI_BASE_URL", dotenv_values)
    else:
        resolved_url = ""

    azure_deployment = _get_setting("AZURE_OPENAI_DEPLOYMENT", dotenv_values)
    azure_api_version = _get_setting("AZURE_OPENAI_API_VERSION", dotenv_values, "2024-10-21")

    resolved_model = (
        (model or "").strip()
        or _get_setting("HOSTGUARD_AI_MODEL", dotenv_values)
        or (azure_deployment if resolved_provider == "azure" and azure_deployment else "")
        or DEFAULT_MODELS[resolved_provider]
    )

    if resolved_provider == "azure" and not azure_deployment:
        azure_deployment = resolved_model

    return AIConfig(
        provider=resolved_provider,
        model=resolved_model,
        api_key=resolved_key,
        base_url=resolved_url,
        azure_api_version=azure_api_version,
        azure_deployment=azure_deployment,
    )
