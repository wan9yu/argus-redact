"""Configurable LLM provider/model plumbing shared by benchmark runners.

The benchmarks need to talk to many LLM backends without hard-coding a private
provider table into each runner. This module provides:

- ``ProviderSpec`` (endpoint, API style, env var holding the key, headers,
  optional per-run session header, default judge model) and ``ModelSpec``
  (paper-facing label + exact provider model id + optional API-style override).
- Built-in provider presets (openrouter, poe, opencode-go) and default model
  lists for the PRvL benchmark.
- A tiny resolver for CLI > config JSON > env > preset precedence, plus
  ``--list-providers``/``--dry-run`` friendly formatters.
- ``LLMClient`` + ``call_llm`` supporting both OpenAI-compatible chat
  completions (``/chat/completions``) and the Responses API (``/responses``).

Security/configuration contracts:

- API keys come ONLY from an explicit argument or an environment variable named
  by ``ProviderSpec.env_key``. This module never reads auth files or dotfiles.
- The key is never serialized into snapshots; callers must record only
  provider/model names, endpoints, and aggregate metrics.
- A provider whose ``session_header`` is set gets one fresh UUID per
  ``LLMClient`` (i.e. per run), sent on every request. That is what opencode-go
  requires (missing ``x-opencode-session`` -> HTTP 400 MissingSessionID).
- Set ``env_key=None`` / ``api_key_env=""`` for a keyless local endpoint.

Config JSON example (no secrets; only the *name* of the env var)::

    {
      "provider": {
        "name": "custom",
        "base_url": "https://example.test/v1",
        "api_style": "openai-chat",
        "api_key_env": "MY_LLM_KEY"
      },
      "models": [
        {"label": "My-Model", "id": "model-a"},
        {"label": "My-Reasoner", "id": "model-b", "api_style": "openai-responses"}
      ],
      "judge_model": "model-a"
    }

Environment conveniences (lower precedence than CLI/config):
``ARGUS_BENCH_PROVIDER``, ``ARGUS_BENCH_MODELS``, ``ARGUS_BENCH_BASE_URL``,
``ARGUS_BENCH_API_STYLE``, ``ARGUS_BENCH_API_KEY_ENV``,
``ARGUS_BENCH_JUDGE_MODEL``.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

ApiStyle = Literal["openai-chat", "openai-responses"]
API_STYLES: tuple[str, ...] = ("openai-chat", "openai-responses")

DEFAULT_REQUEST_MAX_TOKENS = 1024


class LLMError(RuntimeError):
    """Non-200 response (or transport failure surfaced by the caller) from an LLM endpoint."""


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    base_url: str
    api_style: ApiStyle = "openai-chat"
    env_key: str | None = None
    default_model: str | None = None
    default_headers: Mapping[str, str] = field(default_factory=dict)
    session_header: str | None = None
    judge_model: str | None = None


@dataclass(frozen=True)
class ModelSpec:
    label: str
    model_id: str
    api_style: ApiStyle | None = None

    def effective_api_style(self, provider: ProviderSpec) -> ApiStyle:
        return self.api_style or provider.api_style


# ── Built-in presets ────────────────────────────────────────────────────────

_OPENROUTER_MODELS: list[ModelSpec] = [
    ModelSpec("GPT-5", "openai/gpt-5.5"),
    ModelSpec("Claude-Opus-4.5", "anthropic/claude-opus-4.5"),
    ModelSpec("Gemini-2.5-Pro", "google/gemini-2.5-pro"),
    ModelSpec("GLM-4.5", "z-ai/glm-4.5"),
]

_POE_MODELS: list[ModelSpec] = [
    ModelSpec("GPT-5", "GPT-5"),
    ModelSpec("Claude-Opus-4.5", "Claude-Opus-4.5"),
    ModelSpec("Gemini-2.5-Pro", "Gemini-2.5-Pro"),
    ModelSpec("GLM-4.6", "GLM-4.6"),
]

# opencode-go zero-cost models available at implementation time (2026-12-19).
# Catalog/pricing is provider-controlled and may change; --list-providers and
# --dry-run always show the configured ids.
_OPENCODE_GO_MODELS: list[ModelSpec] = [
    ModelSpec("Beam-Contributor", "beam-contributor"),
    ModelSpec("Iceman-Contributor-Free", "iceman-contributor-free"),
    ModelSpec("SubQ-Savant-1.4-Free", "subq-savant-1.4-free", api_style="openai-responses"),
]

BUILTIN_PROVIDERS: dict[str, ProviderSpec] = {
    "openrouter": ProviderSpec(
        name="openrouter",
        base_url="https://openrouter.ai/api/v1",
        env_key="OPENROUTER_API_KEY",
        default_model="openai/gpt-5.5",
        judge_model="openai/gpt-5.5",
    ),
    "poe": ProviderSpec(
        name="poe",
        base_url="https://api.poe.com/v1",
        env_key="POE_API_KEY",
        default_model="GPT-5",
        judge_model="GPT-5",
    ),
    "opencode-go": ProviderSpec(
        name="opencode-go",
        base_url="https://opencode.ai/inference/go/openai/v1",
        env_key="OPENCODE_GO_API_KEY",
        default_model="beam-contributor",
        default_headers={"x-opencode-client": "argus-redact-benchmark"},
        session_header="x-opencode-session",
        judge_model=None,  # free models are not used as judges
    ),
}

BUILTIN_MODELS: dict[str, list[ModelSpec]] = {
    "openrouter": _OPENROUTER_MODELS,
    "poe": _POE_MODELS,
    "opencode-go": _OPENCODE_GO_MODELS,
}


def _validate_api_style(value: str, *, what: str) -> ApiStyle:
    if value not in API_STYLES:
        raise SystemExit(f"{what} must be one of {list(API_STYLES)}, got {value!r}")
    return value  # type: ignore[return-value]


def load_config(config: str | Path | Mapping[str, Any] | None) -> dict[str, Any]:
    """Load a JSON benchmark config (path or mapping). Empty/None -> {}."""
    if config is None:
        return {}
    if isinstance(config, Mapping):
        data: Any = dict(config)
    else:
        path = Path(config)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise SystemExit(f"cannot read config {path}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise SystemExit(f"config {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit("benchmark config must be a JSON object")
    return data


def _config_provider_section(config: Mapping[str, Any]) -> dict[str, Any]:
    raw = config.get("provider")
    if raw is None:
        return {}
    if isinstance(raw, str):
        return {"name": raw}
    if isinstance(raw, Mapping):
        return dict(raw)
    raise SystemExit("config.provider must be a provider name or an object")


def resolve_provider(
    provider: str | None = None,
    *,
    base_url: str | None = None,
    api_style: str | None = None,
    api_key_env: str | None = None,
    config: Mapping[str, Any] | None = None,
) -> ProviderSpec:
    """Resolve the effective provider from CLI > config > env > built-in preset.

    Unknown provider names require ``base_url`` (CLI/config/env) and create a
    custom provider; their key env defaults to ``ARGUS_BENCH_API_KEY`` unless
    overridden (``api_key_env=""`` disables auth for a keyless local endpoint).
    """
    cfg = dict(config or {})
    prov_cfg = _config_provider_section(cfg)
    name = (
        provider or prov_cfg.get("name") or os.environ.get("ARGUS_BENCH_PROVIDER") or "openrouter"
    )
    if not isinstance(name, str) or not name.strip():
        raise SystemExit("provider name must be a non-empty string")
    name = name.strip()
    builtin = BUILTIN_PROVIDERS.get(name)

    def pick(cli_value: Any, cfg_key: str, env_name: str | None, attr: str, default: Any) -> Any:
        if cli_value is not None:
            return cli_value
        if cfg_key in prov_cfg:
            return prov_cfg[cfg_key]
        if env_name and os.environ.get(env_name):
            return os.environ[env_name]
        if builtin is not None:
            return getattr(builtin, attr)
        return default

    resolved_base = pick(base_url, "base_url", "ARGUS_BENCH_BASE_URL", "base_url", None)
    if not resolved_base or not isinstance(resolved_base, str):
        raise SystemExit(
            f"provider {name!r} has no base_url; pass --base-url or set config.provider.base_url "
            f"(known providers: {', '.join(sorted(BUILTIN_PROVIDERS))})"
        )

    resolved_style = pick(
        api_style, "api_style", "ARGUS_BENCH_API_STYLE", "api_style", "openai-chat"
    )
    resolved_style = _validate_api_style(str(resolved_style), what="api_style")

    # Command-line/env/config spellings for the key-env name.
    env_name = api_key_env
    if env_name is None:
        if "api_key_env" in prov_cfg:
            env_name = prov_cfg.get("api_key_env")
        elif "env_key" in prov_cfg:
            env_name = prov_cfg.get("env_key")
        elif os.environ.get("ARGUS_BENCH_API_KEY_ENV"):
            env_name = os.environ.get("ARGUS_BENCH_API_KEY_ENV")
        elif builtin is not None:
            env_name = builtin.env_key
        else:
            env_name = "ARGUS_BENCH_API_KEY"
    if env_name is not None and not isinstance(env_name, str):
        raise SystemExit("api_key_env must be a string (empty string disables auth)")
    resolved_env_key: str | None = env_name or None  # "" -> None = keyless

    headers: dict[str, str] = dict(builtin.default_headers) if builtin else {}
    cfg_headers = prov_cfg.get("headers")
    if cfg_headers is not None:
        if not isinstance(cfg_headers, Mapping):
            raise SystemExit("config.provider.headers must be an object")
        headers.update({str(k): str(v) for k, v in cfg_headers.items()})

    session_header = (
        pick(None, "session_header", None, "session_header", None)
        if "session_header" in prov_cfg or builtin is not None
        else None
    )
    if session_header is not None and not isinstance(session_header, str):
        raise SystemExit("session_header must be a string or null")

    default_model = pick(None, "default_model", None, "default_model", None)
    judge_model = pick(None, "judge_model", None, "judge_model", None)

    return ProviderSpec(
        name=name,
        base_url=resolved_base.rstrip("/"),
        api_style=resolved_style,
        env_key=resolved_env_key,
        default_model=str(default_model) if default_model else None,
        default_headers=headers,
        session_header=session_header or None,
        judge_model=str(judge_model) if judge_model else None,
    )


def _parse_model_entry(
    entry: str | Mapping[str, Any],
    provider: ProviderSpec,
    preset_by_label: Mapping[str, ModelSpec],
    preset_by_id: Mapping[str, ModelSpec],
) -> ModelSpec:
    if isinstance(entry, Mapping):
        model_id = entry.get("id", entry.get("model_id"))
        if not isinstance(model_id, str) or not model_id.strip():
            raise SystemExit(f"config model entry needs a string 'id': {entry!r}")
        label = entry.get("label", model_id)
        if not isinstance(label, str) or not label.strip():
            raise SystemExit(f"config model 'label' must be a non-empty string: {entry!r}")
        style = entry.get("api_style")
        if style is not None:
            style = _validate_api_style(str(style), what=f"models[{label!r}].api_style")
        return ModelSpec(label=label.strip(), model_id=model_id.strip(), api_style=style)

    if not isinstance(entry, str):
        raise SystemExit(f"model selector must be a string or object, got {type(entry).__name__}")
    token = entry.strip()
    if not token:
        raise SystemExit("empty model selector")
    if "=" in token:
        label, _, model_id = token.partition("=")
        label, model_id = label.strip(), model_id.strip()
        if not label or not model_id:
            raise SystemExit(f"invalid model selector {entry!r}; expected label=model_id")
        return ModelSpec(label=label, model_id=model_id)
    if token in preset_by_label:
        return preset_by_label[token]
    if token in preset_by_id:
        return preset_by_id[token]
    return ModelSpec(label=token, model_id=token)


def resolve_models(
    provider: ProviderSpec,
    selectors: str | Sequence[str] | None = None,
    *,
    config: Mapping[str, Any] | None = None,
    presets: Mapping[str, list[ModelSpec]] | None = None,
) -> list[ModelSpec]:
    """Resolve the models for a run from CLI > config > env > provider preset."""
    cfg = dict(config or {})
    preset_map = BUILTIN_MODELS if presets is None else presets
    preset_specs = list(preset_map.get(provider.name, []))
    preset_by_label = {m.label: m for m in preset_specs}
    preset_by_id = {m.model_id: m for m in preset_specs}

    raw_entries: list[str | Mapping[str, Any]] | None = None
    source = "preset"
    if selectors is not None:
        source = "cli"
        if isinstance(selectors, str):
            raw_entries = [s.strip() for s in selectors.split(",") if s.strip()]
        else:
            raw_entries = list(selectors)
    elif "models" in cfg and cfg["models"] is not None:
        source = "config"
        raw_models = cfg["models"]
        if isinstance(raw_models, str):
            raw_entries = [s.strip() for s in raw_models.split(",") if s.strip()]
        elif isinstance(raw_models, Sequence):
            raw_entries = list(raw_models)
        else:
            raise SystemExit("config.models must be a list or comma-separated string")
    elif os.environ.get("ARGUS_BENCH_MODELS"):
        source = "env"
        raw_entries = [s.strip() for s in os.environ["ARGUS_BENCH_MODELS"].split(",") if s.strip()]

    if raw_entries is None:
        if not preset_specs:
            raise SystemExit(
                f"provider {provider.name!r} has no preset models; pass --models label=id,... "
                "or set config.models"
            )
        models = preset_specs
    else:
        if not raw_entries:
            raise SystemExit(f"no models resolved from {source}; pass --models or config.models")
        models = [
            _parse_model_entry(entry, provider, preset_by_label, preset_by_id)
            for entry in raw_entries
        ]
    if not models:
        raise SystemExit("no models resolved; provide --models or config.models")
    labels = [m.label for m in models]
    if len(set(labels)) != len(labels):
        raise SystemExit(f"duplicate model labels in selection: {labels}")
    return models


def resolve_judge(
    provider: ProviderSpec,
    judge_model: str | Mapping[str, Any] | None = None,
    *,
    config: Mapping[str, Any] | None = None,
) -> ModelSpec | None:
    """Resolve the LLM-judge model (CLI > config.judge_model > env > provider preset)."""
    cfg = dict(config or {})
    choice: str | Mapping[str, Any] | None = judge_model
    if choice is None:
        choice = cfg.get("judge_model")
    if choice is None:
        choice = os.environ.get("ARGUS_BENCH_JUDGE_MODEL") or provider.judge_model
    if choice is None or choice == "":
        return None
    if isinstance(choice, Mapping):
        model_id = choice.get("id", choice.get("model_id"))
        if not isinstance(model_id, str) or not model_id.strip():
            raise SystemExit(f"judge_model object needs 'id': {choice!r}")
        style = choice.get("api_style")
        if style is not None:
            style = _validate_api_style(str(style), what="judge_model.api_style")
        return ModelSpec(
            label=str(choice.get("label", model_id)), model_id=model_id, api_style=style
        )
    if not isinstance(choice, str) or not choice.strip():
        raise SystemExit("judge_model must be a non-empty string")
    # Preset labels resolve to their exact ids; raw ids are accepted as-is.
    for preset in BUILTIN_MODELS.get(provider.name, []):
        if choice in (preset.label, preset.model_id):
            return preset
    return ModelSpec(label=choice.strip(), model_id=choice.strip(), api_style=provider.api_style)


def resolve_api_key(provider: ProviderSpec, api_key: str | None = None) -> str:
    """Resolve the API key from explicit argument or ``provider.env_key`` env var only."""
    if api_key is not None:
        return api_key
    if provider.env_key:
        return os.environ.get(provider.env_key, "")
    return ""


class LLMClient:
    """Per-run HTTP client state: key + provider headers + one session UUID."""

    def __init__(self, provider: ProviderSpec, api_key: str = "") -> None:
        self.provider = provider
        self.api_key = api_key
        self.session_id: str | None = uuid.uuid4().hex if provider.session_header else None

    def headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        headers.update(self.provider.default_headers)
        if self.provider.session_header and self.session_id:
            headers[self.provider.session_header] = self.session_id
        return headers


def endpoint_url(base_url: str, api_style: ApiStyle) -> str:
    """Append the API path to a root base_url; accept an already-complete endpoint."""
    url = base_url.rstrip("/")
    if api_style == "openai-chat":
        if url.endswith("/chat/completions"):
            return url
        if url.endswith("/responses"):
            raise SystemExit(
                f"base_url {base_url!r} ends with /responses but api_style is openai-chat"
            )
        return f"{url}/chat/completions"
    if url.endswith("/responses"):
        return url
    if url.endswith("/chat/completions"):
        raise SystemExit(
            f"base_url {base_url!r} ends with /chat/completions but api_style is openai-responses"
        )
    return f"{url}/responses"


def _extract_chat_content(data: Any) -> str:
    try:
        content = data["choices"][0]["message"].get("content")
    except (KeyError, IndexError, TypeError, AttributeError):
        return ""
    return content if isinstance(content, str) else ""


def _extract_responses_content(data: Any) -> str:
    parts: list[str] = []
    output = data.get("output") if isinstance(data, dict) else None
    if not isinstance(output, list):
        return ""
    for item in output:
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        content = item.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict) or block.get("type") != "output_text":
                continue
            text = block.get("text")
            if isinstance(text, str):
                parts.append(text)
    return "".join(parts)


def call_llm(
    client: LLMClient,
    model: ModelSpec,
    system: str,
    user: str,
    timeout: float = 60.0,
    max_tokens: int = DEFAULT_REQUEST_MAX_TOKENS,
) -> str:
    """Single LLM call over chat completions or the Responses API.

    Non-200 responses raise ``LLMError`` (never a synthetic "error string" that
    a downstream metric could mistake for model output). A null/absent content
    field is a legitimate empty answer and returns ``""``.
    """
    import httpx

    style = model.effective_api_style(client.provider)
    url = endpoint_url(client.provider.base_url, style)
    headers = client.headers()
    if style == "openai-chat":
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": user})
        payload: dict[str, Any] = {
            "model": model.model_id,
            "messages": messages,
            "temperature": 0,
            "max_tokens": max_tokens,
        }
    else:
        payload = {
            "model": model.model_id,
            "input": user,
            "max_output_tokens": max_tokens,
        }
        if system:
            payload["instructions"] = system

    resp = httpx.post(url, headers=headers, json=payload, timeout=timeout)
    if resp.status_code != 200:
        body = resp.text[:300]
        if client.api_key:
            body = body.replace(client.api_key, "***")
        raise LLMError(f"HTTP {resp.status_code} from {client.provider.name} ({url}): {body}")
    data = resp.json()
    if style == "openai-chat":
        return _extract_chat_content(data)
    return _extract_responses_content(data)


def format_providers() -> str:
    """Human-readable built-in provider/model list (no secrets, no network)."""
    lines: list[str] = []
    for name in sorted(BUILTIN_PROVIDERS):
        spec = BUILTIN_PROVIDERS[name]
        lines.append(f"{name}:")
        lines.append(f"  base_url: {spec.base_url}")
        lines.append(f"  api_style: {spec.api_style}")
        lines.append(f"  api_key_env: {spec.env_key or '(none)'}")
        if spec.session_header:
            lines.append(f"  session_header: {spec.session_header} (uuid per run)")
        if spec.judge_model:
            lines.append(f"  judge_model: {spec.judge_model}")
        models = BUILTIN_MODELS.get(name, [])
        if models:
            lines.append("  models:")
            for m in models:
                style = m.api_style or spec.api_style
                lines.append(f"    {m.label} -> {m.model_id} [{style}]")
        else:
            lines.append("  models: (none - pass --models label=id,...)")
    return "\n".join(lines)
