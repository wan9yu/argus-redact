"""Offline tests for configurable LLM provider/model plumbing.

No network calls: httpx.post is stubbed everywhere, and all API key reads are
monkeypatched/environment-only.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

from tests.benchmark import llm_providers as lp

_CLEAR_ENV = (
    "ARGUS_BENCH_PROVIDER",
    "ARGUS_BENCH_MODELS",
    "ARGUS_BENCH_BASE_URL",
    "ARGUS_BENCH_API_STYLE",
    "ARGUS_BENCH_API_KEY_ENV",
    "ARGUS_BENCH_JUDGE_MODEL",
    "ARGUS_BENCH_API_KEY",
    "OPENROUTER_API_KEY",
    "POE_API_KEY",
    "OPENCODE_GO_API_KEY",
    "DEEPSEEK_API_KEY",
    "QWEN_API_KEY",
    "DOUBAO_API_KEY",
)


def _clean_env(monkeypatch) -> None:
    for key in _CLEAR_ENV:
        monkeypatch.delenv(key, raising=False)


class _FakeResponse:
    def __init__(self, status_code: int = 200, data: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._data = data if data is not None else {}
        self.text = text

    def json(self) -> Any:
        return self._data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}: {self.text}")


def test_builtin_openrouter_and_poe_should_keep_original_labels_and_ids():
    def pairs(name: str) -> list[tuple[str, str]]:
        return [(m.label, m.model_id) for m in lp.BUILTIN_MODELS[name]]

    assert pairs("openrouter") == [
        ("GPT-5", "openai/gpt-5.5"),
        ("Claude-Opus-4.5", "anthropic/claude-opus-4.5"),
        ("Gemini-2.5-Pro", "google/gemini-2.5-pro"),
        ("GLM-4.5", "z-ai/glm-4.5"),
    ]
    assert pairs("poe") == [
        ("GPT-5", "GPT-5"),
        ("Claude-Opus-4.5", "Claude-Opus-4.5"),
        ("Gemini-2.5-Pro", "Gemini-2.5-Pro"),
        ("GLM-4.6", "GLM-4.6"),
    ]
    assert lp.BUILTIN_PROVIDERS["openrouter"].base_url == "https://openrouter.ai/api/v1"
    assert lp.BUILTIN_PROVIDERS["poe"].base_url == "https://api.poe.com/v1"


def test_builtin_opencode_go_should_define_free_models_and_session_header():
    spec = lp.BUILTIN_PROVIDERS["opencode-go"]
    assert spec.base_url == "https://opencode.ai/inference/go/openai/v1"
    assert spec.env_key == "OPENCODE_GO_API_KEY"
    assert spec.session_header == "x-opencode-session"
    assert spec.judge_model is None

    models = lp.BUILTIN_MODELS["opencode-go"]
    assert [(m.label, m.model_id) for m in models] == [
        ("Beam-Contributor", "beam-contributor"),
        ("Iceman-Contributor-Free", "iceman-contributor-free"),
        ("SubQ-Savant-1.4-Free", "subq-savant-1.4-free"),
    ]
    assert models[2].api_style == "openai-responses"
    assert models[0].api_style is None


def test_resolve_provider_should_default_to_openrouter(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider()
    assert spec.name == "openrouter"
    assert spec.env_key == "OPENROUTER_API_KEY"


def test_resolve_provider_should_prefer_cli_then_config_then_env_then_preset(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setenv("ARGUS_BENCH_PROVIDER", "poe")
    monkeypatch.setenv("ARGUS_BENCH_BASE_URL", "https://env.example/v1")
    cfg = {"provider": {"name": "openrouter", "base_url": "https://cfg.example/v1"}}

    from_cfg = lp.resolve_provider(config=cfg)
    assert from_cfg.name == "openrouter"
    assert from_cfg.base_url == "https://cfg.example/v1"

    from_cli = lp.resolve_provider("poe", base_url="https://cli.example/v1", config=cfg)
    assert from_cli.name == "poe"
    assert from_cli.base_url == "https://cli.example/v1"

    from_env = lp.resolve_provider(config={})
    assert from_env.name == "poe"
    assert from_env.base_url == "https://env.example/v1"


def test_resolve_provider_should_reject_unknown_provider_without_base_url(monkeypatch):
    _clean_env(monkeypatch)
    with pytest.raises(SystemExit, match="base_url"):
        lp.resolve_provider("my-custom-endpoint")


def test_resolve_provider_should_build_custom_provider_from_base_url(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider(
        "custom",
        base_url="https://llm.example/v1/",
        api_key_env="MY_KEY",
        api_style="openai-responses",
    )

    assert spec.name == "custom"
    assert spec.base_url == "https://llm.example/v1"
    assert spec.env_key == "MY_KEY"
    assert spec.api_style == "openai-responses"


def test_resolve_provider_should_default_custom_env_and_allow_keyless(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("local", base_url="http://localhost:9000/v1")
    assert spec.env_key == "ARGUS_BENCH_API_KEY"
    keyless = lp.resolve_provider("local", base_url="http://localhost:9000/v1", api_key_env="")
    assert keyless.env_key is None


def test_resolve_provider_should_reject_invalid_api_style(monkeypatch):
    _clean_env(monkeypatch)
    with pytest.raises(SystemExit, match="api_style"):
        lp.resolve_provider("openrouter", api_style="grpc")


def test_config_file_should_load_json_and_reject_bad_shapes(tmp_path):
    cfg_path = tmp_path / "bench.json"
    cfg_path.write_text(
        json.dumps(
            {
                "provider": {
                    "name": "custom",
                    "base_url": "https://x.example/v1",
                    "headers": {"X-Custom": "1"},
                    "session_header": "x-session",
                },
                "models": [{"label": "A", "id": "a-1"}],
            }
        ),
        encoding="utf-8",
    )
    cfg = lp.load_config(cfg_path)
    spec = lp.resolve_provider(config=cfg)
    assert spec.default_headers == {"X-Custom": "1"}
    assert spec.session_header == "x-session"

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(SystemExit, match="not valid JSON"):
        lp.load_config(bad)

    array = tmp_path / "array.json"
    array.write_text("[]", encoding="utf-8")
    with pytest.raises(SystemExit, match="JSON object"):
        lp.load_config(array)


def test_resolve_models_should_use_provider_preset_by_default(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("opencode-go")
    models = lp.resolve_models(spec)
    assert [m.label for m in models] == [
        "Beam-Contributor",
        "Iceman-Contributor-Free",
        "SubQ-Savant-1.4-Free",
    ]


def test_resolve_models_should_accept_labels_ids_and_label_equals_id(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("openrouter")
    models = lp.resolve_models(spec, ["GPT-5", "z-ai/glm-4.5", "Mine=custom/model"])
    assert [(m.label, m.model_id) for m in models] == [
        ("GPT-5", "openai/gpt-5.5"),
        ("GLM-4.5", "z-ai/glm-4.5"),
        ("Mine", "custom/model"),
    ]


def test_resolve_models_should_reject_duplicate_labels(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("openrouter")
    with pytest.raises(SystemExit, match="duplicate model labels"):
        lp.resolve_models(spec, ["GPT-5", "GPT-5=other/model"])


def test_resolve_models_should_use_config_models_with_api_style(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("custom", base_url="https://example.test/v1", api_key_env="")
    cfg = {
        "models": [
            {"label": "Chatty", "id": "chat-1"},
            {"label": "Thinky", "id": "think-1", "api_style": "openai-responses"},
        ]
    }

    models = lp.resolve_models(spec, config=cfg)
    assert [(m.label, m.model_id, m.api_style) for m in models] == [
        ("Chatty", "chat-1", None),
        ("Thinky", "think-1", "openai-responses"),
    ]


def test_resolve_models_should_require_models_for_custom_provider(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("custom", base_url="https://example.test/v1")
    with pytest.raises(SystemExit, match="no preset models"):
        lp.resolve_models(spec)


def test_resolve_models_should_read_env_selector(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setenv("ARGUS_BENCH_MODELS", "Beam-Contributor,Custom=custom-1")
    spec = lp.resolve_provider("opencode-go")
    models = lp.resolve_models(spec)
    assert [(m.label, m.model_id) for m in models] == [
        ("Beam-Contributor", "beam-contributor"),
        ("Custom", "custom-1"),
    ]


def test_resolve_judge_should_use_provider_defaults_with_optional_none(monkeypatch):
    _clean_env(monkeypatch)
    or_judge = lp.resolve_judge(lp.resolve_provider("openrouter"))
    poe_judge = lp.resolve_judge(lp.resolve_provider("poe"))
    assert or_judge is not None and or_judge.model_id == "openai/gpt-5.5"
    assert poe_judge is not None and poe_judge.model_id == "GPT-5"
    assert lp.resolve_judge(lp.resolve_provider("opencode-go")) is None


def test_resolve_judge_should_prefer_cli_then_config_then_env(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("openrouter")
    monkeypatch.setenv("ARGUS_BENCH_JUDGE_MODEL", "env-judge")
    cfg = {"judge_model": "cfg-judge"}

    cli_judge = lp.resolve_judge(spec, "cli-judge", config=cfg)
    cfg_judge = lp.resolve_judge(spec, config=cfg)
    env_judge = lp.resolve_judge(spec, config={})
    assert cli_judge is not None and cli_judge.model_id == "cli-judge"
    assert cfg_judge is not None and cfg_judge.model_id == "cfg-judge"
    assert env_judge is not None and env_judge.model_id == "env-judge"
    cfg_obj = {"judge_model": {"label": "J", "id": "j-1", "api_style": "openai-responses"}}
    judge = lp.resolve_judge(spec, config=cfg_obj)
    assert judge is not None
    assert (judge.label, judge.model_id, judge.api_style) == ("J", "j-1", "openai-responses")


def test_resolve_api_key_should_use_argument_then_env_then_empty(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("opencode-go")
    assert lp.resolve_api_key(spec) == ""
    monkeypatch.setenv("OPENCODE_GO_API_KEY", "env-key")
    assert lp.resolve_api_key(spec) == "env-key"
    assert lp.resolve_api_key(spec, "explicit-key") == "explicit-key"


def test_resolve_api_key_should_not_read_dotfile_zshrc(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    (tmp_path / ".zshrc").write_text('export OPENCODE_GO_API_KEY="dotfile-key"\n', encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))
    spec = lp.resolve_provider("opencode-go")
    assert lp.resolve_api_key(spec) == ""


def test_llm_client_headers_should_include_bearer_and_one_session_uuid(monkeypatch):
    _clean_env(monkeypatch)
    spec = lp.resolve_provider("opencode-go")
    client = lp.LLMClient(spec, "secret-key")
    h1 = client.headers()
    h2 = client.headers()
    assert h1["Authorization"] == "Bearer secret-key"
    assert h1["x-opencode-client"] == "argus-redact-benchmark"
    sid = h1["x-opencode-session"]
    assert uuid.UUID(sid)  # valid hex uuid
    assert h2["x-opencode-session"] == sid

    assert lp.LLMClient(spec, "secret-key").headers()["x-opencode-session"] != sid
    assert "Authorization" not in lp.LLMClient(spec, "").headers()


def test_endpoint_url_should_append_api_paths_and_accept_full_endpoints():
    assert (
        lp.endpoint_url("https://x.test/v1", "openai-chat") == "https://x.test/v1/chat/completions"
    )
    assert (
        lp.endpoint_url("https://x.test/v1/", "openai-responses") == "https://x.test/v1/responses"
    )

    assert (
        lp.endpoint_url("https://x.test/v1/chat/completions", "openai-chat")
        == "https://x.test/v1/chat/completions"
    )
    assert (
        lp.endpoint_url("https://x.test/v1/responses", "openai-responses")
        == "https://x.test/v1/responses"
    )

    with pytest.raises(SystemExit, match="openai-chat"):
        lp.endpoint_url("https://x.test/v1/responses", "openai-chat")
    with pytest.raises(SystemExit, match="openai-responses"):
        lp.endpoint_url("https://x.test/v1/chat/completions", "openai-responses")


def test_call_llm_chat_should_post_payload_and_extract_content(monkeypatch):
    _clean_env(monkeypatch)
    captured: dict[str, Any] = {}

    def fake_post(url, *, headers, json, timeout):
        captured.update(url=url, headers=headers, json=json, timeout=timeout)
        return _FakeResponse(data={"choices": [{"message": {"content": "hello"}}]})

    monkeypatch.setattr("httpx.post", fake_post)
    spec = lp.resolve_provider("opencode-go")
    client = lp.LLMClient(spec, "key")
    model = lp.ModelSpec("Beam", "beam-contributor")
    out = lp.call_llm(client, model, "SYS", "USER", timeout=12.0)
    assert out == "hello"
    assert captured["url"] == "https://opencode.ai/inference/go/openai/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer key"
    assert captured["headers"]["x-opencode-session"] == client.session_id
    assert captured["json"]["model"] == "beam-contributor"
    assert captured["json"]["max_tokens"] == 1024
    assert captured["json"]["temperature"] == 0
    assert captured["json"]["messages"] == [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "USER"},
    ]
    assert captured["timeout"] == 12.0


def test_call_llm_chat_should_return_empty_when_content_is_null(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setattr(
        "httpx.post",
        lambda *a, **k: _FakeResponse(data={"choices": [{"message": {"content": None}}]}),
    )
    client = lp.LLMClient(lp.resolve_provider("openrouter"), "key")
    assert lp.call_llm(client, lp.ModelSpec("M", "m"), "", "u") == ""


def test_call_llm_responses_should_extract_message_output_text(monkeypatch):
    _clean_env(monkeypatch)
    captured: dict[str, Any] = {}

    def fake_post(url, *, headers, json, timeout):
        captured.update(url=url, headers=headers, json=json)
        return _FakeResponse(
            data={
                "output": [
                    {"type": "reasoning", "summary": []},
                    {
                        "type": "message",
                        "content": [
                            {"type": "output_text", "text": "上海"},
                            {"type": "output_text", "text": "天气"},
                        ],
                    },
                    {"type": "message", "content": [{"type": "refusal", "text": "x"}]},
                ]
            }
        )

    monkeypatch.setattr("httpx.post", fake_post)
    client = lp.LLMClient(lp.resolve_provider("opencode-go"), "key")
    model = lp.ModelSpec("SubQ", "subq-savant-1.4-free", api_style="openai-responses")
    assert lp.call_llm(client, model, "", "USER") == "上海天气"
    assert captured["url"] == "https://opencode.ai/inference/go/openai/v1/responses"
    assert captured["json"] == {
        "model": "subq-savant-1.4-free",
        "input": "USER",
        "max_output_tokens": 1024,
    }


def test_call_llm_should_raise_on_non_200_instead_of_returning_error_text(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setattr(
        "httpx.post",
        lambda *a, **k: _FakeResponse(status_code=429, text="rate limited"),
    )
    client = lp.LLMClient(lp.resolve_provider("openrouter"), "key")
    with pytest.raises(lp.LLMError, match="429"):
        lp.call_llm(client, lp.ModelSpec("M", "m"), "", "u")


def test_format_providers_should_list_builtins_without_secrets(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setenv("OPENCODE_GO_API_KEY", "super-secret")
    out = lp.format_providers()
    assert "opencode-go:" in out
    assert "OPENCODE_GO_API_KEY" in out
    assert "beam-contributor" in out
    assert "x-opencode-session" in out
    assert "super-secret" not in out


# ── reid_eval compatibility (must remain untouched/legacy) ───────────────────


def test_reid_providers_should_keep_legacy_shape_and_exclude_opencode_go(monkeypatch):
    _clean_env(monkeypatch)
    from tests.benchmark import reid_eval

    assert set(reid_eval.PROVIDERS) == {
        "deepseek",
        "qwen",
        "doubao",
        "openrouter",
        "poe",
        "ollama",
    }
    assert "opencode-go" not in reid_eval.PROVIDERS
    for value in reid_eval.PROVIDERS.values():
        assert len(value) == 3
        url, _model, env_or_none = value
        assert url.startswith("http")
        assert env_or_none is None or isinstance(env_or_none, str)


def test_reid_resolve_provider_auto_should_not_select_opencode_go(monkeypatch):
    _clean_env(monkeypatch)
    from tests.benchmark import reid_eval

    monkeypatch.setenv("OPENCODE_GO_API_KEY", "only-this-key")
    label, _url, _model, _key = reid_eval.resolve_provider(None)
    assert label != "opencode-go"
    assert label == "ollama"


def test_reid_call_llm_should_keep_full_url_and_20_token_cap(monkeypatch):
    _clean_env(monkeypatch)
    from tests.benchmark import reid_eval

    captured: dict[str, Any] = {}

    def fake_post(url, *, headers, json, timeout):
        captured.update(url=url, headers=headers, json=json)
        return _FakeResponse(data={"choices": [{"message": {"content": "2"}}]})

    monkeypatch.setattr("httpx.post", fake_post)
    out = reid_eval.call_llm(
        "https://api.deepseek.com/chat/completions", "deepseek-chat", "k", "S", "U"
    )
    assert out == "2"
    assert captured["url"] == "https://api.deepseek.com/chat/completions"
    assert captured["json"]["max_tokens"] == 20
    assert "x-opencode-session" not in captured["headers"]


# ── legacy PoE helper tests (fail-fast / no dotfile key scraping) ────────────


def test_poe_query_should_fail_instead_of_returning_error_string(monkeypatch):
    from tests.benchmark import test_prvl_multi_llm as legacy

    monkeypatch.setattr(
        "httpx.post",
        lambda *a, **k: _FakeResponse(status_code=429, text="rate limited"),
    )
    with pytest.raises(RuntimeError, match="429"):
        legacy._query_poe("prompt", "GPT-4o", "key")


def test_poe_key_should_read_env_only_and_ignore_zshrc(monkeypatch, tmp_path):
    from tests.benchmark import test_prvl_multi_llm as legacy

    _clean_env(monkeypatch)
    (tmp_path / ".zshrc").write_text('export POE_API_KEY="from-file"\n', encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))
    assert legacy._get_poe_key() == ""
    monkeypatch.setenv("POE_API_KEY", "from-env")
    assert legacy._get_poe_key() == "from-env"


def test_call_llm_error_body_should_redact_api_key(monkeypatch):
    _clean_env(monkeypatch)
    secret = "sk-super-secret-key"
    monkeypatch.setattr(
        "httpx.post",
        lambda *a, **k: _FakeResponse(
            status_code=401, text=f"invalid api key: {secret} (header echoed)"
        ),
    )
    client = lp.LLMClient(lp.resolve_provider("openrouter"), secret)

    with pytest.raises(lp.LLMError) as excinfo:
        lp.call_llm(client, lp.ModelSpec("M", "m"), "", "u")

    message = str(excinfo.value)
    assert secret not in message
    assert "***" in message and "401" in message
