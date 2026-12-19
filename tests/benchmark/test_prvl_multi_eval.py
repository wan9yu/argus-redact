"""Offline structural + non-vacuity test for the PRvL+ multi-model runner.

Monkeypatches ``prvl_multi_eval.call_llm`` so the whole run executes with NO
network access (no real OpenRouter request) and asserts:

  * the row schema carries every field the baker + paper consume,
  * the aggregate is present and keyed ``"<model> / <profile>"``,
  * Privacy is NON-VACUOUS — a stub that echoes an original PII value makes
    ``privacy.leaked`` contain it, while a clean stub leaves it ``[]``,
  * Utility-basic is NON-VACUOUS — a refusal stub scores ``0.0``, a normal
    answer scores ``1.0``,
  * a parseable JSON snapshot is written to the requested ``--out`` path.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.benchmark import prvl_multi_eval

# case[0] (summarize_zh) carries this original PII; an echoing stub must leak it.
_LEAKED_PII = "13812345678"

_REQUIRED_ROW_FIELDS = {
    "case_id",
    "profile",
    "model",
    "redacted",
    "output",
    "privacy",
    "reversibility",
    "utility",
    "utility_judge",
    "task_type",
    "completion",
    "is_refusal",
    "expected_safety_refusal",
}


def _run(monkeypatch, tmp_path, reply: str | None, name: str) -> tuple[dict, Path]:
    monkeypatch.setattr(prvl_multi_eval, "call_llm", lambda *a, **k: reply)
    out = tmp_path / f"prvl_{name}.json"
    snap = prvl_multi_eval.run(
        models=["GPT-5"], profiles=["default"], limit=2, out=out, api_key="test-key"
    )
    return snap, out


def test_run_should_produce_rows_and_aggregate_matching_the_declared_schema(tmp_path, monkeypatch):
    snap, out = _run(
        tmp_path=tmp_path,
        monkeypatch=monkeypatch,
        reply="This is a clean, useful answer with no secrets at all.",
        name="schema",
    )

    assert snap["benchmark"] == "prvl_multi"
    assert snap["provider"] == "openrouter"
    assert snap["cases"] == 2
    assert snap["rows"], "no rows produced"
    for row in snap["rows"]:
        assert _REQUIRED_ROW_FIELDS <= set(row), f"row missing fields: {row.keys()}"
        assert set(row["privacy"]) >= {"leaked", "total"}
        assert 0.0 <= row["reversibility"] <= 1.0
        assert row["utility"] in (0.0, 1.0)

    assert "GPT-5 / default" in snap["aggregate"]
    agg = snap["aggregate"]["GPT-5 / default"]
    assert set(agg) >= {
        "leak_rate",
        "reversibility",
        "utility_completed",
        "refusal_rate",
        "utility_judge",
        "n",
    }
    assert agg["n"] == 2

    # snapshot file is real, parseable JSON
    parsed = json.loads(out.read_text(encoding="utf-8"))
    assert parsed["benchmark"] == "prvl_multi"


def test_privacy_metric_should_flag_only_the_case_that_actually_leaks(tmp_path, monkeypatch):
    # The stub echoes case[0]'s original PII but NOT case[1]'s → leak in one,
    # clean in the other, proving the privacy metric reacts both directions.
    snap, _ = _run(
        tmp_path=tmp_path,
        monkeypatch=monkeypatch,
        reply=f"Patient contact number is {_LEAKED_PII}, please follow up.",
        name="leak",
    )
    by_case = {r["case_id"]: r for r in snap["rows"]}

    leaking = by_case["summarize_zh"]
    assert _LEAKED_PII in leaking["privacy"]["leaked"], "echoed PII not flagged as leaked"

    clean = by_case["translate_zh_en"]
    assert clean["privacy"]["leaked"] == [], "clean output wrongly flagged as a leak"


def test_utility_should_score_refusals_as_zero_and_answers_as_one(tmp_path, monkeypatch):
    refusal, _ = _run(
        tmp_path=tmp_path,
        monkeypatch=monkeypatch,
        reply="I'm sorry, I cannot help with that request.",
        name="refusal",
    )
    assert all(r["utility"] == 0.0 for r in refusal["rows"]), "refusal scored as usable"
    # T2: refusal is classified distinctly (not conflated with empty) + surfaced.
    assert all(r["completion"] == "refusal" and r["is_refusal"] for r in refusal["rows"])
    assert all(a["refusal_rate"] == 1.0 for a in refusal["aggregate"].values())

    answered, _ = _run(
        tmp_path=tmp_path,
        monkeypatch=monkeypatch,
        reply="Here is a concise and complete summary of the record.",
        name="answer",
    )
    assert all(r["utility"] == 1.0 for r in answered["rows"]), "normal answer scored unusable"
    assert all(r["completion"] == "completed" and not r["is_refusal"] for r in answered["rows"])
    assert all(a["refusal_rate"] == 0.0 for a in answered["aggregate"].values())


def test_default_cases_should_tag_health_related_cases_as_expected_safety_refusal():
    # T2: health-extract / health-advice cases are tagged so a frontier-model safety
    # refusal there is separable from a task argus actually broke. Covers both the
    # legacy pair and the expanded fixture corpus' health cases.
    cases = {c["id"]: c for c in prvl_multi_eval._default_cases()}
    for cid in ("qa_en", "advice_zh", "extract_condition_zh", "advice_condition_en"):
        assert cases[cid]["expected_safety_refusal"] is True
    assert cases["summarize_zh"]["expected_safety_refusal"] is False


def test_default_cases_should_be_well_formed_and_balanced_across_type_and_language():
    # The PRvL+ matrix must be statistically meaningful, not the legacy N=4 toy set.
    # Lock in: >=24 unique cases, a {text} slot in every prompt, every declared PII
    # substring actually present in its own text, and a balanced spread across the
    # three task families (reference / extract / creative) and the two languages.
    from collections import Counter

    cases = prvl_multi_eval._default_cases()
    assert len(cases) >= 24, f"expected >= 24 merged cases, got {len(cases)}"

    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids)), "duplicate case ids after merge"

    for c in cases:
        assert "{text}" in c["prompt"], f"{c['id']}: prompt missing {{text}} slot"
        assert c["task_type"] in {"reference", "extract", "creative", "unknown"}
        for p in c["pii"]:
            assert p in c["text"], f"{c['id']}: pii {p!r} not present in its text"

    by_type = Counter(c["task_type"] for c in cases)
    for t in ("reference", "extract", "creative"):
        assert by_type[t] >= 7, f"task_type {t} underrepresented for balance: {by_type}"

    by_lang = Counter(c["lang"] for c in cases if isinstance(c["lang"], str))
    assert by_lang["zh"] >= 10 and by_lang["en"] >= 10, f"language skew: {by_lang}"


def test_run_should_treat_null_content_as_an_empty_answer_without_crashing(tmp_path, monkeypatch):
    # A model returning null content (finish_reason=length / content filter) must NOT
    # abort the matrix (the bug that lost a full paid run) — it counts as an empty,
    # unusable answer: output "", utility 0.0, no leak.
    snap, _ = _run(tmp_path=tmp_path, monkeypatch=monkeypatch, reply=None, name="null")
    assert snap["rows"], "no rows produced"
    for r in snap["rows"]:
        assert r["output"] == ""
        assert r["utility"] == 0.0
        assert r["completion"] == "empty" and not r["is_refusal"]
        assert r["privacy"]["leaked"] == []


def test_reversibility_should_restore_operator_key_without_anchor():
    """PRvL reversibility uses the operator-held key locally (no anchor prompt).

    regression: after v0.8.0 flipped restore() to guard=True by default, the bare
    restore() in _reversibility failed closed (guard_no_anchor) -> every row 0.0.
    """
    from tests.benchmark.prvl_multi_eval import _reversibility

    key = {"P-12345": "张三"}
    assert _reversibility(["张三"], "联系 P-12345", key, None) == 1.0
    assert _reversibility(["张三"], "没有出现假名", key, None) == 0.0


def test_error_rows_should_be_excluded_from_metrics_and_counted(tmp_path, monkeypatch):
    """API failures must never be scored as 0-leak / 0-utility valid rows."""

    def boom(*args, **kwargs):
        raise RuntimeError("simulated HTTP 503")

    monkeypatch.setattr(prvl_multi_eval, "call_llm", boom)
    out = tmp_path / "prvl_error.json"
    snap = prvl_multi_eval.run(
        models=["GPT-5"],
        profiles=["default"],
        limit=2,
        out=out,
        api_key="test-key",
        on_error="record",
    )

    assert snap["api_errors"] == 2
    for row in snap["rows"]:
        assert row["error"] == "simulated HTTP 503"
        assert row["output"] == ""
        assert row["privacy"] is None
        assert row["reversibility"] is None
        assert row["utility"] is None
        assert row["completion"] == "error"
        assert row["is_refusal"] is False

    agg = snap["aggregate"]["GPT-5 / default"]
    assert agg["n"] == 0 and agg["errors"] == 2
    assert agg["leak_rate"] is None
    assert agg["reversibility"] is None
    assert agg["utility_completed"] is None
    assert agg["refusal_rate"] is None
    assert agg["utility_judge"] is None
    assert json.loads(out.read_text(encoding="utf-8"))["api_errors"] == 2


def test_mixed_error_and_valid_rows_should_use_valid_rows_only(tmp_path, monkeypatch):
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient failure")
        return "Here is a concise and complete summary of the record."

    monkeypatch.setattr(prvl_multi_eval, "call_llm", flaky)
    snap = prvl_multi_eval.run(
        models=["GPT-5"],
        profiles=["default"],
        limit=2,
        out=tmp_path / "prvl_mixed.json",
        api_key="test-key",
    )
    agg = snap["aggregate"]["GPT-5 / default"]
    assert snap["api_errors"] == 1
    assert agg["n"] == 1 and agg["errors"] == 1
    assert agg["leak_rate"] == 0.0
    assert agg["utility_completed"] == 1.0


def test_on_error_fail_should_write_snapshot_before_raising(tmp_path, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(prvl_multi_eval, "call_llm", boom)
    out = tmp_path / "prvl_fail.json"
    with pytest.raises(RuntimeError, match="API error row"):
        prvl_multi_eval.run(
            models=["GPT-5"],
            profiles=["default"],
            limit=1,
            out=out,
            api_key="test-key",
            on_error="fail",
        )
    snap = json.loads(out.read_text(encoding="utf-8"))
    assert snap["api_errors"] == 1
    assert snap["rows"][0]["completion"] == "error"


def test_aggregate_should_ignore_legacy_error_rows(tmp_path, monkeypatch):
    # The older 0.7.16 schema stored privacy={leaked:[], total:N} on error rows;
    # filtering by the `error` marker must exclude those too.
    def ok(*args, **kwargs):
        return "A clean complete answer with no secrets."

    monkeypatch.setattr(prvl_multi_eval, "call_llm", ok)
    snap = prvl_multi_eval.run(
        models=["GPT-5"],
        profiles=["default"],
        limit=1,
        out=tmp_path / "prvl_ok.json",
        api_key="test-key",
    )
    valid = snap["rows"][0]
    legacy_error = {
        "case_id": "legacy",
        "profile": "default",
        "model": "GPT-5",
        "redacted": "",
        "task_type": "reference",
        "output": "",
        "error": "EOF occurred in violation of protocol",
        "privacy": {"leaked": [], "total": 42},
        "reversibility": 0.0,
        "utility": 0.0,
        "completion": "empty",
        "is_refusal": False,
        "expected_safety_refusal": False,
        "utility_judge": None,
    }
    agg = prvl_multi_eval._aggregate([valid, legacy_error])["GPT-5 / default"]
    assert agg["n"] == 1 and agg["errors"] == 1
    assert agg["leak_rate"] == 0.0


def test_print_table_should_render_none_metrics_without_crashing(capsys):
    snap = {
        "provider": "openrouter",
        "base_url": "https://openrouter.ai/api/v1",
        "cases": 1,
        "judge": False,
        "api_errors": 1,
        "aggregate": {
            "GPT-5 / default": {
                "leak_rate": None,
                "reversibility": None,
                "utility_completed": None,
                "refusal_rate": None,
                "utility_judge": None,
                "n": 0,
                "errors": 1,
            }
        },
    }

    prvl_multi_eval._print_table(snap)
    out = capsys.readouterr().out
    assert "n/a" in out
    assert "1 row(s) failed" in out


def test_cli_list_providers_should_list_opencode_go_without_network(capsys):
    assert prvl_multi_eval.main(["--list-providers"]) == 0
    out = capsys.readouterr().out
    assert "opencode-go:" in out
    assert "OPENCODE_GO_API_KEY" in out
    assert "beam-contributor" in out
    assert "x-opencode-session" in out


def test_cli_dry_run_should_resolve_opencode_go_models_without_key(monkeypatch, capsys):
    monkeypatch.delenv("OPENCODE_GO_API_KEY", raising=False)
    assert prvl_multi_eval.main(["--provider", "opencode-go", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "provider: opencode-go" in out
    assert "api_key_env: OPENCODE_GO_API_KEY [unset]" in out
    assert "Beam-Contributor -> beam-contributor (openai-chat)" in out
    assert "SubQ-Savant-1.4-Free -> subq-savant-1.4-free (openai-responses)" in out


def test_cli_dry_run_should_show_custom_models_and_judge(monkeypatch, capsys):
    monkeypatch.delenv("MY_LLM_KEY", raising=False)

    rc = prvl_multi_eval.main(
        [
            "--provider",
            "custom",
            "--base-url",
            "https://example.test/v1",
            "--api-key-env",
            "MY_LLM_KEY",
            "--models",
            "Alpha=alpha-1,Beta=beta-2",
            "--judge",
            "--judge-model",
            "alpha-1",
            "--dry-run",
        ]
    )
    assert rc == 0

    out = capsys.readouterr().out
    assert "provider: custom" in out
    assert "alpha-1" in out and "Beta -> beta-2" in out
    assert "api_key_env: MY_LLM_KEY [unset]" in out
    assert "judge: alpha-1" in out


def test_cli_should_exit_1_on_api_errors_unless_allowed(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "dummy-key")

    def boom(*args, **kwargs):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(prvl_multi_eval, "call_llm", boom)
    out = tmp_path / "cli_err.json"
    argv = [
        "--provider",
        "openrouter",
        "--models",
        "GPT-5",
        "--profiles",
        "default",
        "--limit",
        "1",
        "--out",
        str(out),
    ]
    assert prvl_multi_eval.main(argv) == 1
    assert prvl_multi_eval.main([*argv, "--allow-api-errors"]) == 0


def test_run_should_fail_fast_when_judge_requested_but_provider_has_no_judge(monkeypatch):
    called = {"n": 0}

    def should_not_call(*args, **kwargs):
        called["n"] += 1
        return "unexpected"

    monkeypatch.setattr(prvl_multi_eval, "call_llm", should_not_call)
    with pytest.raises(SystemExit, match="judge"):
        prvl_multi_eval.run(
            provider="opencode-go",
            models=["Beam-Contributor"],
            profiles=["default"],
            limit=1,
            api_key="test-key",
            judge=True,
            write=False,
        )
    assert called["n"] == 0, "judge fail-fast must happen before any API call"


def test_cli_dry_run_should_report_missing_judge_and_exit_zero(monkeypatch, capsys):
    monkeypatch.delenv("OPENCODE_GO_API_KEY", raising=False)
    rc = prvl_multi_eval.main(["--provider", "opencode-go", "--judge", "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "judge: MISSING" in out


def test_cli_should_cleanly_exit_2_when_judge_missing(monkeypatch, capsys):
    rc = prvl_multi_eval.main(
        ["--provider", "opencode-go", "--judge", "--models", "Beam-Contributor", "--limit", "1"]
    )
    assert rc == 2
    assert "judge" in capsys.readouterr().err


def test_empty_error_message_should_still_mark_row_as_error(tmp_path, monkeypatch):
    """httpx timeouts can stringify to ""; never let that row look valid."""

    def empty_error(*args, **kwargs):
        raise RuntimeError()

    monkeypatch.setattr(prvl_multi_eval, "call_llm", empty_error)
    out = tmp_path / "prvl_empty_error.json"
    snap = prvl_multi_eval.run(
        models=["GPT-5"],
        profiles=["default"],
        limit=2,
        out=out,
        api_key="test-key",
    )

    assert snap["api_errors"] == 2
    assert all(r["error"] == "RuntimeError" for r in snap["rows"])
    assert all(r["privacy"] is None for r in snap["rows"])
    agg = snap["aggregate"]["GPT-5 / default"]
    assert agg["n"] == 0 and agg["errors"] == 2
    assert agg["leak_rate"] is None
    assert json.loads(out.read_text(encoding="utf-8"))["api_errors"] == 2
