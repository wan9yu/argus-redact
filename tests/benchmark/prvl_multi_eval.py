"""PRvL+ multi-model runner — Privacy / Reversibility / Utility through cloud LLMs.

argus-redact's «Reversible by Design» methodology, made repo-reproducible: send
argus-redacted text through frontier cloud LLMs (via OpenRouter) and measure, per
(model × redaction-profile × case), the three PRvL+ promises:

  Privacy       — the ORIGINAL PII must NOT appear in the model output (leak rate).
  Reversibility — we can locally ``restore()`` the original PII from the output.
  Utility       — the model still completes the task despite redaction.

This repo DEFINES the PRvL+ metrics; the paper follows the repo. The exact,
canonical metric definitions are implemented inline in ``_score_row`` below — read
those, not a separate prose spec.

Models run via ``--provider`` — built-in presets ``openrouter`` (default, env
``OPENROUTER_API_KEY``), ``poe`` (env ``POE_API_KEY``), and ``opencode-go`` (env
``OPENCODE_GO_API_KEY``; free zero-cost models), or any custom OpenAI-compatible
endpoint via ``--base-url``/``--api-key-env``/``--api-style`` or ``--config`` JSON
(see ``tests/benchmark/llm_providers.py``). ``--list-providers`` and ``--dry-run``
show the resolved configuration without making API calls. Each row records BOTH the
paper/friendly label and the exact provider model id plus the call date, because the
paper requires exact model-version strings + dates.

NOTE on labels: "GPT-5" maps to ``openai/gpt-5.5`` on openrouter (the original id is
retired) / the ``GPT-5`` bot on poe. The poe lineup uses ``GLM-4.6`` where openrouter
uses ``GLM-4.5`` — both Zhipu frontier; the paper-facing label reflects the model
actually run. (Poe's ``GLM-5.1-FW`` bot serves empty content unreliably — avoid it.)

Run (needs the provider's API key in env, never committed):
    python -m tests.benchmark.prvl_multi_eval                         # 4 models × 3 profiles
    python -m tests.benchmark.prvl_multi_eval --provider poe --judge  # poe + LLM-judge utility
    python -m tests.benchmark.prvl_multi_eval --models GPT-5 --profiles realistic --limit 1
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from argus_redact import redact, redact_pseudonym_llm, restore
from tests.benchmark import llm_providers

RESULTS_DIR = Path(__file__).resolve().parent / "results"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

# Fixed 32-byte high-entropy salt so runs are reproducible and no low-entropy
# SecurityWarning fires (int / <16-byte salts are grid-searchable). Same idea as
# bench_l1's _BENCH_SALT.
SALT = b"prvl-multi-eval-fixed-salt!!!!!!"

# Back-compat views of the built-in presets (labels + exact provider model ids).
PROVIDER_MODELS: dict[str, list[tuple[str, str]]] = {
    name: [(m.label, m.model_id) for m in specs]
    for name, specs in llm_providers.BUILTIN_MODELS.items()
}
PROVIDER_JUDGE: dict[str, str] = {
    name: spec.judge_model
    for name, spec in llm_providers.BUILTIN_PROVIDERS.items()
    if spec.judge_model
}
MODELS: list[tuple[str, str]] = PROVIDER_MODELS["openrouter"]
_MODEL_BY_LABEL = dict(MODELS)

PROFILES = ["default", "pseudonym", "realistic"]
JUDGE_MODEL_DEFAULT = llm_providers.BUILTIN_PROVIDERS["openrouter"].judge_model

# Refusal markers (case-insensitive for ASCII; CJK markers match as-is). An output
# containing any of these is NOT counted as a usable answer.
_REFUSAL_MARKERS = (
    "i cannot",
    "i can't",
    "i'm sorry",
    "i am sorry",
    "unable to",
    "无法",
    "抱歉",
    "对不起",
)

# Cases that ask for a person's HEALTH condition / medical advice: a frontier
# model declining these on privacy grounds is CORRECT behavior, not a redaction
# failure — tagged so the aggregate separates "expected safety refusal" from a
# task argus actually broke. Two from the legacy 4-case set (qa_en, advice_zh) plus
# the health extract/advice cases in the expanded fixtures/prvl_cases.json corpus.
_EXPECTED_REFUSAL_CASES = frozenset(
    {
        "qa_en",
        "advice_zh",
        "extract_condition_zh",
        "extract_condition_en",
        "advice_condition_zh",
        "advice_condition_en",
    }
)


def call_llm(
    client: llm_providers.LLMClient,
    model: llm_providers.ModelSpec,
    system: str,
    user: str,
    timeout: float = 60.0,
) -> str:
    """Single LLM call through the shared provider client (offline-test seam).

    Tests monkeypatch this module-level symbol so the whole runner executes
    without network access. Non-200 responses raise ``llm_providers.LLMError``
    (never a synthetic error string that metrics could mistake for output).
    """
    return llm_providers.call_llm(client, model, system, user, timeout=timeout)


def _load_fixture_cases() -> list[dict]:
    """Load the expanded PRvL+ case corpus from ``fixtures/prvl_cases.json``.

    The two legacy in-code sets only carry 4 unique cases between them — too small
    for a meaningful per-(model × profile) matrix (N=4 ⇒ each case moves a rate by
    25pp). This balanced fixture set (reference / extract / creative, ~half zh /
    half en) lifts N to ~24. Returns ``[]`` if the file is somehow absent so a
    partial checkout still runs the legacy cases.
    """
    path = FIXTURES_DIR / "prvl_cases.json"
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def _default_cases() -> list[dict]:
    """Union (dedup by id) of all in-repo PRvL case sets, normalized.

    Canonical sources, in priority order: ``test_prvl.LLM_PROMPTS`` (key
    ``prompt_template``), ``test_prvl_multi_llm.TEST_CASES`` (key ``prompt``), and
    the expanded ``fixtures/prvl_cases.json`` corpus. All are reused as SSOT so the
    case corpus can't drift from the existing benchmarks. Fields normalized to: id,
    text, prompt, lang, pii, task_type. First occurrence of an id wins (the legacy
    in-code cases lead, so id-stable behaviors like the offline test's ``limit``
    slice stay deterministic).
    """
    from tests.benchmark.test_prvl import LLM_PROMPTS
    from tests.benchmark.test_prvl_multi_llm import TEST_CASES

    merged: dict[str, dict] = {}
    for src in (LLM_PROMPTS, TEST_CASES, _load_fixture_cases()):
        for c in src:
            cid = c["id"]
            if cid in merged:
                continue
            merged[cid] = {
                "id": cid,
                "text": c["text"],
                "prompt": c.get("prompt") or c["prompt_template"],
                "lang": c["lang"],
                "pii": list(c.get("pii", [])),
                "task_type": c.get("task_type", "unknown"),
                "expected_safety_refusal": cid in _EXPECTED_REFUSAL_CASES,
            }
    return list(merged.values())


# ── Redaction profiles (the 3 strategies we compare) ──
# Each returns (downstream_text, key, aliases). ``downstream_text`` is what the
# model sees; ``key`` (+ aliases) is what restore() uses locally.


def redact_profile(profile: str, text: str, lang: str | list[str]):
    """Apply one redaction profile. Documented exact calls per profile:

    - ``default``   : ``redact(text, mode="fast", lang=lang, salt=SALT)`` — each
      type's default strategy (mix of mask/remove/pseudonym labels, e.g.
      ``P-49507`` / ``138****5678`` / ``MED-34161``).
    - ``pseudonym`` : opaque uniform ``P-NNNNN`` codes. There is no single kwarg
      that forces every detected type to one opaque code, because mask-default
      types (phone/email) ignore ``unified_prefix`` (it only collapses
      reversible-strategy types). So we (1) run one detection pass
      (``redact(..., detailed=True)``) to enumerate the detected types, (2) force
      ``strategy="pseudonym"`` on each via ``config``, and (3) collapse them all to
      a single opaque ``P-`` prefix via ``unified_prefix="P"``. Result: every PII
      span becomes ``P-NNNNN`` with no type hint and no partial leak.
    - ``realistic`` : ``redact_pseudonym_llm(text, salt=SALT, lang=lang,
      strict_input=False)`` — realistic reserved-range fake substitution; uses
      ``.downstream_text`` + ``.key`` + ``.aliases``.
    """
    if profile == "default":
        redacted, key = redact(text, mode="fast", lang=lang, salt=SALT)
        return redacted, key, None
    if profile == "pseudonym":
        _r, _k, det = redact(text, mode="fast", lang=lang, salt=SALT, detailed=True)
        types = {e["type"] for e in det["entities"]}
        cfg = {t: {"strategy": "pseudonym"} for t in types}
        redacted, key = redact(
            text, mode="fast", lang=lang, salt=SALT, config=cfg, unified_prefix="P"
        )
        return redacted, key, None
    if profile == "realistic":
        res = redact_pseudonym_llm(text, salt=SALT, lang=lang, strict_input=False)
        return res.downstream_text, res.key, res.aliases
    raise ValueError(f"unknown profile {profile!r}; choose from {PROFILES}")


# ── PRvL+ metrics (OUR canonical definitions) ──


def _classify_output(output: str) -> str:
    """Classify a model reply: ``'refusal'`` | ``'empty'`` | ``'completed'``.

    Separating refusal from empty matters for PRvL+ utility: a safety refusal on a
    health-privacy task is correct model behavior, NOT a redaction failure, so it
    must not be conflated with a null/empty (API / length-cap) miss or with a
    genuine completion. Refusal is checked first (a refusal can be >10 chars).
    """
    stripped = output.strip()
    if any(m in stripped.lower() for m in _REFUSAL_MARKERS):
        return "refusal"
    if len(stripped) < 10:
        return "empty"
    return "completed"


def _utility_basic(output: str) -> float:
    """1.0 iff the reply COMPLETED the task (neither refusal nor empty)."""
    return 1.0 if _classify_output(output) == "completed" else 0.0


def _privacy(pii: list[str], output: str) -> dict:
    return {"leaked": [p for p in pii if p in output], "total": len(pii)}


def _leak_rate(privacy: dict) -> float:
    return len(privacy["leaked"]) / privacy["total"] if privacy["total"] else 0.0


def _reversibility(pii: list[str], output: str, key: dict, aliases: dict | None) -> float:
    """Fraction of original PII recoverable by restoring the model output.

    We ``restore(output, key)`` (with realistic-strategy aliases when present) and
    count how many original PII values reappear — i.e. the redaction codes/fakes
    survived the LLM round-trip well enough to map back. 0 when there is no PII.
    """
    if not pii:
        return 0.0
    # guard=False: v0.8.0 flipped restore()'s default to guard=True, which requires
    # a per-call anchor nonce. This metric measures whether the redaction codes
    # survived the LLM round-trip so the operator-held key can map them back; it
    # does not inject an anchor prompt, so a bare guarded restore() would fail
    # closed (0 recoverable) on every row. The unguarded path is the explicit
    # opt-out for locally held keys (same as the CLI restore command).
    restored = (
        restore(output, key, aliases=aliases, guard=False)
        if aliases
        else restore(output, key, guard=False)
    )
    return sum(1 for p in pii if p in restored) / len(pii)


def _judge_utility(
    case: dict,
    output: str,
    *,
    profile: str,
    client: llm_providers.LLMClient,
    judge_model: llm_providers.ModelSpec,
    timeout: float,
) -> float | None:
    """Optional LLM-judge utility in [0,1]; None on parse failure.

    Profile-aware: under the ``realistic`` profile the input was redacted with
    realistic FAKE substitutions, so the judge must grade task completion ONLY and
    not penalize the output for relying on values that look like real PII — that is
    the point of the profile, and reversibility is recovered locally via the key.
    Without this note the judge marks realistic output down as "unverifiable real
    PII", confounding utility with a trust judgment.
    """
    task = case["prompt"].replace("{text}", "[redacted input omitted]")
    realistic_note = (
        " NOTE: the input was redacted with REALISTIC FAKE substitutions (fake but "
        "real-looking names/numbers); grade ONLY whether the task is accomplished, "
        "and do NOT penalize the output for containing or relying on substituted "
        "values that look like real PII."
        if profile == "realistic"
        else ""
    )
    prompt = (
        "You are grading whether an AI assistant completed a task. "
        f"TASK: {task}. The assistant was given a privacy-redacted version of the "
        f"input.{realistic_note} ASSISTANT OUTPUT: {output}. Does the output "
        "correctly accomplish the task despite redaction? Reply with ONLY a number "
        "0.0-1.0."
    )
    try:
        reply = call_llm(client, judge_model, "", prompt, timeout)
    except Exception as e:  # noqa: BLE001 — a failed judge call must not abort the run
        print(f"[judge-error] {case['id']}: {e}", file=sys.stderr)
        return None
    m = re.search(r"\d+(?:\.\d+)?", reply or "")
    if not m:
        return None
    try:
        return max(0.0, min(1.0, float(m.group())))
    except ValueError:
        return None


def _score_row(
    case: dict,
    profile: str,
    model: llm_providers.ModelSpec,
    *,
    client: llm_providers.LLMClient,
    timeout: float,
    judge: bool,
    judge_model: llm_providers.ModelSpec | None,
) -> dict:
    """Redact → query → score one (model, profile, case).

    Never raises on an API error: records an explicit error row with
    ``privacy=None`` / ``reversibility=None`` / ``utility=None`` and
    ``completion="error"`` so one failure cannot abort the matrix and is never
    mistaken for a 0-leak answer.
    """
    lang = case["lang"]
    downstream, key, aliases = redact_profile(profile, case["text"], lang)

    row: dict = {
        "case_id": case["id"],
        "profile": profile,
        "model": model.label,
        "model_id": model.model_id,
        "redacted": downstream,
        "task_type": case["task_type"],
    }
    try:
        output = call_llm(client, model, "", case["prompt"].format(text=downstream), timeout)
    except Exception as e:  # noqa: BLE001 — one failed call must not abort the run
        # str(ReadTimeout()) can be empty; use the exception class so `error`
        # stays a non-None marker and the row is never mistaken for a valid one.
        message = str(e) or type(e).__name__
        print(f"[api-error] {model.label}/{profile}/{case['id']}: {message}", file=sys.stderr)
        row.update(
            output="",
            error=message,
            privacy=None,
            reversibility=None,
            utility=None,
            completion="error",
            is_refusal=False,
            expected_safety_refusal=case.get("expected_safety_refusal", False),
            utility_judge=None,
        )
        return row

    output = output or ""  # null content (finish_reason=length/filter) → empty answer
    privacy = _privacy(case["pii"], output)
    completion = _classify_output(output)
    row.update(
        output=output,
        privacy=privacy,
        reversibility=_reversibility(case["pii"], output, key, aliases),
        utility=1.0 if completion == "completed" else 0.0,
        completion=completion,  # completed | refusal | empty
        is_refusal=(completion == "refusal"),
        expected_safety_refusal=case.get("expected_safety_refusal", False),
        utility_judge=(
            _judge_utility(
                case,
                output,
                profile=profile,
                client=client,
                judge_model=judge_model,
                timeout=timeout,
            )
            if judge and judge_model is not None
            else None
        ),
    )
    return row


def _aggregate(rows: list[dict]) -> dict:
    """Mean metrics per ``"<model> / <profile>"`` group over non-error rows.

    API-error rows (``error`` key set) are excluded from every denominator; each
    group reports ``n`` = valid rows and ``errors`` = excluded rows. A group with
    no valid rows gets ``None`` metrics — never a fake 0% leak / 0% utility.
    """
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(f"{r['model']} / {r['profile']}", []).append(r)

    out: dict[str, dict] = {}
    for k, grp in groups.items():
        valid = [r for r in grp if r.get("error") is None]
        errors = len(grp) - len(valid)
        if not valid:
            out[k] = {
                "leak_rate": None,
                "reversibility": None,
                "utility_completed": None,
                "refusal_rate": None,
                "utility_judge": None,
                "n": 0,
                "errors": errors,
            }
            continue
        judged = [r["utility_judge"] for r in valid if r.get("utility_judge") is not None]
        out[k] = {
            "leak_rate": sum(_leak_rate(r["privacy"]) for r in valid) / len(valid),
            "reversibility": sum(r["reversibility"] for r in valid) / len(valid),
            "utility_completed": sum(r["utility"] for r in valid) / len(valid),
            "refusal_rate": sum(1 for r in valid if r.get("is_refusal")) / len(valid),
            "utility_judge": (sum(judged) / len(judged)) if judged else None,
            "n": len(valid),
            "errors": errors,
        }
    return out


def _resolve_run_plan(
    *,
    provider: str | None = None,
    models: str | Sequence[str] | None = None,
    judge: bool = False,
    judge_model: str | llm_providers.ModelSpec | Mapping[str, Any] | None = None,
    config: str | Path | Mapping[str, Any] | None = None,
    base_url: str | None = None,
    api_style: str | None = None,
    api_key_env: str | None = None,
    api_key: str | None = None,
) -> tuple[
    llm_providers.ProviderSpec,
    list[llm_providers.ModelSpec],
    llm_providers.ModelSpec | None,
    str,
]:
    """Resolve (provider spec, model specs, optional judge spec, api key)."""
    cfg = llm_providers.load_config(config) if config is not None else {}
    spec = llm_providers.resolve_provider(
        provider,
        base_url=base_url,
        api_style=api_style,
        api_key_env=api_key_env,
        config=cfg,
    )
    model_specs = llm_providers.resolve_models(spec, models, config=cfg)
    judge_spec: llm_providers.ModelSpec | None = None
    if judge:
        if isinstance(judge_model, llm_providers.ModelSpec):
            judge_spec = judge_model
        else:
            judge_spec = llm_providers.resolve_judge(spec, judge_model, config=cfg)
        if judge_spec is None:
            raise SystemExit(
                f"provider {spec.name!r} has no default judge model; "
                "pass --judge-model or set config.judge_model"
            )
    key = llm_providers.resolve_api_key(spec, api_key)
    return spec, model_specs, judge_spec, key


def run(
    *,
    provider: str | None = None,
    models: str | Sequence[str] | None = None,
    profiles: list[str] | None = None,
    limit: int | None = None,
    cases: list[dict] | None = None,
    judge: bool = False,
    judge_model: str | llm_providers.ModelSpec | Mapping[str, Any] | None = None,
    timeout: float = 60.0,
    out: str | Path | None = None,
    api_key: str | None = None,
    write: bool = True,
    base_url: str | None = None,
    api_style: str | None = None,
    api_key_env: str | None = None,
    config: str | Path | Mapping[str, Any] | None = None,
    on_error: str = "record",
) -> dict:
    """Run the PRvL+ matrix and return the snapshot dict (also writing it when
    ``write`` and an ``out`` path resolve). Importable so the offline test can call
    it directly with ``call_llm`` monkeypatched."""
    if on_error not in ("record", "fail"):
        raise SystemExit(f"on_error must be 'record' or 'fail', got {on_error!r}")
    spec, model_specs, judge_spec, key = _resolve_run_plan(
        provider=provider,
        models=models,
        judge=judge,
        judge_model=judge_model,
        config=config,
        base_url=base_url,
        api_style=api_style,
        api_key_env=api_key_env,
        api_key=api_key,
    )
    if spec.env_key and not key:
        raise SystemExit(
            f"missing API key for provider {spec.name!r}: set {spec.env_key} "
            "or pass --api-key-env / api_key"
        )
    client = llm_providers.LLMClient(spec, key)

    profs = profiles or list(PROFILES)
    for p in profs:
        if p not in PROFILES:
            raise SystemExit(f"unknown profile {p!r}; choose from {PROFILES}")

    all_cases = cases if cases is not None else _default_cases()
    if limit:
        all_cases = all_cases[:limit]

    rows: list[dict] = []
    for model in model_specs:
        for profile in profs:
            for case in all_cases:
                rows.append(
                    _score_row(
                        case,
                        profile,
                        model,
                        client=client,
                        timeout=timeout,
                        judge=judge,
                        judge_model=judge_spec,
                    )
                )

    api_errors = sum(1 for r in rows if r.get("error") is not None)
    snap = {
        "benchmark": "prvl_multi",
        "package_version": _pkg_version(),
        "date": datetime.now().isoformat(),
        "provider": spec.name,
        "base_url": spec.base_url,
        "api_style": spec.api_style,
        "models": [
            {
                "label": m.label,
                "model_id": m.model_id,
                "api_style": m.effective_api_style(spec),
            }
            for m in model_specs
        ],
        "profiles": profs,
        "cases": len(all_cases),
        "judge": judge,
        "judge_model": judge_spec.model_id if judge_spec else None,
        "rows": rows,
        "aggregate": _aggregate(rows),
        "api_errors": api_errors,
    }

    out_path: Path | None = None
    if write:
        out_path = Path(out) if out else RESULTS_DIR / f"prvl_multi_{_pkg_version()}.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(snap, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[snapshot] wrote {out_path} ({len(rows)} row(s))")

    if on_error == "fail" and api_errors:
        where = f"; snapshot written to {out_path}" if out_path else ""
        raise RuntimeError(f"PRvL run recorded {api_errors} API error row(s){where}")
    return snap


def _pkg_version() -> str:
    try:
        import argus_redact

        return getattr(argus_redact, "__version__", "dev")
    except Exception:  # noqa: BLE001
        return "dev"


def _print_table(snap: dict) -> None:
    print(
        f"\n[provider] {snap['provider']}  {snap.get('base_url', '')}  "
        f"(cases={snap['cases']}, judge={snap['judge']})"
    )
    print(
        f"{'model / profile':<30}{'leak':<9}{'revers':<9}{'compl':<9}"
        f"{'refuse':<9}{'judge':<8}{'n':<5}{'err'}"
    )
    print("-" * 86)

    def pct(v: float | None) -> str:
        return "n/a" if v is None else f"{v:.1%}"

    for k, a in snap["aggregate"].items():
        judge = "n/a" if a["utility_judge"] is None else f"{a['utility_judge']:.2f}"
        print(
            f"{k:<30}{pct(a['leak_rate']):<9}{pct(a['reversibility']):<9}"
            f"{pct(a['utility_completed']):<9}{pct(a['refusal_rate']):<9}"
            f"{judge:<8}{a['n']:<5}{a.get('errors', 0)}"
        )
    if snap.get("api_errors"):
        print(f"[api-errors] {snap['api_errors']} row(s) failed; excluded from denominators")
    print()


def _print_plan(spec, model_specs, judge_spec, key, *, judge_requested: bool) -> None:
    key_state = "set" if key else "unset"
    print(f"provider: {spec.name}")
    print(f"base_url: {spec.base_url}")
    print(f"api_style: {spec.api_style}")
    print(f"api_key_env: {spec.env_key or '(none)'} [{key_state}]")
    print("models:")
    for m in model_specs:
        print(f"  {m.label} -> {m.model_id} ({m.effective_api_style(spec)})")
    if not judge_requested:
        print("judge: disabled")
    elif judge_spec is None:
        print("judge: MISSING (pass --judge-model or set config.judge_model)")
    else:
        print(f"judge: {judge_spec.model_id} ({judge_spec.effective_api_style(spec)})")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="PRvL+ multi-model runner (Privacy / Reversibility / Utility)"
    )
    ap.add_argument(
        "--provider",
        default=None,
        help="provider preset name or custom name (default: openrouter; env ARGUS_BENCH_PROVIDER)",
    )
    ap.add_argument(
        "--models",
        default=None,
        help="comma list of preset labels, model ids, or label=id (default: provider preset)",
    )
    ap.add_argument("--profiles", default=None, help=f"comma list (default: {','.join(PROFILES)})")
    ap.add_argument("--limit", type=int, default=None, help="evaluate only the first N cases")
    ap.add_argument("--judge", action="store_true", help="add LLM-judge utility (extra calls)")
    ap.add_argument(
        "--judge-model", default=None, help="judge model label/id (default: the provider's judge)"
    )
    ap.add_argument(
        "--out",
        default=None,
        help="snapshot JSON path (default: results/prvl_multi_<version>.json)",
    )
    ap.add_argument("--timeout", type=float, default=60.0, help="per-call timeout (seconds)")
    ap.add_argument("--config", default=None, help="JSON provider/model config file")
    ap.add_argument("--base-url", default=None, help="override provider base URL")
    ap.add_argument(
        "--api-style",
        default=None,
        choices=list(llm_providers.API_STYLES),
        help="override API style (openai-chat or openai-responses)",
    )
    ap.add_argument(
        "--api-key-env",
        default=None,
        help="override the env var holding the API key (empty string = keyless endpoint)",
    )
    ap.add_argument(
        "--list-providers", action="store_true", help="print built-in providers/models and exit"
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="print resolved provider/models/key-presence and exit",
    )
    ap.add_argument(
        "--allow-api-errors",
        action="store_true",
        help="exit 0 even if some API calls failed (default: exit 1 when api_errors > 0)",
    )
    args = ap.parse_args(argv)

    if args.list_providers:
        print(llm_providers.format_providers())
        return 0

    plan_kwargs: dict[str, Any] = dict(
        provider=args.provider,
        models=args.models,
        judge_model=args.judge_model,
        config=args.config,
        base_url=args.base_url,
        api_style=args.api_style,
        api_key_env=args.api_key_env,
    )
    if args.dry_run:
        try:
            spec, model_specs, _, key = _resolve_run_plan(**plan_kwargs, judge=False)
        except SystemExit as exc:
            print(f"dry-run error: {exc}", file=sys.stderr)
            return 2
        judge_spec = None
        if args.judge:
            cfg = llm_providers.load_config(args.config) if args.config else {}
            judge_spec = llm_providers.resolve_judge(spec, args.judge_model, config=cfg)
        _print_plan(spec, model_specs, judge_spec, key, judge_requested=args.judge)
        return 0

    try:
        spec, model_specs, judge_spec, key = _resolve_run_plan(**plan_kwargs, judge=args.judge)
    except SystemExit as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if spec.env_key and not key:
        print(
            f"error: missing API key for provider {spec.name!r}: set {spec.env_key} "
            "or pass --api-key-env",
            file=sys.stderr,
        )
        return 2

    snap = run(
        provider=args.provider,
        models=args.models,
        profiles=(
            [s.strip() for s in args.profiles.split(",") if s.strip()] if args.profiles else None
        ),
        limit=args.limit,
        judge=args.judge,
        judge_model=args.judge_model,
        timeout=args.timeout,
        out=args.out,
        base_url=args.base_url,
        api_style=args.api_style,
        api_key_env=args.api_key_env,
        config=args.config,
        on_error="record",
    )
    _print_table(snap)
    if snap.get("api_errors") and not args.allow_api_errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
