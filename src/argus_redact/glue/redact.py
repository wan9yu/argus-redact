"""redact() — public API that composes pure + impure layers."""

from __future__ import annotations

import functools
import importlib
import json
import logging
import os
import time
import warnings
from pathlib import Path
from typing import Any, Literal, overload

from argus_redact._safe_io import safe_read_text as _safe_read_text
from argus_redact._types import PatternMatch, RedactReport
from argus_redact.exceptions import LayerUnavailableError, SecurityWarning
from argus_redact.lang._loader import core_patterns
from argus_redact.layers import LAYER_NER, LAYER_SEMANTIC
from argus_redact.pure.coverage import restore_lost_coverage
from argus_redact.pure.grammar import normalize_grammar_en
from argus_redact.pure.hints import (
    _apply_ablation,
    boost_cross_layer,
    filter_self_reference,
    get_ner_min_confidence,
    should_skip_ner,
)
from argus_redact.pure.lang_detect import detect_languages
from argus_redact.pure.merger import merge_entities
from argus_redact.pure.normalize import MAX_INPUT_SIZE
from argus_redact.pure.replacer import coverage_restored_event, replace, warn_coverage_restored
from argus_redact.telemetry import PerfRecord, emit, get_perf_hook

logger = logging.getLogger(__name__)

# Cached telemetry constants (resolved once at import, not per-call)
from argus_redact._core_loader import HAS_CORE as _RUST_CORE  # noqa: E402
from argus_redact._core_loader import _core  # noqa: E402


def _effective_lang(lang: "str | list[str] | None", default: str = "zh") -> str:
    """Resolve a single effective language from a ``str | list[str] | None`` param.

    A ``str`` is returned as-is; a list resolves to its first entry (or
    ``default`` if empty/None). Shared by the langchain/llamaindex integrations
    and the risk/grammar call sites here that need one representative language.
    """
    if isinstance(lang, str):
        return lang
    return lang[0] if lang else default


def _parse_lang_arg(raw: str, *, strip: bool = False) -> str | list[str]:
    """Parse a comma-or-single ``lang`` argument from the CLI/MCP faces.

    With a comma, returns the list of non-empty codes; without a comma, returns
    the bare string unchanged. ``strip=True`` trims surrounding whitespace from
    each split code (and drops codes that are only whitespace); ``strip=False``
    keeps the codes verbatim. The MCP faces strip and the CLI faces do not — that
    difference is intentional and preserved here, so do not unify it.
    """
    if "," not in raw:
        return raw
    if strip:
        return [code.strip() for code in raw.split(",") if code.strip()]
    return [code for code in raw.split(",") if code]


@functools.lru_cache(maxsize=1)
def _warn_ablation_once() -> None:
    """Warn ONCE per process if any research ablation env toggle is active.

    These toggles ship in the wheel (research ablation hooks); a privacy tool
    should not silently run a recall-degrading research mode. The env is read
    INSIDE the function so a test can set the env, clear the cache, and observe
    the warning. The lru_cache(maxsize=1) keyed on the empty arg tuple makes it
    fire at most once until ``cache_clear()``.
    """
    active = [v for v in ("ARGUS_ABLATION_HINTS", "ARGUS_ABLATION_NO_BOOST") if os.environ.get(v)]
    if active:
        logger.warning("research ablation toggle(s) active: %s — recall may be degraded", active)


def _ablation_enabled_hints() -> set[str] | None:
    """Resolve the ARGUS_ABLATION_HINTS research hook from the environment (glue).

    The env read lives here (impure glue), not in the pure layer. Returns the
    enabled hint-type set for ``_apply_ablation``:
      unset / "all" → None (keep all); "off" → empty set (drop all);
      comma-separated names → keep only the listed types.
    Recognized: pii_density, text_intent, self_reference_tier, near_miss_format.
    """
    raw = os.environ.get("ARGUS_ABLATION_HINTS")
    if raw is None or raw == "all":
        return None
    if raw == "off":
        return set()
    return {h.strip() for h in raw.split(",") if h.strip()}


def _telemetry_hook_active() -> bool:
    return get_perf_hook() is not None


def _emit_telemetry(
    text: str,
    timing: dict,
    entities: list,
    langs: list[str],
    mode: str,
) -> None:
    ascii_count = sum(1 for c in text if c.isascii()) if text else 0
    emit(
        PerfRecord(
            version=importlib.import_module("argus_redact").__version__,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
            text_len=len(text),
            text_ascii_ratio=round(ascii_count / len(text), 2) if text else 0.0,
            lang=langs,
            mode=mode,
            normalize_ms=round(timing.get("normalize_ms", 0), 2),
            layer_1_ms=round(timing.get("layer_1_ms", 0), 2),
            layer_1b_person_ms=round(timing.get("layer_1b_person_ms", 0), 2),
            layer_2_ms=round(timing.get("layer_2_ms", 0), 2),
            layer_3_ms=round(timing.get("layer_3_ms", 0), 2),
            merge_ms=round(timing.get("merge_ms", 0), 2),
            replace_ms=round(timing.get("replace_ms", 0), 2),
            total_ms=round(sum(timing.values()), 2),
            entities_found=len(entities),
            entity_types=sorted(set(e.type for e in entities)),
            rust_core=_RUST_CORE,
        )
    )


_LANG_PATTERNS = {
    "zh": "argus_redact.lang.zh.patterns",
    "en": "argus_redact.lang.en.patterns",
    "ja": "argus_redact.lang.ja.patterns",
    "ko": "argus_redact.lang.ko.patterns",
    "de": "argus_redact.lang.de.patterns",
    "uk": "argus_redact.lang.uk.patterns",
    "in": "argus_redact.lang.in_.patterns",
    "br": "argus_redact.lang.br.patterns",
}

# Human-readable display names for each shipped pack, keyed by the same codes
# as _LANG_PATTERNS. Single source for the `info` surfaces (CLI `cmd_info` and
# HTTP `/info`) so the two can't drift. A code present in _LANG_PATTERNS but
# absent here falls back to the code itself at the display site.
#
# Note: `uk` and `in` are argus locale-pack codes, not ISO-639-1 language
# codes — in ISO-639-1, `uk` is Ukrainian and `in` is Indonesian (legacy for
# `id`). Here `uk` = British English and `in` = Indian (English). The values
# are unchanged for backward compatibility; see docs/language-packs.md.
_LANG_DISPLAY_NAMES = {
    "zh": "Chinese",
    "en": "English",
    "ja": "Japanese",
    "ko": "Korean",
    "de": "German",
    "uk": "British English",
    "in": "Indian",
    "br": "Brazilian Portuguese",
}


def ner_engine_available(code: str) -> bool:
    """True if Layer-2 NER can actually run for ``code`` — i.e. BOTH the adapter
    module AND the engine it wraps (hanlp for zh, spaCy for the rest) are
    installed. The adapter module alone can't run without its engine, so
    reporting it as available (the `info`/`redact_info` bug) contradicted the
    Layer-2 status. Single source shared by the CLI `info` command and the MCP
    `redact_info` tool so the two can't drift."""
    import importlib.util

    engine = "hanlp" if code == "zh" else "spacy"
    if importlib.util.find_spec(engine) is None:
        return False
    mod_code = "in_" if code == "in" else code
    return importlib.util.find_spec(f"argus_redact.lang.{mod_code}.ner_adapter") is not None


def lang_capabilities() -> dict[str, dict[str, object]]:
    """Per-language capability map shared by the three `info` faces — CLI `info`,
    HTTP `/info`, and MCP `redact_info` — keyed by locale-pack code.

    Each value is ``{"name": <display>, "patterns": <count>, "ner": <bool>}``.
    ``patterns`` is the language's own pattern count plus the shared pack, and
    ``ner`` reflects TRUE Layer-2 engine availability via ``ner_engine_available``
    (the adapter module AND its engine, hanlp/spaCy) — so no face over-claims
    ``ner: true`` when only the adapter module is importable. Single source so the
    three faces cannot drift: they carried a byte-identical loop, and HTTP `/info`
    used the raw adapter-module ``find_spec`` and over-claimed the engine.
    """
    from argus_redact.lang.shared.patterns import PATTERNS as SHARED

    caps: dict[str, dict[str, object]] = {}
    for code in _LANG_PATTERNS:
        mod_code = "in_" if code == "in" else code
        try:
            mod = importlib.import_module(f"argus_redact.lang.{mod_code}.patterns")
            count = len(mod.PATTERNS) + len(SHARED)
        except ModuleNotFoundError:
            count = 0
        caps[code] = {
            "name": _LANG_DISPLAY_NAMES.get(code, code),
            "patterns": count,
            "ner": ner_engine_available(code),
        }
    return caps


# Plausible ISO-639-1 codes a caller might reach for instead of an argus
# locale-pack code that collides with a *different* ISO-639-1 language:
# `uk` is Ukrainian in ISO-639-1 (argus uses it for British English), and
# `in` is Indonesian in ISO-639-1 (legacy for `id`; argus uses it for
# Indian English). Mapping each plausible guess to the argus code it was
# probably reaching for, so the error can name the collision instead of
# leaving the caller to guess why the "correct" ISO code doesn't work.
_LANG_COLLISION_HINTS = {
    "ua": "uk",
    "id": "in",
}


def _validate_langs(langs: tuple[str, ...] | list[str]) -> None:
    """Raise ValueError for any requested language code not in the known set.

    'shared' is merged in implicitly and is never requestable on its own.

    An empty resolved language list is also rejected. An empty *string*
    (``lang=""``) already fails the unknown-code branch below, but an empty
    *list* (``lang=[]``, or a CSV of only separators split down to nothing)
    would otherwise pass silently: no language pattern pack loads, so every
    non-language-neutral detector is dropped (a fail-open under-redaction), and
    the downstream ``lang[0]`` in the report/anchor build raises IndexError
    (surfacing over HTTP as a 500 rather than a 400). Reject it here — the one
    choke point shared by ``_load_patterns`` and ``_detect``.
    """
    if not langs:
        raise ValueError(
            "No language specified: the resolved language list is empty. "
            "Pass at least one language code (e.g. lang='zh' or lang=['zh', 'en'])."
        )
    for code in langs:
        if code not in _LANG_PATTERNS:
            available = list(_LANG_PATTERNS.keys())
            hint_code = _LANG_COLLISION_HINTS.get(code)
            if hint_code is not None:
                display = _LANG_DISPLAY_NAMES.get(hint_code, hint_code)
                not_this = "not Ukrainian" if hint_code == "uk" else "not Indonesian"
                raise ValueError(
                    f"Unknown language '{code}'. Available: {available}. "
                    f"Did you mean '{hint_code}' ({display} locale pack, {not_this})? "
                    "argus language codes are locale packs, not ISO-639-1 codes."
                )
            raise ValueError(
                f"Unknown language '{code}'. Available: {available} "
                "(argus language codes are locale packs, not ISO-639-1 codes)."
            )


def _reject_unknown_type_names(names: set[str], param: str) -> None:
    """Raise ValueError for any type name not in the registry SSOT.

    ``set(types)`` over the wrong names (a typo, or a mis-cased ``"Phone"`` vs the
    SSOT ``"phone"``) filters out every real entity and returns success with zero
    redaction — a fail-open leak. The registry is queried live so custom types
    registered via ``register_pii_type`` are accepted. Only runs when a caller
    passes ``types=``/``types_exclude=``, so it is off the common redact path.
    """
    from argus_redact.specs.registry import list_types

    known = {t.name for t in list_types()}
    unknown = sorted(names - known)
    if unknown:
        raise ValueError(
            f"Unknown PII type name(s) in {param}: {', '.join(unknown)}. "
            f"Pass names from the registry (e.g. phone, email, person, bank_card)."
        )


def _apply_type_filter(
    entities: list[PatternMatch],
    types: list[str] | None,
    types_exclude: list[str] | None,
) -> list[PatternMatch]:
    """Apply the types/types_exclude allow/deny filter, shared by every entry path.

    A bare str is a plausible caller mistake (they meant a one-element list):
    set("phone") silently becomes {'p','h','o','n','e'}, which filters out every
    real entity type and returns success with zero redaction — a silent leak.
    An empty list is the same fail-open family: set([]) also filters out every
    entity. Both fail closed instead of fail-open. Shared by ``_detect`` and the
    ``_pre_detected`` branch of ``redact()`` so both inherit the guard identically.
    """
    if types is not None:
        if isinstance(types, str):
            raise TypeError("types must be a list of type names, not a str")
        type_set = set(types)
        if not type_set:
            raise ValueError(
                "types is empty; pass at least one type name, or types=None to detect all"
            )
        _reject_unknown_type_names(type_set, "types")
        return [e for e in entities if e.type in type_set]
    elif types_exclude is not None:
        if isinstance(types_exclude, str):
            raise TypeError("types_exclude must be a list of type names, not a str")
        exclude_set = set(types_exclude)
        if not exclude_set:
            raise ValueError(
                "types_exclude is empty; pass at least one type name, or "
                "types_exclude=None to exclude none"
            )
        _reject_unknown_type_names(exclude_set, "types_exclude")
        return [e for e in entities if e.type not in exclude_set]
    return entities


def _pre_detected_pipeline(
    pre_detected: list[PatternMatch],
    types: list[str] | None,
    types_exclude: list[str] | None,
    text: str,
) -> tuple[list[PatternMatch], list[str]]:
    """Merge, type-filter and restore coverage for a caller-supplied entity list.

    THE single implementation of the ``_pre_detected`` path, shared by
    ``redact()`` and ``redact_pseudonym_llm()`` — they had byte-identical copies,
    and a fix landing in one and not the other is exactly how the post-merge
    coverage leak reached a public export unnoticed.

    A pre-detected list is caller-supplied, so it must not skip either guard.
    This path never runs ``filter_self_reference`` and produces no hints, hence
    ``hints=None``: no ``self_reference`` entity was ever dropped here, so only
    the type filter can have dropped a merge winner.

    Returns ``(entities, restored_types)``; ``restored_types`` is PII-free (type
    names only) and empty when the invariant did not fire.

    Raises:
        ValueError: if any entity's span is malformed — negative ``start``/``end``,
            ``start > end``, or ``start`` past the end of ``text``. This path takes
            caller-supplied spans (unlike ``_detect``'s Rust-produced ones) and
            builds the pure-Python ``PatternMatch`` directly, so a malformed span
            is never range-checked by the PyO3 ``usize`` wrapper the way
            ``_detect``'s entities are — left unchecked, it either fails open (a
            garbage splice that skips the intended redaction) or corrupts the
            output. An ``end`` past ``len(text)`` is intentionally NOT rejected
            here: Rust ``assemble_splice`` clamps it at splice time, so a
            documented out-of-range end (e.g. a caller passing a whole-line span
            without measuring its exact length) still redacts to the end of the
            text, and the original (unclamped) span is preserved in
            ``report=True`` entity details.
    """
    for e in pre_detected:
        if e.start < 0 or e.end < 0 or e.start > e.end or e.start > len(text):
            raise ValueError(
                f"pre_detected span out of range: ({e.start}, {e.end}) for text length {len(text)}"
            )
    merged = merge_entities(pre_detected, text=text)
    entities = _apply_type_filter(merged, types, types_exclude)
    return restore_lost_coverage(
        pre_detected,
        merged,
        entities,
        types=types,
        types_exclude=types_exclude,
        hints=None,
        text=text,
    )


_LANG_NER_ADAPTERS = {
    "zh": "argus_redact.lang.zh.ner_adapter",
    "en": "argus_redact.lang.en.ner_adapter",
    "ja": "argus_redact.lang.ja.ner_adapter",
    "ko": "argus_redact.lang.ko.ner_adapter",
    "de": "argus_redact.lang.de.ner_adapter",
    "uk": "argus_redact.lang.uk.ner_adapter",
    "in": "argus_redact.lang.in_.ner_adapter",
}

VALID_MODES = ("auto", "fast", "ner")


def _validate_mode(mode: str) -> None:
    """Raise ``ValueError`` for a ``mode`` outside ``VALID_MODES``.

    Extracted from ``_validate_redact_inputs`` so the structured faces
    (``redact_json``/``redact_csv``) can validate ``mode`` on its own — they have
    no single ``text`` string to size-check, so running the FULL validator would
    impose ``MAX_INPUT_SIZE`` (a whole-document byte cap ``structured.py`` never
    had) on a JSON document or CSV table. Byte-identical message to the check
    ``_validate_redact_inputs`` used to run inline, so ``redact()`` /
    ``redact_pseudonym_llm`` error text is unchanged.
    """
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode '{mode}'. Must be one of: {', '.join(VALID_MODES)}")


def _validate_redact_inputs(
    text: str,
    mode: str,
    types: list[str] | None,
    types_exclude: list[str] | None,
) -> None:
    """Shared entry-guard for the two redact paths — ``_redact_impl`` (the frozen
    ``redact()`` internal) and ``redact_pseudonym_llm``.

    Both carried a byte-identical block; extracting it keeps the two entry
    contracts from drifting. Raises the SAME exception types, messages, and order
    as before: a non-str ``text`` → ``TypeError``; ``text`` over ``MAX_INPUT_SIZE``
    → ``ValueError``; an invalid ``mode`` → ``ValueError``; ``types`` and
    ``types_exclude`` both set → ``ValueError``.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be a string, got {type(text).__name__}")
    if len(text) > MAX_INPUT_SIZE:
        raise ValueError(
            f"Input text ({len(text)} chars) exceeds maximum allowed size "
            f"({MAX_INPUT_SIZE} chars). Split into smaller chunks."
        )
    _validate_mode(mode)
    if types is not None and types_exclude is not None:
        raise ValueError("types and types_exclude are mutually exclusive")


_pattern_cache: dict[tuple[str, ...], list[dict]] = {}


def _load_patterns(lang: str | list[str]) -> list[dict]:
    """Load regex patterns for the given language(s). Cached per language combo.

    Pattern DATA is the SSOT in argus-redact-core (RON), read via
    ``core_patterns`` (a thin reader over ``_core.builtin_patterns``). Every
    builtin pattern names its validator as a Rust ``validator`` string, so its
    regex AND validation run inline in Rust (as of v0.7.7 this includes the
    formerly-deferred organization/school/jwt validators). Adapter / non-builtin
    patterns may still carry a Python ``validate`` callable, handled by
    ``pure/patterns.py``. The compiled core is required.
    """
    langs = tuple(lang) if isinstance(lang, list) else (lang,)
    if langs in _pattern_cache:
        return _pattern_cache[langs]

    # Validate language codes up front so the unknown-lang ValueError holds.
    # "shared" is not a requestable lang on its own (it is always merged in
    # below); requesting it raises, which the parity test relies on to skip the
    # synthetic "shared" corpus.
    _validate_langs(langs)

    all_patterns = core_patterns("shared")
    for code in langs:
        if code == "shared":
            continue
        all_patterns.extend(core_patterns(code))

    # Always also load `language_neutral` patterns (CN structured numeric IDs, the
    # en card PAN) from any source lang not requested — those digits are the same
    # regardless of surrounding script, so they must be detectable in en/ja/ko/…
    # text too. The per-pattern flag is the single source of truth (no separate
    # allowlist, no denylist): a neutral pattern that duplicates a requested lang's
    # native one (en credit_card vs zh bank_card) is collapsed by the overlap merge,
    # and the spurious near_miss it used to raise is suppressed at the hint layer.
    # Mirrors argus_redact_core::redact_l1::load_patterns so the
    # _load_patterns-based detection parity tests match.
    for src in _LANG_PATTERNS:
        if src in langs:
            continue
        all_patterns.extend(p for p in core_patterns(src) if p.get("language_neutral"))

    _pattern_cache[langs] = all_patterns
    return all_patterns


def _get_ner_adapters(lang: str | list[str], *, unavailable: list[str] | None = None) -> list:
    """Load ALL available NER adapters for the given languages.

    ``unavailable``, if given, is MUTATED in place with the requested lang codes
    that HAVE a registered adapter but could not be loaded. Same out-param idiom
    as ``timing`` in ``_detect`` — it keeps the return value a plain list, which
    is what every caller (and every test that stubs this function) expects.
    Callers use it to tell a FULL load from a PARTIAL one: a non-empty adapter
    list alone cannot, and reporting ``layer_2_status="ok"`` while one requested
    language's model is missing is how English PII went silently undetected on a
    ``lang=["zh", "en"]`` call with only the zh extra installed.

    ``OSError`` is caught alongside the import errors on purpose: it is what the
    DOCUMENTED install path actually raises. ``pip install argus-redact[en]``
    installs spaCy but not the model, and ``spacy.load("en_core_web_sm")`` then
    raises ``OSError`` ("[E050] Can't find model"), which is not an
    ``ImportError`` subclass — so it used to escape this loader entirely and
    reach the caller as a hard crash (a 500 over HTTP), bypassing both the
    ``mode="ner"`` LayerUnavailableError with its install hint and the
    ``mode="auto"`` degradation contract.
    """
    langs = [lang] if isinstance(lang, str) else list(lang)
    adapters = []

    for code in langs:
        if code not in _LANG_NER_ADAPTERS:
            continue
        try:
            mod = importlib.import_module(_LANG_NER_ADAPTERS[code])
            adapter = mod.create_adapter()
            adapter.load()
            adapters.append(adapter)
        except (ModuleNotFoundError, ImportError, OSError):
            if unavailable is not None:
                unavailable.append(code)

    return adapters


def _gate_en_ner_person(
    text: str,
    matches: list[PatternMatch],
    pii_entities: list,
) -> list[PatternMatch]:
    """Evidence-gate English L2 NER ``person`` candidates through the L1 scorer.

    spaCy English NER (``en_core_web_sm``) is high-recall/noisy on prose; ungated,
    its ``person`` spans enter the result set raw and destroy precision while L1
    English person detection is rigorously evidence-gated. This closes that
    asymmetry by routing each L2 ``person`` candidate through the SAME Rust
    evidence scorer L1 uses (``_core.score_person_candidates_en`` →
    ``person_en::score_person_candidate``): a title / name-like lead / PII
    proximity keeps it, an uncorroborated bare-prose span is dropped. The
    scoring AND the keep/drop threshold are single-sourced in Rust — no scoring is
    duplicated here.

    ``pii_entities`` are the L1 structural-PII matches (the proximity signal,
    matching what L1 person detection receives). Non-``person`` candidates
    (location / organization) pass through untouched.
    """
    person_pos = [i for i, m in enumerate(matches) if m.type == "person"]
    if not person_pos:
        return matches
    candidates = [(matches[i].start, matches[i].end) for i in person_pos]
    keep_mask = _core.score_person_candidates_en(text, candidates, pii_entities or None, None)
    dropped = {pos for pos, keep in zip(person_pos, keep_mask) if not keep}
    if not dropped:
        return matches
    return [m for i, m in enumerate(matches) if i not in dropped]


def _get_semantic_adapter():
    """Create an Ollama semantic adapter. Returns None if unavailable."""
    try:
        from argus_redact.impure.ollama_adapter import OllamaAdapter

        return OllamaAdapter()
    except ImportError:
        return None


def _tag_layer(entities: list[PatternMatch], layer: int) -> list[PatternMatch]:
    """Tag entities with their source layer if not already tagged."""
    return [
        PatternMatch(
            text=e.text,
            type=e.type,
            start=e.start,
            end=e.end,
            confidence=e.confidence,
            layer=layer if e.layer == 0 else e.layer,
        )
        for e in entities
    ]


def _detect(
    text: str,
    *,
    lang: str | list[str],
    mode: str,
    names: list[str] | None,
    types: list[str] | None,
    types_exclude: list[str] | None,
    strict: bool = False,
    restored_types: list[str] | None = None,
    cancel_token: object | None = None,
) -> tuple[list[PatternMatch], list[str], dict, dict]:
    """Run the full detection pipeline (L1 regex + L1b person + L2 NER + L3 LLM + merge).

    Returns:
        entities: final filtered entity list
        langs: resolved language list (after auto-detect)
        timing: numeric per-stage timings (ms) — values summed for total_ms
        layer_stats: counts/status per layer (for detailed/report output)

    ``restored_types``, if given, is MUTATED in place with the PII-free type
    names of any entity the post-merge coverage invariant had to re-admit. Same
    out-param idiom as ``timing``, kept out of the 4-tuple return, which three
    tests unpack positionally.
    """
    timing: dict[str, float] = {}
    entities: list[PatternMatch] = []
    langs = [lang] if isinstance(lang, str) else list(lang)
    _validate_langs(langs)
    _warn_ablation_once()

    # Layer 1 (regex + person) — single Rust engine call. ``detect_l1`` reproduces
    # internally: normalize_text → match_patterns (over _load_patterns) →
    # map_spans_to_original → produce_hints_l1 → get_person_threshold →
    # zh/en person → names-only fallback. It returns the RAW (pre-merge) L1
    # components: ``layer1`` (the L1a regex matches, already tagged LAYER_REGEX,
    # spans mapped back to original text), ``person`` (zh-then-en or names-only,
    # also tagged LAYER_REGEX), ``regions`` (evidence-gated zh admin-region
    # ``location`` matches, also tagged LAYER_REGEX), ``job_titles`` (evidence-gated
    # zh occupation ``job_title`` matches, also tagged LAYER_REGEX), ``framework``
    # (evidence-gated zh framework detectors — conditions/``medical`` + hobbies/
    # ``hobby`` — also tagged LAYER_REGEX), the internal L1 hints, and validator
    # ``near_misses``. detect_l1 takes the ORIGINAL text (it normalizes internally).
    t0 = time.perf_counter()
    # ``cancel_token`` (a ``_core.CancelToken`` or None) opts L1 into cooperative
    # cancellation: a token tripped from another thread makes this scan raise
    # ``_core.ScanAborted`` at its next poll boundary, reclaiming the CPU. None (the
    # default and every non-server caller) is byte-identical to the old no-token call.
    layer1, person, regions, job_titles, framework, l1_hints, near_misses = _core.detect_l1(
        text, langs, names or [], cancel_token=cancel_token
    )
    timing["layer_1_ms"] = (time.perf_counter() - t0) * 1000
    entities.extend(layer1)
    entities.extend(person)
    entities.extend(regions)
    entities.extend(job_titles)
    entities.extend(framework)
    layer1_count = len(layer1) + len(person) + len(regions) + len(job_titles) + len(framework)

    # Hints come fully from the Rust engine now: detect_l1 emits all 4 types
    # (pii_density / near_miss_format / text_intent / self_reference_tier) in
    # Python order, consumed by L2 (NER gating), L3, and the report. Ablation
    # (the ARGUS_ABLATION_HINTS research hook) is applied Python-side because the
    # Rust core is environment-unaware.
    hints = _apply_ablation(l1_hints, _ablation_enabled_hints())

    # Layer 2: NER (auto or ner mode), hint-gated
    layer2_count = 0
    layer2_status = "skipped"
    if mode in ("auto", "ner"):
        # `unavailable_langs` receives the requested langs whose adapter is
        # registered but could not be loaded — the difference between a full
        # load and a partial one, which the adapter list alone cannot express.
        unavailable_langs: list[str] = []
        adapters = _get_ner_adapters(lang, unavailable=unavailable_langs)
        if not adapters:
            # Availability check runs UNCONDITIONALLY when the layer is requested
            # (NOT gated by should_skip_ner): the caller named the layer and it is
            # unavailable, so surface it even for instruction-intent input.
            if mode == "ner":
                raise LayerUnavailableError(
                    "mode='ner' requested but no NER model is available. "
                    "Install a language extra: pip install argus-redact[zh] or [en]."
                )
            # mode == "auto": best-effort degradation — warn + signal, don't raise.
            warnings.warn(
                "mode='auto': no NER model available; degrading to L1-only "
                "(set strict=True to raise instead).",
                SecurityWarning,
                stacklevel=2,
            )
            layer2_status = "no_model"
            if strict:
                raise LayerUnavailableError("mode='auto' + strict=True: no NER model available.")
        else:
            if unavailable_langs:
                # PARTIAL load. Some requested languages loaded, at least one did
                # not — so this call has NO Layer-2 coverage for those languages
                # while still returning entities from the ones that loaded. Like
                # the all-failed check above, this fires UNCONDITIONALLY (not
                # gated by should_skip_ner): availability is a property of the
                # install, not of this text. Unlike the all-failed check it does
                # not raise at mode='ner' — the layer did run, just narrower than
                # asked — so a zh-only install keeps working; strict=True is the
                # escalation for callers who need every requested language or an
                # error.
                missing = ", ".join(unavailable_langs)
                warnings.warn(
                    f"mode={mode!r}: no NER model available for language(s): {missing}; "
                    f"Layer-2 coverage is partial for this call "
                    f"(set strict=True to raise instead).",
                    SecurityWarning,
                    stacklevel=2,
                )
                if strict:
                    raise LayerUnavailableError(
                        f"mode={mode!r} + strict=True: no NER model available for "
                        f"language(s): {missing}."
                    )
            if not should_skip_ner(hints):
                # Model present AND not hint-skipped → run L2 detection.
                from argus_redact.impure.ner import detect_ner

                ner_confidence = get_ner_min_confidence(hints)
                t0 = time.perf_counter()
                for adapter in adapters:
                    ner_entities = detect_ner(text, adapter=adapter, min_confidence=ner_confidence)
                    layer2_matches = [e.to_pattern_match(layer=LAYER_NER) for e in ner_entities]
                    # English spaCy `person` candidates are evidence-gated through the
                    # SAME L1 Rust scorer (proximity signal = the L1a regex matches),
                    # so noisy bare-prose spans are dropped instead of entering raw.
                    # Other languages / non-person types are unaffected.
                    if getattr(adapter, "lang", None) == "en":
                        layer2_matches = _gate_en_ner_person(text, layer2_matches, layer1)
                    entities.extend(layer2_matches)
                    layer2_count += len(layer2_matches)
                # `partial` names what a caller can act on: the layer ran, and it
                # ran without one of the languages that was asked for. `ok` now
                # means what it always claimed to mean — every requested language
                # that has an adapter contributed.
                layer2_status = "partial" if unavailable_langs else "ok"
                timing["layer_2_ms"] = (time.perf_counter() - t0) * 1000
            # else: model present but hint-skipped → layer2_status stays "skipped"
            #       (the should_skip_ner optimization is preserved for the RUN).
            #       "skipped" describes the RUN; a partial install still warned
            #       above, because that fact is independent of this text.

    # Layer 3: Semantic LLM (auto mode only)
    layer3_count = 0
    layer3_status = "skipped"
    if mode == "auto":
        semantic_adapter = _get_semantic_adapter()
        if semantic_adapter is not None:
            from argus_redact.impure.semantic import detect_semantic

            t0 = time.perf_counter()
            try:
                sem_entities = detect_semantic(text, adapter=semantic_adapter)
                layer3_matches = [e.to_pattern_match(layer=LAYER_SEMANTIC) for e in sem_entities]
                entities.extend(layer3_matches)
                layer3_count += len(layer3_matches)
                layer3_status = "ok"
            except Exception as exc:
                # Type only, never exc_info=True: a full traceback can embed
                # input fragments from the adapter call frames.
                logger.warning("Layer 3 semantic detection failed: %s", type(exc).__name__)
                layer3_status = "error"
                warnings.warn(
                    "mode='auto': Layer-3 semantic detection failed; continuing "
                    "with L1+L2 (set strict=True to raise instead).",
                    SecurityWarning,
                    stacklevel=2,
                )
                if strict:
                    raise LayerUnavailableError(
                        "mode='auto' + strict=True: Layer-3 semantic detection failed."
                    ) from None
            timing["layer_3_ms"] = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    pre_merge = entities
    entities = merge_entities(pre_merge, text=text)
    if os.environ.get("ARGUS_ABLATION_NO_BOOST") != "1":
        entities = boost_cross_layer(entities, pre_merge)
    merged = entities
    entities = filter_self_reference(entities, hints)
    timing["merge_ms"] = (time.perf_counter() - t0) * 1000

    # Apply type filtering (shared with the _pre_detected branch of redact()).
    entities = _apply_type_filter(entities, types, types_exclude)

    # Post-merge coverage invariant: both filters above drop entities by type,
    # and a dropped entity may have absorbed a DIFFERENT real entity during the
    # merge. Re-admit anything whose coverage they destroyed. See
    # argus_redact.pure.coverage.
    entities, _restored = restore_lost_coverage(
        pre_merge,
        merged,
        entities,
        types=types,
        types_exclude=types_exclude,
        hints=hints,
        text=text,
    )
    if restored_types is not None:
        restored_types.extend(_restored)

    layer_stats = {
        "layer1_count": layer1_count,
        "layer2_count": layer2_count,
        "layer2_status": layer2_status,
        "layer3_count": layer3_count,
        "layer3_status": layer3_status,
    }
    return entities, langs, timing, layer_stats


def _replace_and_emit(
    text: str,
    entities: list[PatternMatch],
    *,
    salt: int | bytes | None,
    existing_key: dict | None,
    key_file: str | None,
    config: dict | None,
    lang: str | list[str],
    langs: list[str],
    timing: dict,
    mode: str,
    unified_prefix: str | None = None,
    security_events: list[dict] | None = None,
    _allow_internal_strategies: bool = False,
) -> tuple[str, dict, dict[str, list[str]]]:
    """Apply replacement, run grammar normalization, emit telemetry, persist key file.

    Mutates `timing` in place by adding `replace_ms`. The caller is responsible
    for any further use of `timing` (e.g., detailed-output stats).

    ``security_events``, if given, is MUTATED in place: a ``mask_collision``
    event is appended when this call's masked-strategy entities
    collided. Same out-param idiom as `timing` — kept separate from the public
    3-tuple return so this internal signature stays additive.

    ``_allow_internal_strategies`` is internal: forwarded to ``replace()`` so a
    caller that builds its own config with an internal-only strategy (the
    pseudonym-llm audit pass's ``remove_bracketed``) can opt out of the
    public-strategy config check. Default ``False`` keeps every user-facing path
    strict.

    Returns ``(redacted_text, key, aliases)``. ``aliases`` carries the cross-language
    transliterations emitted by realistic-strategy fakers (empty dict when none ran).
    """
    t0 = time.perf_counter()
    mask_collisions: list[str] = []
    redacted, result_key, aliases = replace(
        text,
        entities,
        salt=salt,
        key=existing_key,
        config=config,
        langs=langs,
        unified_prefix=unified_prefix,
        _mask_collisions=mask_collisions,
        _allow_internal_strategies=_allow_internal_strategies,
    )
    effective_lang = _effective_lang(lang)
    if effective_lang == "en":
        redacted = normalize_grammar_en(redacted, list(result_key.values()))
    timing["replace_ms"] = (time.perf_counter() - t0) * 1000

    if security_events is not None and mask_collisions:
        from argus_redact.pure.replacer import mask_collision_event

        _mc_event = mask_collision_event(mask_collisions)
        if _mc_event:
            security_events.append(_mc_event)

    # Emit telemetry — zero overhead when no hook set
    if _telemetry_hook_active():
        _emit_telemetry(text, timing, entities, langs, mode)

    if key_file is not None and result_key:
        from argus_redact._safe_io import safe_atomic_write_text

        safe_atomic_write_text(
            key_file,
            json.dumps(result_key, ensure_ascii=False, indent=2),
            mode=0o600,
        )

    return redacted, result_key, aliases


def _build_type_map(key: dict[str, str], entities: list[PatternMatch]) -> dict[str, str]:
    """fake → SSOT PII type: invert ``key`` (fake→original) and read each entity's
    ``.type``. Single source shared by ``redact(with_types=True)`` and
    ``redact_pseudonym_llm``'s ``result.types`` (called once per replace pass)."""
    reverse = {original: fake for fake, original in key.items()}
    return {reverse[e.text]: e.type for e in entities if e.text in reverse}


@overload
def redact(
    text: str,
    *,
    report: Literal[True],
    detailed: bool = False,
    with_types: bool = False,
    key: dict | str | None = None,
    lang: str | list[str] = "zh",
    mode: str = "fast",
    salt: int | bytes | None = None,
    config: dict | str | None = None,
    names: list[str] | None = None,
    profile: str | None = None,
    types: list[str] | None = None,
    types_exclude: list[str] | None = None,
    unified_prefix: str | None = None,
    strict: bool = False,
    _pre_detected: "list[PatternMatch] | None" = None,
) -> RedactReport:
    """One call's full report (`report=True`)."""
    ...


@overload
def redact(
    text: str,
    *,
    report: Literal[False] = False,
    detailed: Literal[True],
    with_types: bool = False,
    key: dict | str | None = None,
    lang: str | list[str] = "zh",
    mode: str = "fast",
    salt: int | bytes | None = None,
    config: dict | str | None = None,
    names: list[str] | None = None,
    profile: str | None = None,
    types: list[str] | None = None,
    types_exclude: list[str] | None = None,
    unified_prefix: str | None = None,
    strict: bool = False,
    _pre_detected: "list[PatternMatch] | None" = None,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Redacted text, key, and per-call details (`detailed=True`)."""
    ...


@overload
def redact(
    text: str,
    *,
    report: Literal[False] = False,
    detailed: Literal[False] = False,
    with_types: Literal[True],
    key: dict | str | None = None,
    lang: str | list[str] = "zh",
    mode: str = "fast",
    salt: int | bytes | None = None,
    config: dict | str | None = None,
    names: list[str] | None = None,
    profile: str | None = None,
    types: list[str] | None = None,
    types_exclude: list[str] | None = None,
    unified_prefix: str | None = None,
    strict: bool = False,
    _pre_detected: "list[PatternMatch] | None" = None,
) -> tuple[str, dict[str, str], dict[str, str]]:
    """Redacted text, key, and a replacement-to-PII-type map (`with_types=True`)."""
    ...


@overload
def redact(
    text: str,
    *,
    report: Literal[False] = False,
    detailed: Literal[False] = False,
    with_types: Literal[False] = False,
    key: dict | str | None = None,
    lang: str | list[str] = "zh",
    mode: str = "fast",
    salt: int | bytes | None = None,
    config: dict | str | None = None,
    names: list[str] | None = None,
    profile: str | None = None,
    types: list[str] | None = None,
    types_exclude: list[str] | None = None,
    unified_prefix: str | None = None,
    strict: bool = False,
    _pre_detected: "list[PatternMatch] | None" = None,
) -> tuple[str, dict[str, str]]:
    """Redacted text and key (the default shape)."""
    ...


@overload
def redact(
    text: str,
    *,
    report: bool = False,
    detailed: bool = False,
    with_types: bool = False,
    key: dict | str | None = None,
    lang: str | list[str] = "zh",
    mode: str = "fast",
    salt: int | bytes | None = None,
    config: dict | str | None = None,
    names: list[str] | None = None,
    profile: str | None = None,
    types: list[str] | None = None,
    types_exclude: list[str] | None = None,
    unified_prefix: str | None = None,
    strict: bool = False,
    _pre_detected: "list[PatternMatch] | None" = None,
) -> (
    tuple[str, dict[str, str]]
    | tuple[str, dict[str, str], dict[str, Any]]
    | tuple[str, dict[str, str], dict[str, str]]
    | RedactReport
):
    """Flags passed as a plain `bool` (not a literal) — returns the union."""
    ...


def redact(
    text: str,
    *,
    key: dict | str | None = None,
    lang: str | list[str] = "zh",
    mode: str = "fast",
    salt: int | bytes | None = None,
    config: dict | str | None = None,
    names: list[str] | None = None,
    detailed: bool = False,
    report: bool = False,
    with_types: bool = False,
    profile: str | None = None,
    types: list[str] | None = None,
    types_exclude: list[str] | None = None,
    unified_prefix: str | None = None,
    strict: bool = False,
    _pre_detected: "list[PatternMatch] | None" = None,
) -> (
    tuple[str, dict[str, str]]
    | tuple[str, dict[str, str], dict[str, Any]]
    | tuple[str, dict[str, str], dict[str, str]]
    | RedactReport
):
    """Detect and replace PII in text.

    Args:
        mode: Detection mode.
            - "fast" (default): regex only. Zero deps, sub-ms, deterministic.
              English names / standalone Chinese names are NOT detected at this level
              — pass them via `names=[...]` or use "ner" / "auto".
            - "ner": regex + NER model (requires spacy/hanlp). Detects bare names.
            - "auto": regex + NER + semantic LLM (requires Ollama). Maximum coverage.
        names: List of known names/entities to always redact (works in fast mode).
        report: Return a RedactReport with risk assessment and audit info.
        with_types: Return a 3-tuple (redacted, key, types) where types maps replacement→PII type.
        profile: Compliance profile name ("default", "pipl", "gdpr", "hipaa").
        types: Whitelist of PII type names to detect.
        types_exclude: Blacklist of PII type names to skip.

    Returns:
        (redacted_text, key) by default.
        (redacted_text, key, details) when detailed=True.
        RedactReport when report=True.
    """
    return _redact_impl(
        text,
        key=key,
        lang=lang,
        mode=mode,
        salt=salt,
        config=config,
        names=names,
        detailed=detailed,
        report=report,
        with_types=with_types,
        profile=profile,
        types=types,
        types_exclude=types_exclude,
        unified_prefix=unified_prefix,
        strict=strict,
        cancel_token=None,
        _pre_detected=_pre_detected,
    )


def _redact_impl(
    text: str,
    *,
    key: dict | str | None = None,
    lang: str | list[str] = "zh",
    mode: str = "fast",
    salt: int | bytes | None = None,
    config: dict | str | None = None,
    names: list[str] | None = None,
    detailed: bool = False,
    report: bool = False,
    with_types: bool = False,
    profile: str | None = None,
    types: list[str] | None = None,
    types_exclude: list[str] | None = None,
    unified_prefix: str | None = None,
    strict: bool = False,
    cancel_token: object | None = None,
    _pre_detected: "list[PatternMatch] | None" = None,
):
    """Internal full redact pipeline; ``cancel_token`` opts the L1 scan into
    cooperative cancellation for the HTTP server. Public ``redact()`` wraps this
    with ``cancel_token=None``.
    """
    _validate_redact_inputs(text, mode, types, types_exclude)

    # Fail closed if the compiled core is missing. _core has been mandatory since
    # v0.7.1; without it the fast path would otherwise call detect_l1 on None and
    # raise an opaque AttributeError. Read HAS_CORE off the loader module (not a
    # module-level alias) so the value is resolved per call. A privacy tool must
    # never silently pass text through unredacted when its detection engine is gone.
    import argus_redact._core_loader as _cl

    if not _cl.HAS_CORE:
        raise ImportError(
            "argus-redact requires the compiled _core extension for redaction "
            "(install the wheel or build with maturin)."
        )

    if salt is not None and (
        isinstance(salt, int) or (isinstance(salt, (bytes, bytearray)) and len(salt) < 16)
    ):
        warnings.warn(
            "low-entropy salt: an integer or short salt is grid-searchable on small "
            "PII domains; prefer salt=os.urandom(32) for the forward-secure mapping claim.",
            SecurityWarning,
            stacklevel=2,
        )

    # Resolve config from file path — BEFORE the profile merge below, so
    # `config` is always a dict (or None) by the time profile_config.update()
    # runs. (Was below the profile block; a str config there crashed with
    # "ValueError: dictionary update sequence element #0 has length 1".)
    if isinstance(config, str):
        config_path = Path(config)
        if not config_path.exists():
            raise FileNotFoundError(f"Config file not found: {config}")
        if config_path.suffix in (".yaml", ".yml"):
            import yaml

            try:
                loaded = yaml.safe_load(_safe_read_text(config_path))
            except yaml.YAMLError as exc:
                raise ValueError(f"Config file is not valid YAML: {config_path}: {exc}") from exc
        else:
            try:
                loaded = json.loads(_safe_read_text(config_path))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Config file is not valid JSON: {config_path}: {exc}") from exc
        # A config file must hold a mapping. A list/scalar would otherwise reach the
        # per-type merge below and fail there with an opaque attribute error far from
        # the offending file.
        if not isinstance(loaded, dict):
            raise ValueError(
                f"Config file must contain a mapping (dict), got "
                f"{type(loaded).__name__}: {config_path}"
            )
        config = loaded

    # Resolve profile → types filter + strategy overrides
    if profile is not None:
        from argus_redact.specs.profiles import get_profile

        prof = get_profile(profile)
        if types is None and "types" in prof:
            types = prof["types"]
        if "config" in prof:
            # Profile config is base; user config overrides, per-type. A
            # shallow `profile_config.update(config)` would REPLACE a
            # per-type dict wholesale, dropping any profile field (e.g.
            # "strategy") the user's override didn't mention — silently
            # downgrading e.g. gdpr's phone "remove" to the default "mask"
            # when the caller only meant to tweak "visible_suffix". Merge
            # one level deep instead: for a type present in both, user
            # fields override profile fields but profile fields the user
            # omitted survive. `profile_config` is a fresh top-level dict
            # (from `dict(...)`), but its per-type VALUES are the same
            # objects as the shared profile source (profiles may reuse one
            # config dict across profiles) — build a NEW dict per merged
            # type rather than mutating in place, so the cached profile
            # is never poisoned for later calls.
            profile_config = dict(prof["config"])
            if config:
                for type_key, user_type_config in config.items():
                    base_type_config = profile_config.get(type_key)
                    if isinstance(base_type_config, dict) and isinstance(user_type_config, dict):
                        profile_config[type_key] = {
                            **base_type_config,
                            **user_type_config,
                        }
                    else:
                        profile_config[type_key] = user_type_config
            config = profile_config

    # Resolve key
    existing_key: dict | None = None
    key_file: str | None = None
    if isinstance(key, str):
        key_file = key
        path = Path(key_file)
        if path.exists():
            try:
                loaded_key = json.loads(_safe_read_text(path))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Key file is not valid JSON: {path}: {exc}") from exc
            if not isinstance(loaded_key, dict):
                raise ValueError(
                    f"Key file must contain a mapping (dict), got "
                    f"{type(loaded_key).__name__}: {path}"
                )
            existing_key = loaded_key
        else:
            existing_key = {}
    elif isinstance(key, dict):
        existing_key = dict(key)

    if lang == "auto":
        lang = detect_languages(text)

    # Detection is unified on ONE path for every mode and return shape: _detect
    # (Rust _core.detect_l1 under the hood, which skips L2/L3 in fast mode) runs
    # the detection ONCE, then _replace_and_emit (Rust _core.replace) does the
    # replacement. Fast / detailed / with_types / report differ only in the
    # final return-shape dispatch below, never in how detection runs. The Python
    # fast-mode path therefore detects exactly once and honors ARGUS_ABLATION_HINTS
    # (applied via _apply_ablation to the Rust-produced hints in _detect).
    #
    # _core.redact_l1 (detect_l1 → merge → filter → replace, all in Rust as a
    # single bundled call) is built, bound, and tested, but is NOT used by this
    # shim — it is the entry point reserved for the upcoming iOS C ABI.
    _restored_types: list[str] = []
    if _pre_detected is not None:
        entities, _restored = _pre_detected_pipeline(_pre_detected, types, types_exclude, text)
        _restored_types.extend(_restored)
        langs = [lang] if isinstance(lang, str) else list(lang)
        # The _detect branch validates langs; this branch skips it, so the
        # empty-lang guard must run here too (otherwise the report build's
        # lang[0] would IndexError on lang=[]).
        _validate_langs(langs)
        timing: dict[str, float] = {}
        layer_stats = {
            "layer1_count": 0,
            "layer2_count": 0,
            "layer2_status": "skipped",
            "layer3_count": 0,
            "layer3_status": "skipped",
        }
    else:
        entities, langs, timing, layer_stats = _detect(
            text,
            lang=lang,
            mode=mode,
            names=names,
            types=types,
            types_exclude=types_exclude,
            strict=strict,
            restored_types=_restored_types,
            cancel_token=cancel_token,
        )

    warn_coverage_restored(_restored_types)

    _security_events: list[dict] = []
    redacted, result_key, _aliases = _replace_and_emit(
        text,
        entities,
        salt=salt,
        existing_key=existing_key,
        key_file=key_file,
        config=config,
        lang=lang,
        langs=langs,
        timing=timing,
        mode=mode,
        unified_prefix=unified_prefix,
        security_events=_security_events,
    )

    # Return-shape dispatch — precedence (locked by tests/core/test_redact_return_shapes.py):
    #   1. report=True    → RedactReport object (richest; supersedes everything)
    #   2. detailed=True  → 3-tuple (redacted, key, details_dict)
    #   3. with_types=True → 3-tuple (redacted, key, types_dict)
    #   4. default        → 2-tuple (redacted, key)
    # When both `detailed` and `with_types` are set, `detailed` wins (its
    # details_dict already carries per-entity type info, so no caller-visible loss).

    if report or detailed:
        reverse_key = {v: k for k, v in result_key.items()}
        entity_details = [
            {
                "original": e.text,
                "replacement": reverse_key.get(e.text, ""),
                "type": e.type,
                "layer": e.layer,
                "start": e.start,
                "end": e.end,
                "confidence": e.confidence,
            }
            for e in entities
        ]
        total_ms = sum(timing.values())
        stats = {
            "total": len(entity_details),
            "layer_1": layer_stats["layer1_count"],
            "layer_2": layer_stats["layer2_count"],
            "layer_2_status": layer_stats["layer2_status"],
            "layer_3": layer_stats["layer3_count"],
            "layer_3_status": layer_stats["layer3_status"],
            "duration_ms": round(total_ms, 2),
            **{k: round(v, 2) for k, v in timing.items()},
        }

        # PII-free security events (keep-downgrade + mask-collision) shared by
        # both the report and detailed return shapes; residual
        # flag is report-only. `_security_events` (mask_collision) was collected
        # by `_replace_and_emit` above — Rust is the sole authority on whether a
        # real mask-family collision happened, unlike keep_downgraded (which is
        # re-derived here from `entities`/`config`, see `keep_downgraded_event`).
        from argus_redact.pure.replacer import keep_downgraded_event, residual_personal_data

        _kd_event = keep_downgraded_event(entities, config)
        security_events = [_kd_event] if _kd_event else []
        _cr_event = coverage_restored_event(_restored_types)
        if _cr_event:
            security_events.append(_cr_event)
        security_events.extend(_security_events)

        if report:
            # Precedence 1: report wins over everything
            from argus_redact._types import RedactReport
            from argus_redact.pure.coverage_table import coverage_advisory, layers_used
            from argus_redact.pure.risk import assess_risk
            from argus_redact.specs import lookup

            # Build risk input with cached sensitivity lookup. The score TIER
            # and the PIPL/GDPR/HIPAA article set must resolve from ONE language
            # entry: assess_risk resolves the articles via Rust
            # compliance_for(effective_lang, t) — exact effective-lang match,
            # else the first-registered entry — so the sensitivity that feeds the
            # score tier must come from that SAME typedef. Keying off the
            # first-registered (zh) entry made the two disagree for every zh+en
            # type (person / phone / date_of_birth / religion / political /
            # self_reference), so the report classified ordinary-PII while
            # scoring high/critical (or the inverse). Reuse the redact.py:693
            # effective-lang idiom; the empty case is already rejected upstream.
            effective_lang = _effective_lang(lang)
            sens_cache: dict[str, int] = {}
            risk_entities = []
            for e in entity_details:
                t = e["type"]
                if t not in sens_cache:
                    typedefs = lookup(t)
                    if typedefs:
                        # Mirror compliance_for's selection EXACTLY: exact
                        # effective-lang match, else first-registered
                        # (== lookup(t)[0]). The first-registered fallback is
                        # also the FALLBACK when compliance_for returns None —
                        # a register_pii_type type absent from risk_data.ron
                        # still scores off its registered sensitivity.
                        chosen = next(
                            (td for td in typedefs if td.lang == effective_lang),
                            typedefs[0],
                        )
                        sens_cache[t] = chosen.sensitivity
                    else:
                        sens_cache[t] = 2
                risk_entities.append({"type": t, "sensitivity": sens_cache[t]})
            risk = assess_risk(risk_entities, lang=effective_lang)

            return RedactReport(
                redacted_text=redacted,
                key=result_key,
                entities=tuple(entity_details),
                stats=stats,
                risk=risk,
                residual_personal_data=residual_personal_data(entities),
                security_events=tuple(security_events),
                coverage=coverage_advisory(langs, mode, ran_detection=_pre_detected is None),
                layers_used=layers_used(entities),
            )

        # Precedence 2: detailed (no report) — wins over with_types
        return (
            redacted,
            result_key,
            {
                "entities": entity_details,
                "stats": stats,
                "security_events": security_events,
            },
        )

    if with_types:
        # Precedence 3: with_types only — replacement → PII type mapping
        return redacted, result_key, _build_type_map(result_key, entities)

    # Precedence 4: default
    return redacted, result_key
