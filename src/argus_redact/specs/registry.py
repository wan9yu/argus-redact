"""PII type registry — central definition of all PII types."""

from __future__ import annotations

import dataclasses
import itertools
from dataclasses import dataclass, field
from typing import Callable

from argus_redact.pure._strategy_kind import is_strategy_reversible
from argus_redact.specs._compliance import gdpr_art10_for as _gdpr_art10_for
from argus_redact.specs._compliance import gdpr_special_for as _gdpr_special_for
from argus_redact.specs._compliance import hipaa_for as _hipaa_for
from argus_redact.specs._compliance import pipl_articles_for as _pipl_articles_for


@dataclass(frozen=True)
class PIITypeDef:
    """Complete definition of a PII type."""

    # ── Identity ──
    name: str  # "phone", "id_number"
    lang: str  # "zh", "en", "shared"

    # ── Structure ──
    format: str  # "1[3-9]XXXXXXXXX"
    length: int | tuple[int, int] | None = None  # 11 or (16, 19)
    charset: str = "digits"  # "digits", "digits+X", "alnum"
    structure: dict[str, str] = field(default_factory=dict)  # segment descriptions

    # ── Validation ──
    checksum: str | None = None  # "MOD11-2", "Luhn", None
    validate: Callable[[str], bool] | None = None  # runtime validator

    # ── Context ──
    prefixes: tuple[str, ...] = ()  # context words before PII
    suffixes: tuple[str, ...] = ()  # context words after PII
    separators: tuple[str, ...] = ("",)  # allowed in-value separators

    # ── Action ──
    strategy: str = "remove"  # "mask", "pseudonym", "remove", "category"
    label: str = ""  # "[手机号已脱敏]"
    mask_rule: dict[str, int] | None = None  # {"visible_prefix": 3, "visible_suffix": 4}

    # ── Evidence ──
    examples: tuple[str, ...] = ()  # valid instances
    counterexamples: tuple[str, ...] = ()  # should NOT match
    source: str = ""  # authoritative reference

    # ── Pattern generation ──
    _patterns: tuple[dict, ...] = ()  # pre-built pattern dicts (override auto-generation)

    # ── Faker ──
    # Sole faker consumed on the redact path (v0.7.4+: `faker` field removed).
    # Built-in types leave this None — faker resolution is handled entirely in
    # Rust via the (type, lang) → faker_name SSOT (FakerResolution::Builtin);
    # reserved pools are Rust SSOT (RON data files).  A custom callable set
    # here is invoked mid-loop via the Rust PyFakerFactory callback (receives a
    # _core.ShakeRng, FakerResolution::Custom) and must be deterministic from
    # that rng.  Set faker_reserved only for adapter-defined (custom) types.
    faker_reserved: Callable | None = (
        None  # (value: str, rng: _core.ShakeRng) -> tuple[str, list[str]]
    )

    # ── Risk / Compliance ──
    sensitivity: int = 2  # 1=low, 2=medium, 3=high, 4=critical

    # PIPL / GDPR / HIPAA classification — read by `assess_risk()` and
    # exposed in `docs/pii-types.md` so downstream DPIA generators don't
    # need to mirror the rules. (v0.5.9+)
    pipl_articles: tuple[str, ...] = ()  # e.g. ("PIPL Art.13", "PIPL Art.51")
    gdpr_special_category: bool = False  # GDPR Art.9 special category
    gdpr_art10: bool = False  # GDPR Art.10 (criminal convictions and offences)
    hipaa_phi_category: str | None = None  # one of HIPAA Safe Harbor 18

    # ── Description ──
    description: str = ""

    def to_patterns(self) -> list[dict]:
        """Return the core-sourced pattern dict(s) for this type (SSOT = Rust core).

        Derived from argus_redact.lang._loader.core_patterns(self.lang), filtered to
        this typedef's `name`. Deferred validators (jwt/organization/school) arrive
        with their `validate` callable already re-attached by the loader.
        """
        from argus_redact.lang._loader import core_patterns

        return [dict(p) for p in core_patterns(self.lang) if p.get("type") == self.name]

    @property
    def is_reversible(self) -> bool:
        """Whether ``replace()→restore()`` recovers the original. Derived
        from ``self.strategy`` via the dependency-free ``_strategy_kind`` leaf
        (imported top-level — no registry ↔ replacer cycle).
        """
        return is_strategy_reversible(self.strategy)

    def to_fixtures(self) -> list[dict]:
        """Generate test fixture entries from examples and counterexamples."""
        fixtures = []
        for i, ex in enumerate(self.examples):
            fixtures.append(
                {
                    "id": f"{self.name}_spec_example_{i}",
                    "input": ex,
                    "should_match": True,
                    "type": self.name,
                    "description": f"Spec example for {self.lang}/{self.name}",
                }
            )
        for i, cx in enumerate(self.counterexamples):
            fixtures.append(
                {
                    "id": f"{self.name}_spec_counter_{i}",
                    "input": cx,
                    "should_match": False,
                    "type": self.name,
                    "description": f"Spec counterexample for {self.lang}/{self.name}",
                }
            )
        return fixtures


# ── Global registry ──

_REGISTRY: dict[tuple[str, str], PIITypeDef] = {}

# Monotonic counter bumped on every mutation of `_REGISTRY`. It is part of the
# key of the faker-resolution lru_caches in `pure/replacer.py`, which is what
# makes those caches safe against a concurrent `register()`: a resolve already
# in flight computed its result against the pre-mutation registry, so its
# insert lands under the OLD generation and is never read again. `cache_clear()`
# alone cannot do that — lru_cache exposes no lock the writer can hold, so the
# in-flight insert simply lands after the clear and the stale value survives for
# the life of the process. `itertools.count` is used for its C-level atomic
# `next()` (no GIL-release point between read and increment).
_GENERATION = itertools.count(1)
_CURRENT_GENERATION = next(_GENERATION)


def generation() -> int:
    """Current registry generation — see `_GENERATION`. Read by
    `pure.replacer._registry_generation` on every faker resolution."""
    return _CURRENT_GENERATION


def _bump_generation() -> None:
    global _CURRENT_GENERATION
    _CURRENT_GENERATION = next(_GENERATION)


def register(typedef: PIITypeDef) -> PIITypeDef:
    """Register a PII type definition.

    Compliance metadata fields are auto-derived from `name + sensitivity` via
    `specs/_compliance.py` rules. Each field falls back independently — a
    caller can pre-populate `pipl_articles` while still letting `gdpr_*` /
    `hipaa_*` derive from the central rule book.
    """
    pipl = typedef.pipl_articles or _pipl_articles_for(typedef.name)
    gdpr = typedef.gdpr_special_category or _gdpr_special_for(typedef.name)
    art10 = typedef.gdpr_art10 or _gdpr_art10_for(typedef.name)
    hipaa = typedef.hipaa_phi_category or _hipaa_for(typedef.name)
    if (pipl, gdpr, art10, hipaa) != (
        typedef.pipl_articles,
        typedef.gdpr_special_category,
        typedef.gdpr_art10,
        typedef.hipaa_phi_category,
    ):
        typedef = dataclasses.replace(
            typedef,
            pipl_articles=pipl,
            gdpr_special_category=gdpr,
            gdpr_art10=art10,
            hipaa_phi_category=hipaa,
        )
    key = (typedef.lang, typedef.name)
    _REGISTRY[key] = typedef
    # Bump BEFORE clearing: the bump is what actually invalidates (any resolve
    # still in flight inserts under the dead old generation). The clear is the
    # memory hygiene that stops dead entries accumulating in the lru_cache.
    _bump_generation()
    # Lazy import avoids the registry → replacer cycle. Invalidate the faker
    # resolution caches so a type registered after the first redact() is seen.
    from argus_redact.pure.replacer import _clear_faker_caches

    _clear_faker_caches()
    return typedef


def unregister(lang: str, name: str) -> None:
    """Remove a registration. Primarily for tests that inject temporary types."""
    _REGISTRY.pop((lang, name), None)
    _bump_generation()  # see register()
    # Lazy import avoids the registry → replacer cycle (see register()).
    from argus_redact.pure.replacer import _clear_faker_caches

    _clear_faker_caches()


def get(lang: str, name: str) -> PIITypeDef:
    """Get a PII type definition by language and name."""
    key = (lang, name)
    if key not in _REGISTRY:
        raise KeyError(f"No PII type '{name}' for lang '{lang}'")
    return _REGISTRY[key]


def lookup(name: str) -> list[PIITypeDef]:
    """Find all definitions for a PII type across languages.

    Iterates a SNAPSHOT, not `_REGISTRY` itself. `register()`/`unregister()`
    are public API and callable from any thread, so a concurrent mutation
    during this comprehension raises `RuntimeError: dictionary changed size
    during iteration` — out of the faker-resolution path, i.e. in the middle of
    a redaction, for a caller that did nothing wrong. `list(...)` is a C-level
    copy with no bytecode boundary inside it.
    """
    return [v for (_, n), v in list(_REGISTRY.items()) if n == name]


def list_types(lang: str | None = None) -> list[PIITypeDef]:
    """List all registered PII types, optionally filtered by language.

    Snapshots before iterating — see `lookup()`.
    """
    if lang:
        return [v for (lng, _), v in list(_REGISTRY.items()) if lng == lang]
    return list(_REGISTRY.values())


def build_patterns(lang: str) -> list[dict]:
    """Collect every core-sourced pattern for ``lang`` into one list.

    Test / generator helper (no runtime caller) — mirrors the runtime pattern set
    by concatenating each registered typedef's core patterns in registration
    order. It fetches ``core_patterns(lang)`` ONCE and groups by pattern ``type``,
    so the cost is O(patterns), not the O(types × patterns) a per-typedef
    ``PIITypeDef.to_patterns()`` loop incurs (each of those re-fetches and
    re-scans the whole core list). The output is identical to
    ``[p for td in list_types(lang) for p in td.to_patterns()]``.
    """
    from argus_redact.lang._loader import core_patterns

    by_type: dict[str, list[dict]] = {}
    for pattern in core_patterns(lang):
        ptype = pattern.get("type")
        if isinstance(ptype, str):
            by_type.setdefault(ptype, []).append(pattern)
    patterns: list[dict] = []
    for typedef in list_types(lang):
        patterns.extend(dict(p) for p in by_type.get(typedef.name, ()))
    return patterns
