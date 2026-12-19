"""Shared helpers for L1 redact_l1 differential tests (not collected as tests)."""

from __future__ import annotations

import importlib.util
from typing import Any

import argus_redact._core as _core

from argus_redact import redact
from argus_redact.glue.redact import _detect
from argus_redact.pure.replacer import _KEEP_WHITELIST, DEFAULT_PREFIXES, _build_type_info

SALT = 42  # matches the T1 fixture freeze.


def _core_redact_fast(
    text, lang, *, config=None, names=None, types=None, types_exclude=None, unified_prefix=None
):
    """Drive `_core.redact_l1` the way the Python fast-mode pipeline does.

    Builds `type_info` / `custom_fakers` via the SAME `_build_type_info` the
    Python `replace()` uses, resolves prefixes / keep_whitelist identically,
    and forwards the detect_l1 `lang` / `names` + the type filter. Returns the
    redact_l1 5-tuple (redacted, key, aliases, keep_downgraded, mask_collisions).
    """
    entities, resolved_langs, _, _ = _detect(
        text, lang=lang, mode="fast", names=names, types=types, types_exclude=types_exclude
    )
    type_info, custom_fakers = _build_type_info(entities, config, resolved_langs)
    person_prefix = DEFAULT_PREFIXES["person"]
    org_prefix = DEFAULT_PREFIXES["organization"]
    if config:
        person_prefix = config.get("person", {}).get("prefix", person_prefix)
        org_prefix = config.get("organization", {}).get("prefix", org_prefix)
    return _core.redact_l1(
        text,
        resolved_langs,
        names,
        type_info=type_info,
        salt=SALT,
        key=None,
        person_prefix=person_prefix,
        org_prefix=org_prefix,
        unified_prefix=unified_prefix,
        keep_whitelist=set(_KEEP_WHITELIST),
        types=set(types) if types else None,
        types_exclude=set(types_exclude) if types_exclude else None,
        custom_fakers=custom_fakers or None,
    )


def _py_redact_fast(
    text, lang, *, config=None, names=None, types=None, types_exclude=None, unified_prefix=None
):
    """LIVE Python `redact(mode="fast")` — the independent reference for family B."""
    kw: dict[str, Any] = dict(mode="fast", lang=lang, salt=SALT, config=config)
    if names is not None:
        kw["names"] = names
    if types is not None:
        kw["types"] = types
    if types_exclude is not None:
        kw["types_exclude"] = types_exclude
    if unified_prefix is not None:
        kw["unified_prefix"] = unified_prefix
    return redact(text, **kw)


_REAL_FIND_SPEC = importlib.util.find_spec


def patch_ner_engines(monkeypatch, *, hanlp: bool, spacy: bool) -> None:
    """Force ``importlib.util.find_spec`` to report hanlp/spacy availability.

    Delegates every other module name to the real lookup so adapter-module
    checks (which reflect real installed files) are untouched.
    """

    def fake(name, *args, **kwargs):
        if name == "hanlp":
            return object() if hanlp else None
        if name == "spacy":
            return object() if spacy else None
        return _REAL_FIND_SPEC(name, *args, **kwargs)

    monkeypatch.setattr(importlib.util, "find_spec", fake)
