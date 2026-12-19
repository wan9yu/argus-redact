"""Data-parity gate for the embedded zh + en person-name pools.

The RON pools in ``crates/argus-redact-core/data/{zh,en}_person.ron`` are the
fast-mode (no-NER) person-detection data. This gate locks them to the frozen
counts + sha256 captured from the original Python sources (removed in the Rust
SSOT migration; the old live-source comparison was deleted with them).
"""

from __future__ import annotations

import hashlib
from typing import Any

import argus_redact._core as _core

# ── Frozen fingerprints (captured from the live Python sources at port time) ──

EXPECTED_COUNTS = {
    "surnames_zh": 146,  # distinct chars in SURNAMES string
    "compound_surnames_zh": 16,
    "not_names_zh": 7534,
    "common_words_zh": 31257,
    "given_names_en": 206,
    "surnames_en": 643,
}

EXPECTED_SHA256 = {
    # sha256 over the raw SURNAMES string (order-load-bearing, exact).
    "surnames_zh": "13d0f2f67950dbeebdb4e694d06342518ae00432bde3d5e9b4ac440beb8be3dc",
    # sha256 over "\n".join(sorted(pool)) (order-independent).
    "compound_surnames_zh": "e4c54f36dfabff6b2ba5e995a9382d7b4eaa5457a52e4917b58002e9e41b2af8",
    "not_names_zh": "b23a31aaf4f7272a2cbb4be58d85081f28dcbac38b795b6b19dc113f387efb9c",
    "common_words_zh": "a725bd410a74cd222151d9dd719472b5e2649873483862a2a15a949ef55543fe",
    "given_names_en": "7286ace41c7c55a78e7a026fe142de46d234663c0d88dff059df346b96d3be10",
    "surnames_en": "adb6028d53c52f494b497a09c2dc49e94c6946db388eaf7e0556d88241b0a1d0",
}


def _sha_list(pool: list[str]) -> str:
    """Canonical, order-independent fingerprint of a list pool."""
    return hashlib.sha256("\n".join(sorted(pool)).encode("utf-8")).hexdigest()


def _sha_str(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _core_pools() -> dict[str, Any]:
    """RON-loaded pools via the ``_core`` accessors (the side under test)."""
    return {
        "surnames_zh": _core.person_surnames_zh(),  # str
        "compound_surnames_zh": list(_core.person_compound_surnames_zh()),
        "not_names_zh": list(_core.person_not_names_zh()),
        "common_words_zh": list(_core.person_common_words_zh()),
        "given_names_en": list(_core.person_given_names_en()),
        "surnames_en": list(_core.person_surnames_en()),
    }


_LIST_POOLS = (
    "compound_surnames_zh",
    "not_names_zh",
    "common_words_zh",
    "given_names_en",
    "surnames_en",
)


# ── Half 1: frozen-fingerprint side (always runs; survives T9) ────────────────


def test_core_pools_should_match_frozen_counts():
    pools = _core_pools()
    # surnames is a char string; its "count" is the number of distinct chars.
    assert len(set(pools["surnames_zh"])) == EXPECTED_COUNTS["surnames_zh"]
    for key in _LIST_POOLS:
        assert len(pools[key]) == EXPECTED_COUNTS[key], key
        # RON list pools carry no duplicates.
        assert len(set(pools[key])) == EXPECTED_COUNTS[key], f"{key} has duplicates"


def test_core_pools_should_match_frozen_sha256():
    pools = _core_pools()
    # surnames: exact-string fingerprint (order-load-bearing).
    assert _sha_str(pools["surnames_zh"]) == EXPECTED_SHA256["surnames_zh"]
    # list pools: order-independent set fingerprint.
    for key in _LIST_POOLS:
        assert _sha_list(pools[key]) == EXPECTED_SHA256[key], key
