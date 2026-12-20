"""Tests for UK regex patterns."""

import pytest

from argus_redact._types import PatternMatch
from argus_redact.lang.shared.patterns import PATTERNS as SHARED_PATTERNS
from argus_redact.lang.uk.patterns import PATTERNS as UK_PATTERNS
from argus_redact.pure.hints import _is_interaction_command, _is_kinship
from argus_redact.pure.patterns import match_patterns
from tests.conftest import parametrize_examples

ALL_UK_PATTERNS = UK_PATTERNS + SHARED_PATTERNS


@pytest.fixture
def uk_patterns():
    return ALL_UK_PATTERNS


class TestUKPatterns:
    @parametrize_examples("uk_patterns.json")
    def test_should_apply_expected_verdict_when_input(self, uk_patterns, example):
        results, _ = match_patterns(example["input"], uk_patterns)
        typed = [r for r in results if r.type == example["type"]]

        if example["should_match"]:
            assert len(typed) >= 1, f"Expected match: {example['description']}"
            if "expected_text" in example:
                assert any(r.text == example["expected_text"] for r in typed)
        else:
            assert len(typed) == 0, f"Should NOT match: {example['description']}"


class TestUkHints:
    """British English kinship + command-mode hints."""

    def test_kinship_should_be_detected_for_my_prefix(self):
        entity = PatternMatch(
            text="my mum", type="self_reference", start=0, end=6, confidence=1.0, layer=1
        )
        assert _is_kinship(entity)

    def test_interaction_command_should_be_detected_for_polite_requests(self):
        assert _is_interaction_command("Could you send me your phone number?")
        assert _is_interaction_command("Please give me a ring.")

    def test_interaction_command_should_not_be_detected_for_narrative_text(self):
        assert not _is_interaction_command("The weather in London is dreadful today.")
