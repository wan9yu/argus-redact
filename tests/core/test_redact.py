"""Tests for redact() — the public API.

Organized by user concern, not implementation detail:
- Basic: core detection and roundtrip
- SelfReference: first-person pronoun handling (tiers 1-3)
- Grammar: English verb normalization after self-reference replacement
- Config: per-type strategy configuration
- Detailed: detailed=True metadata output
- MultiLanguage: mixed language detection
- NER: Layer 2 integration (mocked)
- Semantic: Layer 3 integration (mocked)
- Seed/Key/Mode/Errors: behavioral guarantees
"""

from unittest.mock import MagicMock, patch

import pytest

from argus_redact import redact, restore
from argus_redact._types import NEREntity
from argus_redact.impure.ner import NERAdapter
from tests.conftest import parametrize_examples

# ── Helpers ──


def _mock_ner_adapter(entity_map: dict[str, list[NEREntity]]):
    adapter = MagicMock(spec=NERAdapter)

    def detect(text):
        for key, entities in entity_map.items():
            if key in text:
                return entities
        return []

    adapter.detect.side_effect = detect
    return adapter


def _mock_semantic_adapter(entity_map: dict[str, list[NEREntity]]):
    adapter = MagicMock()

    def detect(text):
        for key, entities in entity_map.items():
            if key in text:
                return entities
        return []

    adapter.detect.side_effect = detect
    return adapter


# ══════════════════════════════════════════════════════════════
# Basic detection and roundtrip
# ══════════════════════════════════════════════════════════════


class TestRedactBasic:
    def test_should_remove_phone_when_text_contains_phone(self):
        redacted, key = redact("电话13812345678", salt=42, mode="fast")

        assert "13812345678" not in redacted
        assert "13812345678" in key.values()

    def test_should_remove_id_when_text_contains_id(self):
        redacted, key = redact("身份证110101199003074610", salt=42, mode="fast")

        assert "110101199003074610" not in redacted

    def test_should_remove_email_when_text_contains_email(self):
        redacted, key = redact("邮箱zhang@example.com", salt=42, mode="fast")

        assert "zhang@example.com" not in redacted

    def test_should_return_unchanged_when_no_pii(self):
        text = "今天天气不错"
        redacted, key = redact(text, salt=42, mode="fast")

        assert redacted == text
        assert key == {}

    def test_should_return_empty_when_text_is_empty(self):
        redacted, key = redact("", salt=42, mode="fast")

        assert redacted == ""
        assert key == {}

    def test_should_remove_all_when_multiple_pii_types(self):
        text = "电话13812345678，邮箱test@example.com"
        redacted, key = redact(text, salt=42, mode="fast")

        assert "13812345678" not in redacted
        assert "test@example.com" not in redacted
        assert len(key) == 2

    def test_should_detect_en_person_in_fast_mode(self):
        """v0.5.3: English person detection now works in fast mode (no NER needed)."""
        text = "Contact John Smith via phone 415-555-1234"
        redacted, key = redact(text, salt=42, mode="fast", lang="en")

        assert "John Smith" not in redacted
        assert "John Smith" in key.values()

    def test_should_detect_en_and_zh_person_when_mixed_lang(self):
        """zh + en lang list: both person detectors fire."""
        text = "客户王建国 contacted John Smith"
        redacted, key = redact(text, salt=42, mode="fast", lang=["zh", "en"], names=["王建国"])

        assert "王建国" in key.values()
        assert "John Smith" in key.values()


class TestRedactRoundtrip:
    @parametrize_examples("redact_roundtrip.json")
    def test_should_recover_pii_when_redact_then_restore(self, example):
        original = example["input"]
        redacted, key = redact(original, salt=42, mode="fast")

        if example["pii_values"]:
            for pii in example["pii_values"]:
                assert pii not in redacted, (
                    f"PII '{pii}' still in redacted: {example['description']}"
                )
            restored = restore(redacted, key, guard=False)
            for pii in example["pii_values"]:
                assert pii in restored, f"PII '{pii}' not recovered: {example['description']}"
        else:
            assert redacted == original
            assert key == {}


# ══════════════════════════════════════════════════════════════
# Self-reference (first-person pronouns)
# ══════════════════════════════════════════════════════════════


class TestRedactSelfReference:
    """v0.5.7+: self_reference defaults to "keep" — the pronoun / kinship
    text is preserved verbatim regardless of tier; only the type detection
    flows through (feeding hints / risk). Old tests asserted pseudonym
    replacement behavior; that's now an explicit opt-in via
    ``strategy_overrides={"self_reference": "pseudonym"}``.
    """

    def test_should_keep_wo_when_text_contains_pii_zh(self):
        redacted, key = redact("我确诊了糖尿病", salt=42, mode="fast")
        # Pronoun preserved
        assert "我" in redacted
        # And not minted as a key entry
        assert "我" not in key.values()

    def test_should_keep_I_when_text_contains_pii_en(self):
        redacted, _ = redact("I was diagnosed with diabetes", salt=42, mode="fast", lang="en")
        assert redacted.startswith("I "), f"first-person preserved, got {redacted!r}"

    def test_should_roundtrip_when_self_reference_zh(self):
        original = "我在协和医院做了体检，医生说我血糖偏高"
        redacted, key = redact(original, salt=42, mode="fast")
        restored = restore(redacted, key, guard=False)
        # 我 preserved in redacted, round-trip still recovers exactly the input
        assert "我" in redacted
        assert restored == original

    def test_should_roundtrip_when_kinship_zh(self):
        original = "我妈在301医院住院"
        redacted, key = redact(original, salt=42, mode="fast")
        restored = restore(redacted, key, guard=False)
        assert "我妈" in redacted
        assert restored == original

    def test_should_keep_every_wo_in_text(self):
        redacted, key = redact("我去了医院，我很担心", salt=42, mode="fast")
        # Both occurrences preserved
        assert redacted.count("我") == 2
        # No self_reference entry in the key
        assert "我" not in key.values()

    # Tier 2: no PII → also keep (always preserved under the new default)
    def test_should_keep_wo_when_no_pii_zh(self):
        redacted, key = redact("我觉得天气很好", salt=42, mode="fast")
        assert "我" in redacted
        assert key == {}

    def test_should_keep_I_when_no_pii_en(self):
        redacted, key = redact("I think this is a good plan", salt=42, mode="fast", lang="en")
        assert redacted.startswith("I ")
        assert key == {}

    def test_should_keep_women_when_no_pii_zh(self):
        redacted, _ = redact("我们今天开会讨论一下", salt=42, mode="fast")
        assert "我们" in redacted

    # Tier 3: commands → also keep
    def test_should_keep_wo_in_command_zh(self):
        redacted, key = redact("我想问一下怎么用Python", salt=42, mode="fast")
        assert "我" in redacted
        assert key == {}

    def test_should_keep_me_in_command_en(self):
        redacted, _ = redact("Can you help me with Python?", salt=42, mode="fast", lang="en")
        assert "me" in redacted

    # Kinship: always preserved
    def test_should_keep_kinship_zh(self):
        redacted, _ = redact("我妈最近身体不好", salt=42, mode="fast")
        assert "我妈" in redacted

    def test_should_preserve_I_was_grammar(self):
        redacted, _ = redact("I was diagnosed with diabetes", salt=42, mode="fast", lang="en")
        assert " was " in redacted

    def test_should_not_change_grammar_for_zh(self):
        redacted, _ = redact("我很开心", salt=42, mode="fast")
        assert "很开心" in redacted

    def test_should_roundtrip_with_grammar_unchanged(self):
        # With keep, round-trip is by definition exact: pronoun stays, other PII restored.
        original = "I'm feeling sick. I have diabetes."
        redacted, key = redact(original, salt=42, mode="fast", lang="en")
        restored = restore(redacted, key, guard=False)
        assert "I have" in restored or "I'm" in restored


# ══════════════════════════════════════════════════════════════
# Configuration
# ══════════════════════════════════════════════════════════════


class TestRedactConfig:
    @parametrize_examples("redact_config.json")
    def test_should_apply_config_when_provided(self, example):
        redacted, key = redact(
            example["input"],
            salt=42,
            mode="fast",
            config=example["config"],
        )

        assert example["entity_text"] not in redacted
        replacement = [k for k, v in key.items() if v == example["entity_text"]]
        assert len(replacement) == 1
        r = replacement[0]
        if "replacement_should_start_with" in example:
            assert r.startswith(example["replacement_should_start_with"])
        if "replacement_should_contain" in example:
            assert example["replacement_should_contain"] in r


class TestRedactConfigValidation:
    def test_should_raise_when_invalid_strategy(self):
        with pytest.raises(ValueError):
            redact("test", config={"phone": {"strategy": "invalid"}})

    def test_should_accept_none_config(self):
        redacted, key = redact("电话13812345678", salt=42, mode="fast", config=None)
        assert "13812345678" not in redacted

    def test_should_accept_dict_config(self):
        config = {"phone": {"strategy": "remove", "replacement": "[PHONE]"}}
        redacted, key = redact("电话13812345678", salt=42, mode="fast", config=config)
        assert "13812345678" not in redacted
        assert any("[PHONE]" in k for k in key)

    def test_should_roundtrip_with_config(self):
        config = {"phone": {"strategy": "remove", "replacement": "[PHONE]"}}
        text = "电话13812345678"
        redacted, key = redact(text, salt=42, mode="fast", config=config)
        restored = restore(redacted, key, guard=False)
        assert "13812345678" in restored

    def test_should_reject_misspelled_settings_key(self):
        # A misspelled per-type SETTING (visible_sufix instead of
        # visible_suffix) was previously silently ignored — the Rust core's
        # parse_config never reads it, so the typo had no effect and no error.
        with pytest.raises(ValueError, match="visible_sufix|unknown"):
            redact(
                "x 13812345678",
                config={"phone": {"strategy": "mask", "visible_sufix": 4}},
                salt=b"0" * 32,
            )

    def test_should_accept_unregistered_entity_type_key(self):
        # An unrecognized ENTITY-TYPE key (config's own top-level key) is a
        # separate check, out of scope here — and must keep working.
        redact("x", config={"location": {"strategy": "mask"}}, salt=b"0" * 32)

    def test_should_accept_underscore_custom_type_key(self):
        # Underscore-named custom types (register_pii_type permits them) must
        # not be mistaken for the reserved `_unified_prefix` sentinel.
        redact("x", config={"_internal_id": {"strategy": "mask"}}, salt=b"0" * 32)


# ══════════════════════════════════════════════════════════════
# Detailed mode
# ══════════════════════════════════════════════════════════════


class TestDetailedMode:
    def test_should_return_3_tuple_when_detailed_true(self):
        result = redact("电话13812345678", detailed=True, salt=42, mode="fast")
        assert len(result) == 3

    def test_should_return_2_tuple_when_detailed_false(self):
        result = redact("电话13812345678", salt=42, mode="fast")
        assert len(result) == 2

    def test_should_include_entities_in_details(self):
        _, _, details = redact("电话13812345678", detailed=True, salt=42, mode="fast")
        assert "entities" in details
        assert len(details["entities"]) >= 1

    def test_should_include_entity_fields(self):
        _, _, details = redact("电话13812345678", detailed=True, salt=42, mode="fast")
        entity = details["entities"][0]
        for field in ("original", "replacement", "type", "layer", "start", "end", "confidence"):
            assert field in entity

    def test_should_tag_regex_as_layer_1(self):
        _, _, details = redact("电话13812345678", detailed=True, salt=42, mode="fast")
        assert details["entities"][0]["layer"] == 1

    def test_should_include_layer_counts_in_stats(self):
        _, _, details = redact("电话13812345678", detailed=True, salt=42, mode="fast")
        stats = details["stats"]
        assert stats["layer_1"] >= 1
        assert stats["layer_2"] == 0
        assert stats["layer_3"] == 0

    def test_should_include_duration_ms_in_stats(self):
        _, _, details = redact("电话13812345678", detailed=True, salt=42, mode="fast")
        assert details["stats"]["duration_ms"] >= 0

    def test_should_show_correct_entity_info(self):
        _, key, details = redact("电话13812345678", detailed=True, salt=42, mode="fast")
        entity = details["entities"][0]
        assert entity["original"] == "13812345678"
        assert entity["replacement"] in key
        assert entity["type"] == "phone"

    def test_should_return_empty_entities_when_no_pii(self):
        _, _, details = redact("今天天气不错", detailed=True, salt=42, mode="fast")
        assert details["entities"] == []
        assert details["stats"]["total"] == 0

    def test_should_show_multiple_entities(self):
        _, _, details = redact(
            "电话13812345678，邮箱test@example.com", detailed=True, salt=42, mode="fast"
        )
        assert len(details["entities"]) == 2
        types = {e["type"] for e in details["entities"]}
        assert types == {"phone", "email"}


# ══════════════════════════════════════════════════════════════
# Multi-language
# ══════════════════════════════════════════════════════════════


class TestMultiLanguageRedact:
    @parametrize_examples("mixed_lang.json")
    def test_should_redact_and_restore_when_mixed_language(self, example):
        original = example["input"]
        lang = example.get("lang", ["zh", "en"])
        redacted, key = redact(original, salt=42, mode="fast", lang=lang)

        if example["pii_values"]:
            for pii in example["pii_values"]:
                assert pii not in redacted, (
                    f"PII '{pii}' still in redacted: {example['description']}"
                )
            restored = restore(redacted, key, guard=False)
            for pii in example["pii_values"]:
                assert pii in restored, f"PII '{pii}' not recovered: {example['description']}"
        else:
            assert redacted == original
            assert key == {}


class TestMixedLanguageSensitive:
    @parametrize_examples("mixed_zh_en_sensitive.json")
    def test_should_detect_in_mixed_text(self, example):
        text = example["input"]
        report = redact(text, lang=["zh", "en"], mode="fast", salt=42, report=True)
        detected_types = {e["type"] for e in report.entities}

        if example["should_match"]:
            assert example["type"] in detected_types, (
                f"Expected '{example['type']}' in {detected_types}: {example['description']}"
            )
        else:
            assert example["type"] not in detected_types, (
                f"Should NOT match '{example['type']}': {example['description']}"
            )

    @parametrize_examples("mixed_zh_en_sensitive.json")
    def test_should_roundtrip_when_mixed(self, example):
        if not example["should_match"]:
            return
        text = example["input"]
        redacted, key = redact(text, lang=["zh", "en"], mode="fast", salt=42)
        restored = restore(redacted, key, guard=False)
        assert isinstance(restored, str)


# ══════════════════════════════════════════════════════════════
# NER integration (mocked)
# ══════════════════════════════════════════════════════════════


class TestRedactWithNER:
    def test_should_detect_person_name_when_ner_mode(self):
        adapter = _mock_ner_adapter({"张三": [NEREntity("张三", "person", 0, 2, 0.95)]})
        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三去了北京", salt=42, mode="ner", lang="zh")
        assert "张三" not in redacted
        assert "张三" in key.values()

    def test_should_detect_person_name_when_auto_mode(self):
        adapter = _mock_ner_adapter({"张三": [NEREntity("张三", "person", 0, 2, 0.95)]})
        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三去了北京", salt=42, mode="auto", lang="zh")
        assert "张三" not in redacted

    def test_should_skip_ner_when_fast_mode(self):
        """Layer 2 is not consulted. The input is deliberately evidence-free
        (no cue, no PII), so L1b declines it and the name survives — see
        `test_should_redact_evidence_cued_name_when_fast_mode` for the contrast."""
        adapter = _mock_ner_adapter({"张三": [NEREntity("张三", "person", 0, 2, 0.95)]})
        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三去了北京", salt=42, mode="fast", lang="zh")
        assert "张三" in redacted
        adapter.detect.assert_not_called()

    def test_should_redact_evidence_cued_name_when_fast_mode(self):
        """L1b fires on evidence, not on NER: the possessive PII label 的手机号
        right after the name is the cue. Same mocked adapter, never called."""
        adapter = _mock_ner_adapter({"张三": [NEREntity("张三", "person", 0, 2, 0.95)]})
        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三的手机号是13812345678", salt=42, mode="fast", lang="zh")
        assert "张三" not in redacted
        assert "13812345678" not in redacted
        assert "张三" in key.values()
        adapter.detect.assert_not_called()

    def test_should_merge_ner_and_regex(self):
        adapter = _mock_ner_adapter({"张三": [NEREntity("张三", "person", 0, 2, 0.95)]})
        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三的手机号是13812345678", salt=42, mode="ner", lang="zh")
        assert "张三" not in redacted
        assert "13812345678" not in redacted
        assert len(key) == 2

    def test_should_roundtrip_with_ner(self):
        adapter = _mock_ner_adapter({"张三": [NEREntity("张三", "person", 0, 2, 0.95)]})
        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三说了话", salt=42, mode="ner", lang="zh")
        restored = restore(redacted, key, guard=False)
        assert "张三" in restored


class TestMultiLanguageNER:
    def test_should_redact_chinese_name(self):
        adapter = _mock_ner_adapter({"张三": [NEREntity("张三", "person", 0, 2, 0.95)]})
        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三在北京工作", salt=42, mode="ner", lang="zh")
        assert "张三" not in redacted
        assert restore(redacted, key, guard=False) == "张三在北京工作"

    def test_should_redact_mixed_zh_en_names(self):
        adapter = _mock_ner_adapter(
            {
                "张三": [
                    NEREntity("张三", "person", 0, 2, 0.95),
                    NEREntity("John", "person", 3, 7, 0.90),
                ],
            }
        )

        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三和John在星巴克聊天", salt=42, mode="ner", lang=["zh", "en"])

        assert "张三" not in redacted
        assert "John" not in redacted
        restored = restore(redacted, key, guard=False)
        assert "张三" in restored and "John" in restored

    def test_should_redact_three_language_names(self):
        adapter = _mock_ner_adapter(
            {
                "张三": [
                    NEREntity("张三", "person", 0, 2, 0.95),
                    NEREntity("田中", "person", 3, 5, 0.90),
                    NEREntity("김철수", "person", 6, 9, 0.88),
                ],
            }
        )

        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact(
                "张三和田中和김철수开会", salt=42, mode="ner", lang=["zh", "ja", "ko"]
            )

        for name in ("张三", "田中", "김철수"):
            assert name not in redacted
        restored = restore(redacted, key, guard=False)
        for name in ("张三", "田中", "김철수"):
            assert name in restored

    def test_should_keep_bare_name_without_cue_when_fast_mode(self):
        """A bare name with zero evidence is L1b's deliberate pass-over, not
        "fast mode never redacts names": evidence-cued names ARE redacted at
        Layer 1 — see `TestRedactWithNER`."""
        adapter = _mock_ner_adapter({"张三": [NEREntity("张三", "person", 0, 2, 0.95)]})
        with patch("argus_redact.glue.redact._get_ner_adapters", return_value=[adapter]):
            redacted, key = redact("张三在北京工作", salt=42, mode="fast", lang="zh")
        assert "张三" in redacted
        adapter.detect.assert_not_called()


# ══════════════════════════════════════════════════════════════
# Semantic / Layer 3 (mocked)
# ══════════════════════════════════════════════════════════════


class TestRedactWithSemantic:
    def test_should_detect_implicit_pii_when_auto_mode(self):
        adapter = _mock_semantic_adapter(
            {"那个地方": [NEREntity("那个地方", "location", 8, 12, 0.7)]}
        )
        with patch("argus_redact.glue.redact._get_semantic_adapter", return_value=adapter):
            redacted, key = redact("老王说他上周在那个地方见了人", salt=42, mode="auto", lang="zh")
        assert "那个地方" not in redacted

    def test_should_skip_semantic_when_ner_mode(self):
        # Stub the NER adapter so mode="ner" is satisfiable regardless of whether
        # a real model is installed (fail-closed: mode="ner" with zero adapters
        # raises LayerUnavailableError). The point of this test is that L3
        # semantic is skipped in ner mode, not that NER itself finds anything.
        ner = MagicMock()
        ner.detect.return_value = []
        adapter = _mock_semantic_adapter(
            {"那个地方": [NEREntity("那个地方", "location", 8, 12, 0.7)]}
        )

        with (
            patch("argus_redact.glue.redact._get_ner_adapters", return_value=[ner]),
            patch("argus_redact.glue.redact._get_semantic_adapter", return_value=adapter),
        ):
            redacted, key = redact("老王说他上周在那个地方见了人", salt=42, mode="ner", lang="zh")

        assert "那个地方" in redacted
        adapter.detect.assert_not_called()

    def test_should_skip_semantic_when_fast_mode(self):
        adapter = _mock_semantic_adapter(
            {"那个地方": [NEREntity("那个地方", "location", 8, 12, 0.7)]}
        )
        with patch("argus_redact.glue.redact._get_semantic_adapter", return_value=adapter):
            redacted, key = redact("老王说他上周在那个地方见了人", salt=42, mode="fast", lang="zh")
        assert "那个地方" in redacted

    def test_should_merge_all_three_layers_when_auto(self):
        ner = MagicMock()
        ner.detect.return_value = [NEREntity("老王", "person", 0, 2, 0.85)]
        sem = _mock_semantic_adapter({"那个地方": [NEREntity("那个地方", "location", 8, 12, 0.7)]})

        with (
            patch("argus_redact.glue.redact._get_ner_adapters", return_value=[ner]),
            patch("argus_redact.glue.redact._get_semantic_adapter", return_value=sem),
        ):
            text = "老王说他上周在那个地方见了人，电话13812345678"
            redacted, key = redact(text, salt=42, mode="auto", lang="zh")

        for pii in ("老王", "那个地方", "13812345678"):
            assert pii not in redacted
        restored = restore(redacted, key, guard=False)
        for pii in ("老王", "那个地方", "13812345678"):
            assert pii in restored

    def test_should_continue_when_semantic_fails(self):
        adapter = MagicMock()
        adapter.detect.side_effect = Exception("LLM timeout")
        with patch("argus_redact.glue.redact._get_semantic_adapter", return_value=adapter):
            redacted, key = redact("电话13812345678", salt=42, mode="auto", lang="zh")
        assert "13812345678" not in redacted


# ══════════════════════════════════════════════════════════════
# Behavioral guarantees
# ══════════════════════════════════════════════════════════════


class TestRedactSeedDeterminism:
    def test_should_produce_same_output_when_same_seed(self):
        text = "电话13812345678"
        r1 = redact(text, salt=42, mode="fast")
        r2 = redact(text, salt=42, mode="fast")
        assert r1 == r2


class TestRedactKeyReuse:
    def test_should_grow_key_when_new_entity(self):
        _, key = redact("电话13812345678", salt=42, mode="fast")
        size1 = len(key)
        _, key = redact("邮箱test@example.com", salt=42, mode="fast", key=key)
        assert len(key) > size1

    def test_should_keep_same_size_when_same_entity(self):
        _, key1 = redact("电话13812345678", salt=42, mode="fast")
        _, key2 = redact("再说一次13812345678", salt=42, mode="fast", key=key1)
        assert len(key2) == len(key1)


class TestRedactMode:
    def test_should_raise_when_invalid_mode(self):
        with pytest.raises(ValueError):
            redact("text", mode="invalid")

    def test_should_redact_when_fast_mode(self):
        redacted, key = redact("13812345678", salt=42, mode="fast")
        assert "13812345678" not in redacted

    def test_should_default_to_fast_mode(self):
        # Default mode is fast; verify by using a long-tail name NOT in the
        # top-N surname list so it stays untouched (would only be caught by NER).
        # Smith is in v0.5.3's surname list — Xeoplux deliberately is not.
        redacted, key = redact("Quincy Xeoplux called me", salt=42, lang="en")
        assert "Quincy Xeoplux" in redacted
        assert key == {}


class TestRedactLangAuto:
    """End-to-end `redact(text, lang='auto')` routing via script detection."""

    def test_should_redact_chinese_when_auto_on_zh_text(self):
        # Pure zh text: auto detects zh, regex matches Chinese phone
        redacted, key = redact("客户的手机号是13812345678", salt=42, mode="fast", lang="auto")
        assert "13812345678" not in redacted

    def test_should_redact_shared_types_regardless_of_lang(self):
        # IBAN is a shared pattern, must be caught under lang="auto" (routes to en)
        text = "Transfer from DE89370400440532013000 received"
        redacted, key = redact(text, salt=42, mode="fast", lang="auto")
        assert "DE89370400440532013000" not in redacted

    def test_should_redact_both_when_mixed_zh_en(self):
        # Mixed text: phone (shared regex) + US passport-style would need specific langs
        text = "客户Apple公司的电话13812345678"
        redacted, key = redact(text, salt=42, mode="fast", lang="auto")
        assert "13812345678" not in redacted

    def test_should_not_crash_on_empty_text(self):
        redacted, key = redact("", salt=42, mode="fast", lang="auto")
        assert redacted == ""
        assert key == {}

    def test_should_not_crash_on_symbols_only(self):
        redacted, key = redact("!@#$%^&*()", salt=42, mode="fast", lang="auto")
        assert key == {}

    def test_should_detect_credentials_under_auto(self):
        # Credentials are shared types, auto must route properly regardless of lang
        text = "API_KEY=sk-ant-api03-FAKE0000000000000000000000000000abcdefghij"
        redacted, key = redact(text, salt=42, mode="fast", lang="auto")
        assert "sk-ant-api03-FAKE0000000000000000000000000000abcdefghij" not in redacted


class TestRedactCredentialOverlap:
    """Regression: credentials embedded in URLs must not leak, regardless of
    which overlapping pattern wins the merger (url_token vs openai_api_key)."""

    def test_should_not_leak_openai_key_inside_url(self):
        text = "curl https://api.example.com/v1/data?api_key=sk-TEST1234567890abcdefghij1234567890ABCDEFGHIJ"
        redacted, key = redact(text, salt=42, mode="fast")
        assert "sk-TEST1234567890abcdefghij1234567890ABCDEFGHIJ" not in redacted

    def test_should_not_leak_bare_openai_key(self):
        text = "export OPENAI_API_KEY=sk-TEST1234567890abcdefghij1234567890ABCDEFGHIJ"
        redacted, key = redact(text, salt=42, mode="fast")
        assert "sk-TEST1234567890abcdefghij1234567890ABCDEFGHIJ" not in redacted


class TestRedactTypeErrors:
    def test_should_raise_type_error_when_text_is_not_string(self):
        with pytest.raises(TypeError):
            redact(123)  # pyright: ignore[reportArgumentType, reportCallIssue]  # intentional: asserts runtime TypeError


class TestPreDetectedMergeAndFilter:
    """F7: the ``_pre_detected`` branch must run merge_entities() AND the
    types/types_exclude filter, the same as the internal _detect() path.

    Before the fix, a caller-supplied ``_pre_detected`` list with overlapping
    spans was passed straight to replacement (no dedupe), corrupting the
    output, and ``types``/``types_exclude`` were silently ignored on this
    branch.
    """

    def test_pre_detected_entities_should_merge_when_spans_overlap(self):
        """Two overlapping phone spans must be deduped (merged) into ONE
        entity before replacement. Without the merge, the key ends up with a
        second, dead entry (a fake string that never appears in the redacted
        output — a corrupt/unusable key), even though the underlying Rust
        replace() tolerates the raw overlap enough not to crash. ``len(key)
        == 1`` is the discriminating assertion; round-tripping alone is not
        (it passes even on the unmerged pre-fix output)."""
        from argus_redact._types import PatternMatch

        text = "call 13800138000 today"
        overlapping = [
            PatternMatch(
                text="13800138000", type="phone", start=5, end=16, confidence=0.9, layer=1
            ),
            PatternMatch(text="1380013800", type="phone", start=5, end=15, confidence=0.5, layer=1),
        ]

        redacted, key = redact(text, salt=42, _pre_detected=overlapping)

        assert "13800138000" not in redacted
        assert len(key) == 1, f"expected merged overlap to yield a single key entry, got {key!r}"
        assert restore(redacted, key, guard=False) == text

    def test_pre_detected_entities_should_roundtrip_when_spans_dont_overlap(self):
        """Positive control: disjoint spans are unaffected by the merge (a
        no-op on already-non-overlapping input) and still round-trip."""
        from argus_redact._types import PatternMatch

        text = "call 13800138000 and 13900139000"
        entities = [
            PatternMatch(text="13800138000", type="phone", start=5, end=16),
            PatternMatch(text="13900139000", type="phone", start=21, end=32),
        ]

        redacted, key = redact(text, salt=42, _pre_detected=entities)

        assert "13800138000" not in redacted
        assert "13900139000" not in redacted
        assert restore(redacted, key, guard=False) == text

    def test_types_allowlist_should_filter_pre_detected_entities(self):
        """types=["phone"] must drop the person entity from a _pre_detected
        list, not just from internally-detected entities."""
        from argus_redact._types import PatternMatch

        text = "call 13800138000, I am Zhang Wei"
        entities = [
            PatternMatch(text="13800138000", type="phone", start=5, end=16),
            PatternMatch(text="Zhang Wei", type="person", start=23, end=32),
        ]

        redacted, key = redact(text, salt=42, _pre_detected=entities, types=["phone"])

        assert "13800138000" not in redacted
        assert "Zhang Wei" in redacted

    def test_unknown_type_name_should_be_rejected_on_pre_detected_branch(self):
        """T2's ``_reject_unknown_type_names`` guard must fire on this branch
        too — inherited via the shared ``_apply_type_filter`` helper, not
        skipped because detection was bypassed."""
        from argus_redact._types import PatternMatch

        text = "call 13800138000"
        entities = [PatternMatch(text="13800138000", type="phone", start=5, end=16)]

        with pytest.raises(ValueError):
            redact(text, salt=42, _pre_detected=entities, types=["not_a_real_type"])
