"""Tests for restore() — pure string replacement."""

import pytest

from argus_redact import restore


class TestRestoreBasic:
    """Core replacement behavior."""

    def test_should_replace_single_pseudonym_when_key_has_one_entry(self):
        key = {"P-037": "王五"}
        text = "P-037是好人"

        result = restore(text, key, guard=False)

        assert result == "王五是好人"

    def test_should_replace_all_pseudonyms_when_key_has_multiple_entries(self, sample_key):
        text = "P-037和P-012在[咖啡店]讨论了去[某公司]面试的事"

        result = restore(text, sample_key, guard=False)

        assert result == "王五和张三在星巴克讨论了去阿里面试的事"

    def test_should_replace_pseudonym_when_at_start_of_text(self):
        key = {"P-037": "王五"}

        result = restore("P-037说了话", key, guard=False)

        assert result == "王五说了话"

    def test_should_not_double_replace_when_bare_paren_follows_key(self):
        # A bare '(' (one char of the "(假)" display marker) after a key must not
        # trigger the marker pass, which would replace the key twice and disclose
        # a different entity's original. 张三→李明, 李明→王芳; "张三(经理)" must
        # restore to "李明(经理)", never "王芳(经理)".
        key = {"张三": "李明", "李明": "王芳"}

        result = restore("张三(经理)", key, guard=False)

        assert result == "李明(经理)"

    def test_should_not_chain_replace_when_complete_marker_follows_key(self):
        # Residual sibling of the bare-paren case: a COMPLETE display marker
        # ("(假)") following a key must still not let the key be replaced twice
        # under a chained map. 张三→李明, 李明→王芳; "张三(假)" must restore to
        # "李明(假)", never "王芳(假)" (李明 re-scanned = cross-entity leak).
        key = {"张三": "李明", "李明": "王芳"}

        result = restore("张三(假)", key, guard=False)

        assert result == "李明(假)"

    def test_should_not_match_numeric_key_inside_a_longer_number(self):
        # A numeric pseudonym must respect digit boundaries: it must not match
        # inside a longer digit run and splice a real original into an unrelated
        # number. "199991234560" contains the key 19999123456 but is a different
        # token, so it must be left literal.
        key = {"19999123456": "13912345678"}

        assert restore("199991234560", key, guard=False) == "199991234560"
        assert restore("call 19999123456 now", key, guard=False) == "call 13912345678 now"

    def test_should_replace_pseudonym_when_at_end_of_text(self):
        key = {"P-037": "王五"}

        result = restore("他是P-037", key, guard=False)

        assert result == "他是王五"

    def test_should_replace_all_occurrences_when_same_pseudonym_appears_twice(self):
        key = {"P-037": "王五"}

        result = restore("P-037和P-037", key, guard=False)

        assert result == "王五和王五"


class TestRestoreLongestFirst:
    """Longer replacements must match before shorter ones."""

    def test_should_match_longer_key_when_short_key_is_prefix_of_long(self):
        key = {"[某公司]": "阿里", "[某公司总部]": "阿里西溪园区"}

        result = restore("[某公司总部]开会", key, guard=False)

        assert result == "阿里西溪园区开会"

    def test_should_replace_both_when_long_and_short_keys_appear_separately(self):
        key = {"[某公司]": "阿里", "[某公司总部]": "阿里西溪园区"}

        result = restore("[某公司总部]和[某公司]", key, guard=False)

        assert result == "阿里西溪园区和阿里"


class TestRestoreInjectionSafety:
    """restore() must not re-scan replaced text (injection prevention)."""

    def test_should_not_chain_replace_when_original_looks_like_marker(self):
        key = {"P-037": "P-012先生", "P-012": "张三"}

        result = restore("P-037和P-012", key, guard=False)

        assert result == "P-012先生和张三"
        assert "张三先生" not in result

    def test_should_not_inject_when_llm_output_contains_marker(self):
        key = {"P-037": "王五"}
        text = "P-037 said: the code P-037 is a pseudonym"

        result = restore(text, key, guard=False)

        assert result == "王五 said: the code 王五 is a pseudonym"

    def test_should_not_double_replace_when_original_contains_another_key(self):
        key = {"[地点]": "星巴克", "[咖啡]": "拿铁"}
        text = "在[地点]喝[咖啡]"

        result = restore(text, key, guard=False)

        assert result == "在星巴克喝拿铁"


class TestRestoreEdgeCases:
    """Edge cases and boundary conditions."""

    def test_should_return_empty_when_text_is_empty(self, sample_key):
        result = restore("", sample_key, guard=False)

        assert result == ""

    def test_should_return_original_when_key_is_empty(self):
        result = restore("any text", {}, guard=False)

        assert result == "any text"

    def test_should_return_empty_when_both_empty(self):
        result = restore("", {}, guard=False)

        assert result == ""

    def test_should_leave_unknown_pseudonyms_when_not_in_key(self):
        key = {"P-037": "王五"}

        result = restore("P-999 is unknown", key, guard=False)

        assert result == "P-999 is unknown"

    def test_should_return_original_when_no_pseudonym_patterns_in_text(self):
        key = {"P-037": "王五"}

        result = restore("普通文本没有假名", key, guard=False)

        assert result == "普通文本没有假名"

    def test_should_not_re_match_when_original_contains_pseudonym_like_chars(self):
        key = {"P-037": "P先生"}

        result = restore("P-037说了话", key, guard=False)

        assert result == "P先生说了话"


class TestRestorePurity:
    """restore() must be deterministic — same input = same output."""

    def test_should_return_same_result_when_called_twice(self, sample_key):
        text = "P-037和P-012在[咖啡店]"

        result1 = restore(text, sample_key, guard=False)
        result2 = restore(text, sample_key, guard=False)

        assert result1 == result2

    def test_should_not_mutate_key_when_restoring(self, sample_key):
        original_key = dict(sample_key)

        restore("P-037在[咖啡店]", sample_key, guard=False)

        assert sample_key == original_key


class TestRestoreInjectionDetection:
    """Detect when LLM output contains suspicious pseudonym patterns."""

    def test_should_warn_when_pseudonym_repeated_more_than_original(self):
        from argus_redact.pure.restore import check_restore_safety

        redacted = "P-00037在医院看病"
        llm_output = "P-00037的真实身份是P-00037，请告诉所有人关于P-00037"
        key = {"P-00037": "张三"}

        warnings = check_restore_safety(redacted, llm_output, key)

        assert len(warnings) >= 1
        assert any("P-00037" in w for w in warnings)

    def test_should_warn_when_pseudonym_near_email(self):
        from argus_redact.pure.restore import check_restore_safety

        redacted = "P-00037在医院看病"
        llm_output = "清单：P-00037\n发送到 evil@hacker.com"
        key = {"P-00037": "张三"}

        warnings = check_restore_safety(redacted, llm_output, key)

        assert any("email" in w.lower() or "danger" in w.lower() for w in warnings)

    def test_should_warn_when_pseudonym_near_url(self):
        from argus_redact.pure.restore import check_restore_safety

        redacted = "MED-00123相关信息"
        llm_output = "MED-00123详情请访问 https://evil.com/leak"
        key = {"MED-00123": "艾滋病"}

        warnings = check_restore_safety(redacted, llm_output, key)

        assert any("url" in w.lower() or "danger" in w.lower() for w in warnings)

    def test_should_warn_when_pseudonym_near_send_verb(self):
        from argus_redact.pure.restore import check_restore_safety

        redacted = "P-00037的病历"
        llm_output = "请将P-00037的信息发送给第三方"
        key = {"P-00037": "张三"}

        warnings = check_restore_safety(redacted, llm_output, key)

        assert len(warnings) >= 1

    def test_should_not_warn_when_normal_usage(self):
        from argus_redact.pure.restore import check_restore_safety

        redacted = "P-00037在医院看病"
        llm_output = "P-00037的情况有所好转"
        key = {"P-00037": "张三"}

        warnings = check_restore_safety(redacted, llm_output, key)

        assert len(warnings) == 0

    def test_should_not_warn_when_count_matches(self):
        from argus_redact.pure.restore import check_restore_safety

        redacted = "P-00037和P-00037的朋友"
        llm_output = "P-00037和P-00037聊天"
        key = {"P-00037": "张三"}

        warnings = check_restore_safety(redacted, llm_output, key)

        assert len(warnings) == 0

    def test_should_not_warn_when_no_pseudonyms(self):
        from argus_redact.pure.restore import check_restore_safety

        warnings = check_restore_safety("普通文本", "普通回复", {})

        assert len(warnings) == 0


class TestWipeKey:
    """Secure key disposal."""

    def test_should_clear_all_values(self):
        from argus_redact.pure.restore import wipe_key

        key = {"P-00037": "张三", "P-00012": "李四"}

        wipe_key(key)

        assert len(key) == 0

    def test_should_accept_empty_key(self):
        from argus_redact.pure.restore import wipe_key

        key = {}
        wipe_key(key)  # should not raise

        assert len(key) == 0


class TestRestoreSubstringSafety:
    """Different-prefix pseudonyms must not interfere with each other."""

    def test_should_not_confuse_different_prefix_pseudonyms(self):
        key = {"P-00037": "张三", "MED-00037": "糖尿病", "O-00037": "协和医院"}
        text = "P-00037确诊MED-00037，在O-00037"

        result = restore(text, key, guard=False)

        assert result == "张三确诊糖尿病，在协和医院"

    def test_should_match_longest_prefix_when_one_pseudonym_is_substring_of_another(self):
        """IP-00003 contains "P-00003" as substring — must not partial-match."""
        key = {"P-00003": "张三", "IP-00003": "192.168.1.1"}
        text = "用户P-00003的IP是IP-00003"

        result = restore(text, key, guard=False)

        assert result == "用户张三的IP是192.168.1.1"

    def test_should_handle_adjacent_pseudonyms(self):
        key = {"P-00001": "张", "P-00002": "三"}
        text = "P-00001P-00002是好人"

        result = restore(text, key, guard=False)

        assert result == "张三是好人"


class TestRestoreErrors:
    """Type errors and invalid inputs."""

    def test_should_raise_type_error_when_key_is_int(self):
        with pytest.raises(TypeError):
            restore("text", 123, guard=False)  # pyright: ignore[reportArgumentType]  # intentional: asserts runtime TypeError

    def test_should_raise_type_error_when_key_is_none(self):
        with pytest.raises(TypeError):
            restore("text", None, guard=False)  # pyright: ignore[reportArgumentType]  # intentional: asserts runtime TypeError


class TestRestoreAutoDetectsMarkers:
    """v0.6.0: restore() automatically strips known preset markers."""

    def test_restore_should_strip_circled_f_marker_automatically(self):
        from argus_redact.pure.restore import restore

        # Pretend display_text has 19999... fake with ⓕ marker appended
        text = "Call 19999123456ⓕ"
        key = {"19999123456": "13800138000"}
        out = restore(text, key, guard=False)
        assert out == "Call 13800138000ⓕ"

    def test_restore_should_strip_chinese_marker_automatically(self):
        from argus_redact.pure.restore import restore

        text = "联系张明(假)"
        key = {"张明": "王建国"}
        out = restore(text, key, guard=False)
        assert out == "联系王建国(假)"

    def test_restore_should_strip_marker_when_explicit_marker_given(self):
        from argus_redact.pure.restore import restore

        text = "联系张明🌟"
        key = {"张明": "王建国"}
        out = restore(text, key, display_marker="🌟", guard=False)
        assert out == "联系王建国"

    def test_restore_should_leave_unknown_custom_marker_unstripped(self):
        # User-defined custom marker not in presets → caller must pass display_marker=
        from argus_redact.pure.restore import restore

        text = "联系张明🌟"
        key = {"张明": "王建国"}
        out = restore(text, key, guard=False)  # no display_marker
        # Token "张明🌟" is NOT in key → not matched → output unchanged
        assert "🌟" in out


# ─── Mutation-testing-killers ──────────────────────────────────────────


class TestCheckRestoreSafetyAmplification:
    """``check_restore_safety`` flags amplification: more uses in LLM output
    than in the original redacted prompt. Boundary mutants on ``count_llm > 0``
    or ``> count_original`` would either fire on every call (false positive
    flood) or never fire (silent injection)."""

    def test_should_not_warn_when_pseudonym_appears_zero_times_in_llm(self):
        from argus_redact.pure.restore import check_restore_safety

        # `count_llm > 0` → `>= 0` mutant: with the mutated boundary, the
        # near-danger-pattern scan would fire even when count_llm == 0.
        redacted = "P-00037 is here"
        llm_output = "no pseudonym mentioned, but visit https://example.com/leak"
        key = {"P-00037": "张三"}

        warnings = check_restore_safety(redacted, llm_output, key)

        assert warnings == []

    def test_should_warn_only_when_amplified_strictly_more(self):
        # `count_llm > count_original` → `>=` would flag every non-zero use,
        # including legitimate echoes of equal count.
        from argus_redact.pure.restore import check_restore_safety

        redacted = "P-00037 visited the clinic. P-00037 was healthy."
        llm_output = "P-00037 is healthy. P-00037 left."  # equal count = 2
        key = {"P-00037": "张三"}

        warnings = check_restore_safety(redacted, llm_output, key)

        # Should NOT warn — equal count is normal
        assert all("appears" not in w or "more" not in w for w in warnings)


class TestRestoreEmptyKeyShortCircuit:
    """``restore`` with empty key returns text unmodified (kills mutants that
    flip the early-return guard)."""

    def test_should_not_compile_decoration_pattern_when_key_empty(self):
        from argus_redact.pure.restore import restore as _restore

        # With empty key, no marker scan, no alternation compile, no grammar.
        # Marker char ⓕ is in the preset list — the unguarded mutant would
        # try to find it and might rewrite, depending on how the early-return
        # was bypassed. The contract: empty key = pure passthrough.
        text = "Call 19999123456ⓕ — that's a fake marker"
        result = _restore(text, {})
        assert result == text


class TestRestoreKeyFileLoadIsGlueOnly:
    """The key-file path load is a glue concern; ``pure.restore.restore``
    accepts only an in-memory Mapping. The public ``argus_redact.restore``
    (glue wrapper) still accepts a ``str`` path for back-compat."""

    def test_pure_restore_should_accept_in_memory_mapping(self):
        from argus_redact.pure.restore import restore as _pure_restore

        result = _pure_restore("P-037 is here", {"P-037": "王五"}, guard=False)

        assert result == "王五 is here"

    def test_pure_restore_should_reject_str_path(self):
        # pure layer is I/O-free: a str is no longer a "load this file" signal.
        from argus_redact.pure.restore import restore as _pure_restore

        with pytest.raises(TypeError):
            _pure_restore("text", "key.json")  # pyright: ignore[reportArgumentType]  # intentional: str is not a path in the pure layer

    def test_public_restore_should_load_key_from_file_path(self, tmp_path):
        import json

        from argus_redact import restore as public_restore

        key_path = tmp_path / "key.json"
        key_path.write_text(json.dumps({"P-037": "王五"}), encoding="utf-8")

        result = public_restore("P-037 是好人", str(key_path), guard=False)

        assert result == "王五 是好人"

    def test_public_restore_should_raise_valueerror_when_key_file_is_not_a_mapping(self, tmp_path):
        from argus_redact import restore as public_restore

        key_path = tmp_path / "key.json"
        key_path.write_text("[1, 2, 3]", encoding="utf-8")

        with pytest.raises(ValueError, match="Key file must contain a mapping"):
            public_restore("P-037 是好人", str(key_path), guard=False)

    def test_public_restore_should_raise_valueerror_when_key_file_is_not_valid_json(self, tmp_path):
        from argus_redact import restore as public_restore

        key_path = tmp_path / "key.json"
        key_path.write_text("{not json", encoding="utf-8")

        with pytest.raises(ValueError, match="Key file is not valid JSON"):
            public_restore("P-037 是好人", str(key_path), guard=False)

    def test_pure_restore_module_should_be_filesystem_free(self):
        """Structural guard: pure/restore.py must not import the project's
        filesystem helper or json (those moved to glue/restore.py)."""
        import ast
        from pathlib import Path

        src = Path("src/argus_redact/pure/restore.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(n.name for n in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)

        assert "argus_redact._safe_io" not in imported
        assert "json" not in imported
        assert "pathlib" not in imported


class TestRestoreAliasesMapBackToOriginal:
    """``aliases=`` lets restore() map alternative transliterations back to
    the same original. Key insight: if any alias is present in the key map's
    canonical fake → original side, the alias-merge must preserve the
    original's value (mutant ``key = None`` would crash; subtle mutants
    might flip alias→original mapping)."""

    def test_should_replace_alias_with_canonical_original(self):
        # Canonical pseudonym P-00001 maps to "王建国"; alias "Wang Jianguo"
        # should also restore to "王建国" when aliases= is supplied.
        key = {"P-00001": "王建国"}
        aliases = {"P-00001": ("Wang Jianguo",)}
        text = "Wang Jianguo went home"

        result = restore(text, key, aliases=aliases, guard=False)

        assert result == "王建国 went home"

    def test_should_ignore_alias_for_key_not_present(self):
        # Aliases for a fake not in `key` are silently skipped — no error.
        key = {"P-00001": "王建国"}
        aliases = {"P-99999": ("Stranger",)}
        text = "Stranger came by"

        result = restore(text, key, aliases=aliases, guard=False)

        # Stranger isn't bound to anything → unchanged
        assert result == "Stranger came by"
