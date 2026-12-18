"""In-process CLI tests.

The existing suite in this directory drives the CLI through ``subprocess``, so
coverage tools cannot attribute anything back to ``argus_redact.cli.main``.
These tests call the command layer in-process (``main([...])`` and the
``_load_*`` helpers) with pytest's capture fixtures, so the uncovered branches
— error exits, file modes, engine stubs — are measured.
"""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import types
from typing import Any

import pytest

import argus_redact as pkg
from argus_redact.cli import main as cli_main

POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX file mode bits")


def _run(monkeypatch, capsys, argv, stdin_text=None, stdin_bytes=None):
    if stdin_bytes is not None:
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin_bytes)))
    elif stdin_text is not None:
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin_text.encode("utf-8"))))
    code = 0
    try:
        cli_main.main(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _redacted_pair(text="call 13800138000"):
    return pkg.redact(text, salt=42, mode="fast", lang="zh")


def _write_key(tmp_path, key, name="key.json"):
    path = tmp_path / name
    path.write_text(json.dumps(key, ensure_ascii=False), encoding="utf-8")
    return path


class TestMainDispatch:
    def test_main_should_list_capabilities_when_info_subcommand_runs(self, monkeypatch, capsys):
        code, out, err = _run(monkeypatch, capsys, ["info"])

        assert code == 0
        assert "argus-redact v" in out
        assert "Languages:" in out
        assert "Pattern (regex)" in out

    def test_main_should_read_sys_argv_when_argv_argument_is_omitted(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["argus-redact", "info"])

        code, out, _ = _run(monkeypatch, capsys, None)

        assert code == 0
        assert "Languages:" in out

    def test_main_should_exit_with_usage_error_when_no_subcommand_is_given(self):
        with pytest.raises(SystemExit) as exc:
            cli_main.main([])
        assert exc.value.code == 2

    def test_info_should_report_requests_missing_when_semantic_probe_is_none(
        self, monkeypatch, capsys
    ):
        import importlib.util

        real_find_spec = importlib.util.find_spec

        def fake_find_spec(name, *args, **kwargs):
            if name == "requests":
                return None
            return real_find_spec(name, *args, **kwargs)

        monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)
        monkeypatch.setattr(sys, "argv", ["argus-redact"])
        code, out, _ = _run(monkeypatch, capsys, ["info"])

        assert code == 0
        assert "requests not installed" in out


class TestReadWriteHelpers:
    def test_read_input_should_exit_when_file_is_missing(self, monkeypatch, capsys, tmp_path):
        key = _write_key(tmp_path, {})
        missing = tmp_path / "nope.txt"

        code, _, err = _run(monkeypatch, capsys, ["redact", str(missing), "-k", str(key)])

        assert code == 1
        assert "input file not found" in err

    def test_read_input_should_exit_when_path_is_a_directory(self, monkeypatch, capsys, tmp_path):
        key = _write_key(tmp_path, {})

        code, _, err = _run(monkeypatch, capsys, ["redact", str(tmp_path), "-k", str(key)])

        assert code == 1
        assert "cannot read input file" in err

    def test_read_input_should_exit_when_file_is_not_valid_utf8(
        self, monkeypatch, capsys, tmp_path
    ):
        key = _write_key(tmp_path, {})
        bad = tmp_path / "bad.txt"
        bad.write_bytes(b"\xff\xfe")

        code, _, err = _run(monkeypatch, capsys, ["redact", str(bad), "-k", str(key)])

        assert code == 1
        assert "not valid UTF-8" in err

    def test_read_input_should_exit_when_stdin_is_not_valid_utf8(
        self, monkeypatch, capsys, tmp_path
    ):
        key = _write_key(tmp_path, {})

        code, _, err = _run(
            monkeypatch, capsys, ["redact", "-k", str(key)], stdin_bytes=b"\xff\xfe"
        )

        assert code == 1
        assert "stdin is not valid UTF-8" in err

    def test_write_output_should_write_stdout_with_trailing_newline(self, capsys):
        cli_main._write_output("hi", None)

        assert capsys.readouterr().out == "hi\n"

    def test_write_output_should_write_file_verbatim(self, tmp_path):
        target = tmp_path / "out.txt"
        cli_main._write_output("hi", str(target))

        assert target.read_text(encoding="utf-8") == "hi"


class TestKeyLoader:
    def test_load_key_file_should_exit_when_json_is_invalid(self, capsys, tmp_path):
        path = tmp_path / "k.json"
        path.write_text("{bad", encoding="utf-8")

        with pytest.raises(SystemExit) as exc:
            cli_main._load_key_file(path, str(path))
        assert exc.value.code == 5
        assert "invalid key file" in capsys.readouterr().err

    def test_load_key_file_should_exit_when_top_level_is_not_a_mapping(self, capsys, tmp_path):
        path = tmp_path / "k.json"
        path.write_text("[1, 2, 3]", encoding="utf-8")

        with pytest.raises(SystemExit) as exc:
            cli_main._load_key_file(path, str(path))
        assert exc.value.code == 5
        assert "must contain a JSON object" in capsys.readouterr().err

    def test_load_key_file_should_exit_when_file_is_not_readable(
        self, monkeypatch, capsys, tmp_path
    ):
        path = tmp_path / "k.json"
        path.write_text("{}", encoding="utf-8")

        def boom(_):
            raise PermissionError("denied")

        monkeypatch.setattr(cli_main, "_safe_read_text", boom)
        with pytest.raises(SystemExit) as exc:
            cli_main._load_key_file(path, str(path))
        assert exc.value.code == 5
        assert "cannot read key file" in capsys.readouterr().err

    def test_load_key_file_should_exit_when_file_is_not_utf8(self, capsys, tmp_path):
        path = tmp_path / "k.json"
        path.write_bytes(b"\xff\xfe")

        with pytest.raises(SystemExit) as exc:
            cli_main._load_key_file(path, str(path))
        assert exc.value.code == 5
        assert "not valid UTF-8" in capsys.readouterr().err

    def test_load_key_file_should_return_mapping_when_valid(self, tmp_path):
        path = tmp_path / "k.json"
        path.write_text('{"P-1": "Alice"}', encoding="utf-8")

        assert cli_main._load_key_file(path, str(path)) == {"P-1": "Alice"}


class TestAliasesLoader:
    def test_load_aliases_file_should_exit_when_file_is_missing(self, capsys, tmp_path):
        path = tmp_path / "missing.json"

        with pytest.raises(SystemExit) as exc:
            cli_main._load_aliases_file(path, str(path))
        assert exc.value.code == 4
        assert "aliases file not found" in capsys.readouterr().err

    def test_load_aliases_file_should_exit_when_json_is_invalid(self, capsys, tmp_path):
        path = tmp_path / "a.json"
        path.write_text("{bad", encoding="utf-8")

        with pytest.raises(SystemExit) as exc:
            cli_main._load_aliases_file(path, str(path))
        assert exc.value.code == 5
        assert "invalid aliases file" in capsys.readouterr().err

    def test_load_aliases_file_should_exit_when_value_is_not_a_list(self, capsys, tmp_path):
        path = tmp_path / "a.json"
        path.write_text('{"P-1": "alt"}', encoding="utf-8")

        with pytest.raises(SystemExit) as exc:
            cli_main._load_aliases_file(path, str(path))
        assert exc.value.code == 5
        assert "must contain a JSON object of" in capsys.readouterr().err

    def test_load_aliases_file_should_exit_when_file_is_not_readable(
        self, monkeypatch, capsys, tmp_path
    ):
        path = tmp_path / "a.json"
        path.write_text("{}", encoding="utf-8")

        def boom(_):
            raise OSError("denied")

        monkeypatch.setattr(cli_main, "_safe_read_text", boom)
        with pytest.raises(SystemExit) as exc:
            cli_main._load_aliases_file(path, str(path))
        assert exc.value.code == 5
        assert "cannot read aliases file" in capsys.readouterr().err

    def test_load_aliases_file_should_exit_when_file_is_not_utf8(self, capsys, tmp_path):
        path = tmp_path / "a.json"
        path.write_bytes(b"\xff\xfe")

        with pytest.raises(SystemExit) as exc:
            cli_main._load_aliases_file(path, str(path))
        assert exc.value.code == 5
        assert "not valid UTF-8" in capsys.readouterr().err

    def test_load_aliases_file_should_return_mapping_when_valid(self, tmp_path):
        path = tmp_path / "a.json"
        path.write_text('{"P-1": ["alt"]}', encoding="utf-8")

        assert cli_main._load_aliases_file(path, str(path)) == {"P-1": ["alt"]}


class TestRedactCommand:
    def test_redact_should_read_input_file_when_path_is_given(self, monkeypatch, capsys, tmp_path):
        inp = tmp_path / "in.txt"
        inp.write_text("call 13800138000", encoding="utf-8")
        key = tmp_path / "key.json"

        code, out, _ = _run(
            monkeypatch,
            capsys,
            ["redact", str(inp), "-k", str(key), "-s", "42"],
        )

        assert code == 0
        assert "13800138000" not in out
        assert json.loads(key.read_text(encoding="utf-8"))

    def test_redact_should_redact_stdin_and_write_key_file(self, monkeypatch, capsys, tmp_path):
        key = tmp_path / "key.json"

        code, out, _ = _run(
            monkeypatch,
            capsys,
            ["redact", "-k", str(key), "-s", "42"],
            stdin_text="call 13800138000",
        )

        assert code == 0
        assert "13800138000" not in out
        saved = json.loads(key.read_text(encoding="utf-8"))
        assert "13800138000" in saved.values()

    def test_redact_should_write_output_file_when_output_is_given(
        self, monkeypatch, capsys, tmp_path
    ):
        key = tmp_path / "key.json"
        out_file = tmp_path / "out.txt"

        code, out, _ = _run(
            monkeypatch,
            capsys,
            ["redact", "-k", str(key), "-o", str(out_file), "-s", "42"],
            stdin_text="call 13800138000",
        )

        assert code == 0
        assert out == ""
        assert "13800138000" not in out_file.read_text(encoding="utf-8")

    def test_redact_should_reuse_existing_key_when_key_file_exists(
        self, monkeypatch, capsys, tmp_path
    ):
        key = tmp_path / "key.json"
        args = ["redact", "-k", str(key), "-s", "42"]

        first_code, first_out, _ = _run(monkeypatch, capsys, args, stdin_text="call 13800138000")
        second_code, second_out, _ = _run(monkeypatch, capsys, args, stdin_text="call 13800138000")

        assert first_code == 0 and second_code == 0
        assert first_out == second_out

    def test_redact_should_exit_when_seed_is_not_an_int(self, monkeypatch, capsys, tmp_path):
        key = tmp_path / "key.json"

        code, _, err = _run(
            monkeypatch, capsys, ["redact", "-k", str(key), "-s", "abc"], stdin_text="x"
        )

        assert code == 2
        assert "must be an integer" in err

    def test_redact_should_exit_when_pseudonym_llm_profile_has_no_seed(
        self, monkeypatch, capsys, tmp_path
    ):
        key = tmp_path / "key.json"

        code, _, err = _run(
            monkeypatch,
            capsys,
            ["redact", "-k", str(key), "--profile", "pseudonym-llm"],
            stdin_text="x",
        )

        assert code == 2
        assert "requires --seed" in err

    def test_redact_should_exit_when_strategy_override_is_malformed(
        self, monkeypatch, capsys, tmp_path
    ):
        key = tmp_path / "key.json"

        code, _, err = _run(
            monkeypatch,
            capsys,
            [
                "redact",
                "-k",
                str(key),
                "--profile",
                "pseudonym-llm",
                "-s",
                "42",
                "--strategy-override",
                "phone",
            ],
            stdin_text="x",
        )

        assert code == 2
        assert "Invalid --strategy-override" in err

    def test_redact_should_exit_when_strategy_override_has_no_pseudonym_llm_profile(
        self, monkeypatch, capsys, tmp_path
    ):
        key = tmp_path / "key.json"

        code, _, err = _run(
            monkeypatch,
            capsys,
            ["redact", "-k", str(key), "--strategy-override", "phone:mask"],
            stdin_text="x",
        )

        assert code == 2
        assert "only applies with" in err

    def test_redact_should_emit_pseudonym_llm_payload_when_profile_and_seed_are_given(
        self, monkeypatch, capsys, tmp_path
    ):
        key = tmp_path / "key.json"
        seen = {}
        fake = types.SimpleNamespace(
            audit_text="A", downstream_text="D", display_text="X", key={"P-1": "张三"}
        )

        def fake_pseudonym_llm(text, **kwargs):
            seen["kwargs"] = kwargs
            return fake

        monkeypatch.setattr(pkg, "redact_pseudonym_llm", fake_pseudonym_llm)
        code, out, _ = _run(
            monkeypatch,
            capsys,
            [
                "redact",
                "-k",
                str(key),
                "--profile",
                "pseudonym-llm",
                "-s",
                "42",
                "--strategy-override",
                "phone:remove",
            ],
            stdin_text="call 13800138000",
        )

        assert code == 0
        payload = json.loads(out)
        assert payload == {
            "audit_text": "A",
            "downstream_text": "D",
            "display_text": "X",
            "key": {"P-1": "张三"},
        }
        assert seen["kwargs"]["strategy_overrides"] == {"phone": "remove"}
        assert seen["kwargs"]["salt"] == 42

    def test_redact_should_exit_when_pseudonym_llm_raises(self, monkeypatch, capsys, tmp_path):
        key = tmp_path / "key.json"

        def boom(*args, **kwargs):
            raise ValueError("boom")

        monkeypatch.setattr(pkg, "redact_pseudonym_llm", boom)
        code, _, err = _run(
            monkeypatch,
            capsys,
            ["redact", "-k", str(key), "--profile", "pseudonym-llm", "-s", "42"],
            stdin_text="x",
        )

        assert code == 3
        assert "Error: boom" in err

    def test_redact_should_exit_when_engine_raises(self, monkeypatch, capsys, tmp_path):
        key = tmp_path / "key.json"

        def boom(*args, **kwargs):
            raise ValueError("engine down")

        monkeypatch.setattr(pkg, "redact", boom)
        code, _, err = _run(
            monkeypatch, capsys, ["redact", "-k", str(key), "-s", "42"], stdin_text="x"
        )

        assert code == 3
        assert "engine down" in err

    def test_redact_should_exit_when_existing_key_file_is_invalid_json(
        self, monkeypatch, capsys, tmp_path
    ):
        key = tmp_path / "key.json"
        key.write_text("{bad", encoding="utf-8")

        code, _, err = _run(
            monkeypatch, capsys, ["redact", "-k", str(key), "-s", "42"], stdin_text="x"
        )

        assert code == 5
        assert "invalid key file" in err

    def test_redact_should_exit_when_existing_key_file_is_a_json_array(
        self, monkeypatch, capsys, tmp_path
    ):
        key = tmp_path / "key.json"
        key.write_text("[1, 2, 3]", encoding="utf-8")

        code, _, err = _run(
            monkeypatch, capsys, ["redact", "-k", str(key), "-s", "42"], stdin_text="x"
        )

        assert code == 5
        assert "must contain a JSON object" in err


class TestRestoreCommand:
    def test_restore_should_exit_when_key_file_is_missing(self, monkeypatch, capsys, tmp_path):
        missing = tmp_path / "missing.json"

        code, _, err = _run(monkeypatch, capsys, ["restore", "-k", str(missing)], stdin_text="x")

        assert code == 4
        assert "key file not found" in err

    def test_restore_should_restore_redacted_text_from_key_file(
        self, monkeypatch, capsys, tmp_path
    ):
        original = "call 13800138000"
        redacted, key = _redacted_pair(original)
        key_path = _write_key(tmp_path, key)

        code, out, _ = _run(
            monkeypatch, capsys, ["restore", "-k", str(key_path)], stdin_text=redacted
        )

        assert code == 0
        assert out.strip() == original

    def test_restore_should_pass_aliases_and_display_marker_through(
        self, monkeypatch, capsys, tmp_path
    ):
        key_path = _write_key(tmp_path, {"P-1": "张三"})
        aliases_path = _write_key(tmp_path, {"P-1": ["Zhang San"]}, name="aliases.json")

        code, out, _ = _run(
            monkeypatch,
            capsys,
            [
                "restore",
                "-k",
                str(key_path),
                "--aliases",
                str(aliases_path),
                "--display-marker",
                "ⓕ",
            ],
            stdin_text="P-1",
        )

        assert code == 0
        assert out.strip() == "张三"

    def test_restore_should_exit_when_aliases_file_is_missing(self, monkeypatch, capsys, tmp_path):
        key_path = _write_key(tmp_path, {})
        missing = tmp_path / "no-aliases.json"

        code, _, err = _run(
            monkeypatch,
            capsys,
            ["restore", "-k", str(key_path), "--aliases", str(missing)],
            stdin_text="x",
        )

        assert code == 4
        assert "aliases file not found" in err

    def test_restore_should_exit_when_aliases_file_is_invalid_json(
        self, monkeypatch, capsys, tmp_path
    ):
        key_path = _write_key(tmp_path, {})
        aliases_path = tmp_path / "aliases.json"
        aliases_path.write_text("{bad", encoding="utf-8")

        code, _, err = _run(
            monkeypatch,
            capsys,
            ["restore", "-k", str(key_path), "--aliases", str(aliases_path)],
            stdin_text="x",
        )

        assert code == 5
        assert "invalid aliases file" in err

    def test_restore_should_exit_when_aliases_value_is_not_a_list(
        self, monkeypatch, capsys, tmp_path
    ):
        key_path = _write_key(tmp_path, {})
        aliases_path = _write_key(tmp_path, {"P-1": "alt"}, name="aliases.json")

        code, _, err = _run(
            monkeypatch,
            capsys,
            ["restore", "-k", str(key_path), "--aliases", str(aliases_path)],
            stdin_text="x",
        )

        assert code == 5
        assert "must contain a JSON object of" in err

    def test_restore_should_exit_when_restore_raises(self, monkeypatch, capsys, tmp_path):
        key_path = _write_key(tmp_path, {})

        def boom(*args, **kwargs):
            raise ValueError("restore failed")

        monkeypatch.setattr(pkg, "restore", boom)
        code, _, err = _run(monkeypatch, capsys, ["restore", "-k", str(key_path)], stdin_text="x")

        assert code == 3
        assert "restore failed" in err

    @POSIX_ONLY
    def test_restore_should_write_output_file_with_owner_only_mode(
        self, monkeypatch, capsys, tmp_path
    ):
        original = "call 13800138000"
        redacted, key = _redacted_pair(original)
        key_path = _write_key(tmp_path, key)
        out_path = tmp_path / "restored.txt"

        code, out, _ = _run(
            monkeypatch,
            capsys,
            ["restore", "-k", str(key_path), "-o", str(out_path)],
            stdin_text=redacted,
        )

        assert code == 0
        assert out == ""
        assert out_path.read_text(encoding="utf-8").strip() == original
        assert stat.S_IMODE(os.stat(out_path).st_mode) == 0o600


class TestAssessCommand:
    def test_assess_should_emit_risk_json_when_fed_on_stdin(self, monkeypatch, capsys):
        code, out, _ = _run(
            monkeypatch,
            capsys,
            ["assess", "-l", "zh", "-m", "fast"],
            stdin_text="call 13800138000",
        )

        assert code == 0
        data = json.loads(out)
        assert data["summary"]["entities_detected"] >= 1
        assert "risk" in data and "compliance" in data

    @POSIX_ONLY
    def test_assess_should_write_report_file_with_owner_only_mode(
        self, monkeypatch, capsys, tmp_path
    ):
        report_path = tmp_path / "report.json"

        code, out, err = _run(
            monkeypatch,
            capsys,
            ["assess", "-l", "zh", "-m", "fast", "-o", str(report_path)],
            stdin_text="call 13800138000",
        )

        assert code == 0
        assert out == ""
        assert "Report saved to" in err
        assert json.loads(report_path.read_text(encoding="utf-8"))["summary"]
        assert stat.S_IMODE(os.stat(report_path).st_mode) == 0o600


class TestSetupCommand:
    def test_setup_should_report_regex_only_for_br_when_no_model_exists(self, monkeypatch, capsys):
        code, out, _ = _run(monkeypatch, capsys, ["setup", "-l", "br"])

        assert code == 0
        assert "regex only, no model to download" in out

    def test_setup_should_download_hanlp_model_when_zh_is_requested(self, monkeypatch, capsys):
        calls = []

        class FakePretrained:
            class Mtl:
                CLOSE_TOK = object()

        pretrained = types.SimpleNamespace(
            mtl=types.SimpleNamespace(CLOSE_TOK_POS_NER_SRL_DEP_SDP_CON_ELECTRA_BASE_ZH="zh-model")
        )
        hanlp_mod: Any = types.ModuleType("hanlp")
        hanlp_mod.pretrained = pretrained
        hanlp_mod.load = lambda model: calls.append(model)
        monkeypatch.setitem(sys.modules, "hanlp", hanlp_mod)

        code, out, _ = _run(monkeypatch, capsys, ["setup", "-l", "zh"])

        assert code == 0
        assert calls == ["zh-model"]
        assert "Downloading HanLP" in out and "Done." in out

    def test_setup_should_use_installed_spacy_model_when_load_succeeds(self, monkeypatch, capsys):
        loads = []
        spacy_mod: Any = types.ModuleType("spacy")
        spacy_mod.load = lambda model: loads.append(model) or object()
        monkeypatch.setitem(sys.modules, "spacy", spacy_mod)

        code, out, _ = _run(monkeypatch, capsys, ["setup", "-l", "en"])

        assert code == 0
        assert loads == ["en_core_web_sm"]
        assert "already installed" in out

    def test_setup_should_download_spacy_model_when_load_raises_oserror(self, monkeypatch, capsys):
        downloads = []

        spacy_mod: Any = types.ModuleType("spacy")

        def load_raises(_model):
            raise OSError("model missing")

        spacy_mod.load = load_raises
        cli_mod: Any = types.ModuleType("spacy.cli")
        cli_mod.download = lambda model: downloads.append(model)
        spacy_mod.cli = cli_mod
        monkeypatch.setitem(sys.modules, "spacy", spacy_mod)
        monkeypatch.setitem(sys.modules, "spacy.cli", cli_mod)

        code, out, _ = _run(monkeypatch, capsys, ["setup", "-l", "ja"])

        assert code == 0
        assert downloads == ["ja_core_news_sm"]
        assert "Downloading spaCy model" in out and "Done." in out

    def test_setup_should_print_install_hint_when_engine_import_fails(self, monkeypatch, capsys):
        monkeypatch.setitem(sys.modules, "hanlp", None)

        code, out, _ = _run(monkeypatch, capsys, ["setup", "-l", "zh"])

        assert code == 0
        assert "language pack not installed" in out

    def test_setup_should_iterate_multiple_language_codes(self, monkeypatch, capsys):
        spacy_mod: Any = types.ModuleType("spacy")
        spacy_mod.load = lambda model: object()
        monkeypatch.setitem(sys.modules, "spacy", spacy_mod)

        code, out, _ = _run(monkeypatch, capsys, ["setup", "-l", "en,br"])

        assert code == 0
        assert "en_core_web_sm" in out
        assert "regex only, no model to download" in out


class TestServeCommand:
    def test_serve_should_pass_constructed_app_to_uvicorn(self, monkeypatch, capsys):
        seen = {}
        sentinel = object()
        uvicorn_mod: Any = types.ModuleType("uvicorn")

        def fake_run(app, host=None, port=None):
            seen["app"] = app
            seen["host"] = host
            seen["port"] = port

        uvicorn_mod.run = fake_run
        server_mod: Any = types.ModuleType("argus_redact.server")

        def fake_create_app(*, allow_no_auth=False):
            seen["allow_no_auth"] = allow_no_auth
            return sentinel

        server_mod.create_app = fake_create_app
        monkeypatch.setitem(sys.modules, "uvicorn", uvicorn_mod)
        monkeypatch.setitem(sys.modules, "argus_redact.server", server_mod)

        code, out, _ = _run(
            monkeypatch,
            capsys,
            ["serve", "--host", "0.0.0.0", "--port", "9000", "--insecure"],
        )

        assert code == 0
        assert seen["app"] is sentinel
        assert seen["host"] == "0.0.0.0"
        assert seen["port"] == 9000
        assert seen["allow_no_auth"] is True
        assert "0.0.0.0:9000" in out
