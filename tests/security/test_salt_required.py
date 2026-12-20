"""Realistic strategy + pseudonym-llm now require an explicit salt.

Pre-fix, a missing salt silently degraded HMAC to ``b""`` — the realistic
faker derivation reduced to a deterministic public hash, which meant any
attacker observing one (fake, original) pair could brute-force the rest of
the document with no entropy. v0.6.1+ raises ``ValueError`` instead.
"""

from __future__ import annotations

import pytest


def test_realistic_strategy_should_raise_when_no_salt_given():
    """``realistic`` config without seed/salt + no env var must raise."""
    from argus_redact import redact

    with pytest.raises(ValueError, match="realistic.*salt|salt.*realistic"):
        redact(
            "王建国的电话13912345678",
            config={"phone": {"strategy": "realistic"}},
            lang="zh",
        )


def test_pseudonym_llm_should_raise_when_no_salt_given():
    from argus_redact import redact_pseudonym_llm

    with pytest.raises(ValueError, match="salt"):
        redact_pseudonym_llm("王建国的电话13912345678", lang="zh")


def test_pseudonym_llm_should_raise_clean_value_error_when_salt_is_oversized():
    """An int salt >= 2**64 does not fit the 8-byte coercion.

    The naive ``salt.to_bytes(8, ...)`` raises ``OverflowError`` (an
    ``ArithmeticError``), which the CLI's ``(ValueError, TypeError,
    FileNotFoundError)`` net does not catch — a raw traceback. It must surface
    as a clean ``ValueError`` instead.
    """
    from argus_redact import redact_pseudonym_llm

    with pytest.raises(ValueError, match="out of range"):
        redact_pseudonym_llm("电话13912345678", salt=2**64, lang="zh")


def test_pseudonym_llm_should_succeed_when_salt_is_explicit():
    from argus_redact import redact_pseudonym_llm

    r = redact_pseudonym_llm(
        "王建国的电话13912345678",
        salt=b"explicit-32-byte-salt-padding!!",
        lang="zh",
    )
    assert r.audit_text  # no raise
    assert r.downstream_text


def test_realistic_strategy_should_redact_when_given_an_int_salt():
    """``salt=<int>`` is back-compat path: provides 64-bit entropy via 8-byte BE."""
    from argus_redact import redact

    redacted, key = redact(
        "王建国的电话13912345678",
        config={"phone": {"strategy": "realistic"}},
        lang="zh",
        salt=42,
    )
    assert "13912345678" not in redacted
    assert key  # non-empty


def test_realistic_strategy_should_redact_when_salt_comes_from_env_var(monkeypatch):
    """``ARGUS_REDACT_PSEUDONYM_SALT`` env var fallback still works (no raise)."""
    monkeypatch.setenv("ARGUS_REDACT_PSEUDONYM_SALT", "test-env-salt-value")
    from argus_redact import redact

    redacted, key = redact(
        "王建国的电话13912345678",
        config={"phone": {"strategy": "realistic"}},
        lang="zh",
    )
    assert "13912345678" not in redacted


def test_resolve_salt_should_raise_when_seed_env_var_absent(monkeypatch):
    """Unit test: ``_resolve_salt`` raises when both seed and env are absent."""
    monkeypatch.delenv("ARGUS_REDACT_PSEUDONYM_SALT", raising=False)
    import argus_redact._core as _core

    with pytest.raises(ValueError, match="salt"):
        _core.resolve_salt(None)


def test_resolve_salt_should_return_bytes_when_salt_is_given():
    import argus_redact._core as _core

    assert _core.resolve_salt(b"\x42" * 32) == b"\x42" * 32
    assert _core.resolve_salt(42) == (42).to_bytes(8, "big")
