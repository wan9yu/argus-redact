"""Ablation-hint warning behavior."""


def test_warn_ablation_once_should_warn_when_ablation_hints_env_is_off(monkeypatch, caplog):
    import argus_redact.glue.redact as r

    monkeypatch.setenv("ARGUS_ABLATION_HINTS", "off")
    r._warn_ablation_once.cache_clear()  # reset the one-time guard
    with caplog.at_level("WARNING"):
        r._warn_ablation_once()
    assert any("ABLATION" in rec.message.upper() for rec in caplog.records)
