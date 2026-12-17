"""PEP 561 — a type checker only reads a distribution's inline annotations when
the package ships a `py.typed` marker. Without it the `redact()` overloads are
invisible to mypy/pyright consumers of an installed wheel."""

from __future__ import annotations

from pathlib import Path

import argus_redact


def test_package_should_ship_a_py_typed_marker():
    marker = Path(argus_redact.__file__).parent / "py.typed"
    assert marker.is_file(), (
        "py.typed marker missing from the installed package — inline type "
        "annotations are ignored by type checkers"
    )
