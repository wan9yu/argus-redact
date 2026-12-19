"""Source-parity guard: the wheel ceiling comes from one Rust binding.

``glue/_detect_partial.py`` must not keep a second PEM/JWT ceiling extra. The
wheel calls ``streaming_effective_max_buffer`` once and passes that result to
both cuts, and appends the JWT pending span from
``streaming_unclosed_jwt_opener_start``. Behavioural ceilings themselves
(11000 / 8192 / combined) are pinned in ``tests/safety/test_streaming_straddle.py``
and the Rust core tests.
"""

from __future__ import annotations

import re
from pathlib import Path

_PYTHON_FILE = (
    Path(__file__).resolve().parents[2] / "src" / "argus_redact" / "glue" / "_detect_partial.py"
)


def test_glue_cut_path_should_pass_one_effective_max_buffer_to_both_cuts():
    """``_context_cut`` must take the ceiling from one binding call.

    ``streaming_emit_possible`` and ``streaming_context_cut`` have to see that
    same result. A local PEM-only addition drops the JWT extra on one path.
    """
    src = _PYTHON_FILE.read_text(encoding="utf-8")
    fn = src.split("def _context_cut(", 1)[1]
    fn = fn.split("\ndef ", 1)[0]

    bound = re.search(
        r"(\w+)\s*=\s*_core\.streaming_effective_max_buffer\(",
        fn,
    )
    assert bound, (
        "glue _context_cut must call streaming_effective_max_buffer and bind "
        "that one result; a local PEM extra is not the shared ceiling"
    )
    name = bound.group(1)
    assert fn.count("streaming_effective_max_buffer(") == 1, (
        "the cut path must call streaming_effective_max_buffer once"
    )

    emit = re.search(r"streaming_emit_possible\((.*?)\)", fn, re.S)
    cut = re.search(r"streaming_context_cut\((.*?)\)", fn, re.S)
    assert emit and name in emit.group(1), f"streaming_emit_possible must receive {name}"
    assert cut and name in cut.group(1), f"streaming_context_cut must receive {name}"


def test_glue_should_append_jwt_span_from_binding_and_drop_local_pem_extra():
    """The wheel cut path must hold an unclosed JWT via the Rust opener.

    A local ceiling extra or a second eyJ scan would let the wheel pick a
    different cut than core. Behaviour of the ceilings is covered by the
    straddle tests; this checks the glue wires the single binding correctly.
    """
    src = _PYTHON_FILE.read_text(encoding="utf-8")
    fn = src.split("def _context_cut(", 1)[1]
    fn = fn.split("\ndef ", 1)[0]

    jwt = re.search(
        r"(\w+)\s*=\s*_core\.streaming_unclosed_jwt_opener_start\(",
        fn,
    )
    assert jwt, (
        "glue _context_cut must call streaming_unclosed_jwt_opener_start "
        "and bind that offset; it must not re-scan"
    )
    name = jwt.group(1)
    assert re.search(
        rf"spans\.append\(\(\s*{name}\s*,\s*len\(combined\)\s*\+\s*1\s*,"
        rf"\s*[\"']jwt[\"']\s*\)\)",
        fn,
    ), f"must append ({name}, len(combined) + 1, jwt) from the binding"
    assert "streaming_effective_max_buffer(" in fn
    assert "_PEM_OPENER_CEILING_EXTRA" not in src
    # Orphan gate scans src/ and tests/. The glue call is the src consumer.
    assert "streaming_unclosed_jwt_opener_start" in src
    assert "streaming_effective_max_buffer" in src
