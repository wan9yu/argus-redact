"""BDD test conventions, locked so the repo-wide carpet-verification convention
cannot rot:

- every test is named ``subject_should_outcome`` or, when the outcome is
  conditional, ``subject_should_outcome_when_scenario``:
    * ``subject``  -- the unit or behavior under test (``restore``, ``redact``,
      ``list_types``);
    * ``should_outcome``  -- the asserted behavior (``should_fail_closed``,
      ``should_include_location``). ``_should_`` is the load-bearing marker and
      is REQUIRED on every test;
    * ``_when_scenario``  -- OPTIONAL, and present ONLY when the outcome depends
      on a triggering scenario / precondition / input-class. It names the
      scenario that provokes the behavior (``when_no_anchor_is_given``,
      ``when_the_digit_run_exceeds_ten_digits``), and is what distinguishes
      sibling tests of the same subject that behave differently under different
      inputs. An unconditional invariant that holds always carries no ``_when_``
      -- a ``when`` with no real scenario behind it is noise, not structure.
- test bodies are grouped into blank-line-separated given/when/then sections
  with NO section-label comments -- the blank lines alone carry the structure.

Prevent > detect: without these gates a later test drifts back to a bare
``test_thing`` name or a wall-of-code body, and the convention erodes silently.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

TESTS = Path(__file__).resolve().parent.parent
_SELF = Path(__file__).name
_TestFn = (ast.FunctionDef, ast.AsyncFunctionDef)


def _is_test_module(path: Path) -> bool:
    name = path.name
    return name.endswith(".py") and (
        name.startswith("test_") or name.endswith("_test.py") or name.startswith("decision_table_")
    )


def _test_functions() -> list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef, str]]:
    out: list[tuple[Path, ast.FunctionDef | ast.AsyncFunctionDef, str]] = []
    for f in TESTS.rglob("*.py"):
        if "__pycache__" in str(f) or "node_modules" in str(f) or f.name == _SELF:
            continue
        if not _is_test_module(f):
            continue
        src = f.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, _TestFn) and node.name.startswith("test_"):
                out.append((f, node, src))
    return out


def test_every_test_should_carry_should_in_its_name() -> None:
    functions = _test_functions()

    offenders = [
        f"{f.relative_to(TESTS.parent)}::{node.name}"
        for f, node, _ in functions
        if "_should_" not in node.name
    ]

    assert functions, "vacuity guard: no test functions scanned"
    assert not offenders, (
        "tests must be named subject_should_outcome_when_condition (BDD carpet "
        f"convention); {len(offenders)} lack `_should_`:\n" + "\n".join(sorted(offenders))
    )


_SECTION_LABEL = re.compile(r"#\s*(given|when|then|arrange|act|assert)\b", re.IGNORECASE)


def test_every_test_should_use_disjunction_free_names() -> None:
    functions = _test_functions()
    offenders = [
        f"{f.relative_to(TESTS.parent)}::{node.name}"
        for f, node, _ in functions
        if "or" in node.name.split("_")
    ]

    assert functions, "vacuity guard: no test functions scanned"
    assert not offenders, (
        "test names must not carry a bare `or` segment; use a positive description "
        "or a single outcome per test:\n" + "\n".join(sorted(offenders))
    )


def test_test_bodies_should_omit_section_label_comments() -> None:
    offenders: list[str] = []
    for f, node, src in _test_functions():
        lines = src.splitlines()
        end = node.end_lineno or node.lineno
        for i in range(node.body[0].lineno - 1, end):
            if _SECTION_LABEL.search(lines[i]):
                offenders.append(f"{f.relative_to(TESTS.parent)}:{i + 1}: {lines[i].strip()}")

    assert not offenders, (
        "test bodies must use blank-line grouping, not section-label comments "
        "(no `# given` / `# when` / `# then` / `# arrange` / `# act` / `# assert`):\n"
        + "\n".join(offenders)
    )


def _body_start_line(node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    first = node.body[0]
    if (
        isinstance(first, ast.Expr)
        and isinstance(first.value, ast.Constant)
        and isinstance(first.value.value, str)
    ):
        return (first.end_lineno or first.lineno) + 1  # skip a leading docstring
    return node.body[0].lineno


def test_nontrivial_test_bodies_should_be_grouped_with_blank_lines() -> None:
    # A body of >=10 code lines with zero blank-line grouping is a wall; the
    # convention wants given/when/then separated by blank lines. The threshold
    # stays generous so short tests never trip. A body that is a SINGLE statement
    # is never a wall however long it runs -- a multi-line collection literal in
    # one `assert x == [...]`, or a single for-loop with an inline assert, is
    # cohesive and has no natural blank point (its line count is data, not
    # ungrouped steps). Only bodies with >=2 statements can be "ungrouped", so
    # the wall check targets those -- genuine walls, not every multi-line test.
    offenders: list[str] = []
    for f, node, src in _test_functions():
        lines = src.splitlines()
        span = lines[_body_start_line(node) - 1 : (node.end_lineno or node.lineno)]
        code = [ln for ln in span if ln.strip() and not ln.strip().startswith("#")]
        blanks = [ln for ln in span if not ln.strip()]
        statements = [
            n
            for n in node.body
            if not (
                isinstance(n, ast.Expr)
                and isinstance(n.value, ast.Constant)
                and isinstance(n.value.value, str)
            )
        ]
        if len(code) >= 10 and not blanks and len(statements) >= 2:
            offenders.append(
                f"{f.relative_to(TESTS.parent)}::{node.name} ({len(code)} code lines, 0 blanks)"
            )

    assert not offenders, (
        "non-trivial test bodies (>=10 code lines) must be grouped into "
        "given/when/then sections separated by blank lines:\n" + "\n".join(sorted(offenders))
    )
