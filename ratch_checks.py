"""Project-wide ratchet gates for argus-redact.

Run: ``python -m ratch check --compact`` (installed with the dev extra).
The manifest is a pure, deterministic ``CHECKS`` list (``ManifestPurity``).
History gates use a baseline commit: legacy dependency-bot commits predate
this gate, while new commits are checked.
"""

from __future__ import annotations

from ratch.checks.ai_signatures import NoAiSignatures
from ratch.checks.autoclose import NoAutocloseKeywords
from ratch.checks.bdd_conventions import BddTestConventions
from ratch.checks.circular_import import NoCircularImport
from ratch.checks.confined_import import ConfinedImport
from ratch.checks.conflict_markers import NoConflictMarkers
from ratch.checks.font_cdn import NoExternalFontCdn
from ratch.checks.forbidden_literal import NoForbiddenLiteral
from ratch.checks.hash_named_test import NoHashNamedTest
from ratch.checks.loc_cap import LocCap
from ratch.checks.manifest_purity import ManifestPurity
from ratch.checks.pytest_skip import NoPytestSkip
from ratch.checks.reassurance import NoReassuranceWords
from ratch.checks.vacuous_assert import NoVacuousAssert

# Parent of the v0.8.24 release commit: baseline for commit-message gates whose
# legacy history predates this manifest.
_HISTORY_BASELINE = "d88aa0accc9cd3295b97261d04745b04122a2ea5"

# AI attribution shapes (narrowed from ratch's defaults so historical
# dependency-bot commits and human GitHub noreply authors are not flagged).
_AI_ATTRIBUTION = (
    r"Co-Authored-By:[^\n]*(?:Clau[d]e|ChatGPT|OpenAI|Copilot|Cursor|Gemini|Ant[h]ropic)",
    r"Generated with[^\n]*(?:Clau[d]e|ChatGPT|OpenAI|Copilot|Cursor|Gemini|Ant[h]ropic)",
    r"Assisted by[^\n]*(?:Clau[d]e|ChatGPT|OpenAI|Copilot|Cursor|Gemini|Ant[h]ropic)",
    r"\N{ROBOT FACE}",
    r"(?:Clau[d]e|ChatGPT|OpenAI|Copilot|Cursor|Gemini|Ant[h]ropic)[\w.+-]*@users\.noreply\.[\w.]+",
)

CHECKS = [
    # Provenance / local-path leaks in tracked content, filenames, or HEAD identity.
    NoForbiddenLiteral(
        patterns=(
            r"/Users/[A-Za-z0-9._-]+/",
            r"/home/[A-Za-z0-9._-]+/",
            r"~/Deskto[p]/",
            r"Co-Authored-By:[^\n]*Clau[d]e",
            r"Generated with[^\n]*Clau[d]e",
        )
    ),
    NoAiSignatures(patterns=_AI_ATTRIBUTION),
    NoAutocloseKeywords(rng=_HISTORY_BASELINE),
    # Tree debris / test hygiene.
    BddTestConventions(prefix="test_", require_when=False, blank_blocks=0),
    NoConflictMarkers(),
    NoVacuousAssert(),
    NoHashNamedTest(),
    NoExternalFontCdn(),
    NoReassuranceWords(),
    # Structural gates (package import, manifest purity, module size budgets).
    NoCircularImport("argus_redact"),
    ManifestPurity(),
    LocCap(
        max_lines=1000,
        budgets={
            "src/argus_redact/glue/redact.py": 1385,
            "src/argus_redact/specs/zh.py": 1014,
        },
    ),
    # Invariant suites fail out loud; optional/model/e2e suites may skip.
    NoPytestSkip(
        paths=(
            "tests/core/**",
            "tests/specs/**",
            "tests/structured/**",
            "tests/security/**",
            "tests/cli/**",
            "tests/docs/**",
            "tests/test_*.py",
        )
    ),
    ConfinedImport(
        names=("requests",),
        allow_paths=("src/argus_redact/impure/**", "tests/**", "scripts/**"),
    ),
]
