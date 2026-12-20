"""Single source of truth for repository paths used by tests.

``ratch``'s ``tests-repo-root-ssot`` gate allows this module to walk
``__file__``; all other test modules import ``ROOT`` / ``TESTS`` from here.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
