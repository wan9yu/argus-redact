"""Project-wide ratchet gates for argus-redact.

Run: ``python -m ratch check --compact`` (installed with the dev extra).
The manifest is a pure, deterministic ``CHECKS`` list (``ManifestPurity``).
History gates use a baseline commit for legacy bot commits; new commits are
checked with ratch's strict default attribution patterns plus exact identity
allows for the historical bots/humans below.
"""

from __future__ import annotations

from ratch.check import labelled
from ratch.checks.ai_signatures import NoAiSignatures
from ratch.checks.autoclose import NoAutocloseKeywords
from ratch.checks.bdd_conventions import BddTestConventions
from ratch.checks.circular_import import NoCircularImport
from ratch.checks.confined_import import ConfinedImport
from ratch.checks.conflict_markers import NoConflictMarkers
from ratch.checks.doc_cli import DocCliExamplesValid
from ratch.checks.exemption_growth import ExemptionGrowth
from ratch.checks.exemption_liveness import ExemptionLiveness
from ratch.checks.first_person import NoFirstPerson
from ratch.checks.font_cdn import NoExternalFontCdn
from ratch.checks.forbidden_literal import NoForbiddenLiteral
from ratch.checks.gate_integrity import GateIntegrity
from ratch.checks.hash_named_test import NoHashNamedTest
from ratch.checks.internal_refs import NoInternalRefs
from ratch.checks.loc_cap import LocCap
from ratch.checks.manifest_purity import ManifestPurity
from ratch.checks.plugin_registry import PluginRegistry
from ratch.checks.reassurance import NoReassuranceWords
from ratch.checks.repo_root_ssot import RepoRootSSot
from ratch.checks.skipped_tests import NoSkippedTests
from ratch.checks.todo_issue import TodoHasIssueRef
from ratch.checks.vacuous_assert import NoVacuousAssert
from ratch.checks.value_parity import ValueParity

# Parent of the v0.8.24 release commit: baseline for commit-message gates whose
# legacy history predates this manifest.
_HISTORY_BASELINE = "d88aa0accc9cd3295b97261d04745b04122a2ea5"

# Re-anchor commit for exemption-growth (post-NoSkippedTests manifest): later
# exemption growth needs a "Ratch-Exemption-Growth: <check_id> <kind> <value>"
# commit trailer per entry; moving this anchor needs a Ratch-Reanchor trailer.
_EXEMPTION_BASELINE = "8669ca59b692f4eb6e95d22d58b5dcb517e26a03"


def _argus_parser():
    """Argparse parser for checking CLI examples documented in markdown."""
    from argus_redact.cli.main import _build_parser

    return _build_parser()


CHECKS = [
    # Provenance / local-path leaks in tracked content, filenames, or HEAD identity.
    NoForbiddenLiteral(
        patterns=(
            r"/Users/[A-Za-z0-9._-]+/",
            r"/home/[A-Za-z0-9._-]+/",
            r"~/Deskto[p]/",
            r"Co-Authored-By:.*Clau[d]e",
            r"Generated with.*Clau[d]e",
        )
    ),
    # Strict upstream defaults; exact allows cover historical bot/contributor
    # co-author identities (dependency updates and a human GitHub noreply).
    NoAiSignatures(
        allow=(
            r"dependabot\[bot\]",
            r"41576951\+aiedwardyi@users\.noreply\.github\.com",
            r"Co-Authored-By:\s*Wang Yu <wangyu@go2imagination\.com>",
        ),
        fail_stale=True,
    ),
    NoAutocloseKeywords(rng=_HISTORY_BASELINE),
    # Single-source version parity (supersedes sync_docs_version --check in CI).
    labelled(
        ValueParity(
            source=("pyproject.toml", r'^version = "([^"]+)"'),
            multiline=True,
            targets=(
                ("src/argus_redact/__init__.py", r'^__version__ = "([^"]+)"'),
                ("Cargo.toml", r'^version\s+=\s+"([^"]+)"'),
                (
                    "crates/argus-redact-py/Cargo.toml",
                    r'^argus-redact-core\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"',
                ),
                (
                    "Cargo.lock",
                    r'^name = "argus-redact-(?:core|py|wasm)"\nversion = "([^"]+)"',
                ),
                ("CHANGELOG.md", r"^## v([0-9.]+)", {"first": True}),
                ("README.md", r"Current \(v([^)]+)\)"),
                ("README.md", r"crates\.io-v([0-9.]+)-orange"),
                ("README.zh.md", r"当前 \(v([^)]+)\)"),
                ("README.zh.md", r"crates\.io-v([0-9.]+)-orange"),
                ("docs/cli-reference.md", r"argus-redact v([0-9.]+)"),
            ),
        ),
        "version-parity",
    ),
    # PII type count parity (docs catalog Total -> README/demo strings).
    labelled(
        ValueParity(
            source=("docs/pii-types.md", r"^Total:\s*(\d+)\s*types"),
            targets=(
                ("README.md", r"([0-9]+) PII types"),
                ("README.zh.md", r"([0-9]+) 类 PII"),
                ("demo/js/strings.js", r"([0-9]+) 类隐私信息"),
            ),
        ),
        "pii-count-parity",
    ),
    # Tree debris / test hygiene.
    BddTestConventions(
        prefix="test_",
        require_when=False,
        blank_blocks=0,
        grouped_over=(10, 2),
        forbid_comment_labels=("given", "when", "then", "arrange", "act", "assert"),
    ),
    NoConflictMarkers(),
    NoVacuousAssert(),
    NoHashNamedTest(),
    NoExternalFontCdn(),
    NoReassuranceWords(),
    # Record prose: code spans/literals are examples, not author voice; the two
    # excluded files are the pronoun design spec and the historical changelog.
    NoFirstPerson(
        strip_code=True,
        exclude_paths=("CHANGELOG.md", "docs/design-self-reference.md"),
    ),
    DocCliExamplesValid(parser=_argus_parser, prog="argus-redact", inline=False),
    TodoHasIssueRef(exclude_paths=("docs/known-issues.md",)),
    NoInternalRefs(
        needles=("inter" + "nal/",),
        exclude_paths=("tests/benchmark/results/**",),
    ),
    # Architecture/benchmark modules are direct-run scripts and test helpers;
    # the remaining test tree uses tests/repo_root.py.
    RepoRootSSot(exclude_paths=("tests/architecture/**", "tests/benchmark/**")),
    # Structural gates (package import, manifest purity, module size budgets).
    NoCircularImport("argus_redact"),
    ManifestPurity(),
    PluginRegistry(configured=True),
    # Validate path/file inclusion scopes too (paths= selectors), not only exclusions.
    ExemptionLiveness(check_scopes=True),
    ExemptionGrowth(anchor=_EXEMPTION_BASELINE),
    GateIntegrity(anchor=_EXEMPTION_BASELINE),
    LocCap(
        max_lines=1000,
        budgets={
            "src/argus_redact/glue/redact.py": 1385,
            "src/argus_redact/specs/zh.py": 1014,
        },
    ),
    # Invariant suites fail out loud; optional/model/e2e suites may skip.
    # Structured allows cover only optional-extra importorskip and POSIX/platform
    # skipif guards; co-located invariant tests stay inside the skip gate.
    NoSkippedTests(
        paths=(
            "tests/core/**",
            "tests/specs/**",
            "tests/structured/**",
            "tests/security/**",
            "tests/cli/**",
            "tests/docs/**",
            "tests/test_*.py",
        ),
        allow=(
            ("importorskip", "mcp"),
            ("importorskip", "starlette"),
            ("skipif_reason", r"^POSIX"),
            ("skipif_reason", r"^starlette"),
        ),
    ),
    # Confined imports / call bans (replaces tests/architecture/test_layer_purity.py).
    labelled(
        ConfinedImport(
            names=("requests",),
            allow_paths=("src/argus_redact/impure/**", "tests/**", "scripts/**"),
        ),
        "requests-confinement",
    ),
    labelled(
        ConfinedImport(
            names=(
                "argus_redact.glue",
                "argus_redact.impure",
                "argus_redact.integrations",
                "argus_redact._safe_io",
                "pathlib",
                "io",
                "tempfile",
                "shutil",
                "glob",
                "httpx",
                "requests",
                "urllib.request",
                "urllib3",
                "http.client",
                "socket",
                "subprocess",
                "ollama",
                "anthropic",
                "openai",
            ),
            attrs=(
                "builtins.open",
                "os.stat",
                "os.lstat",
                "os.getcwd",
                "os.listdir",
                "os.scandir",
                "os.walk",
                "os.remove",
                "os.unlink",
                "os.mkdir",
                "os.makedirs",
                "os.rmdir",
                "os.rename",
                "os.replace",
                "os.symlink",
                "os.link",
                "os.readlink",
                "os.chmod",
                "os.chown",
                "os.getenv",
                "os.putenv",
                "os.system",
                "os.popen",
                "os.path.realpath",
                "os.path.abspath",
                "os.path.exists",
                "os.path.isfile",
                "os.path.isdir",
                "os.path.getsize",
                "os.path.getmtime",
                "os.environ",
            ),
            paths=("src/argus_redact/pure/**",),
            match="reference",
        ),
        "pure-layer-confinement",
    ),
]
