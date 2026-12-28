# Contributing to argus-redact

Thank you for your interest! argus-redact is an open-source PII encryption tool, and contributions of all kinds are welcome.

Please read the [Code of Conduct](CODE_OF_CONDUCT.md). For security issues, see [SECURITY.md](SECURITY.md) — **do not open public issues for vulnerabilities**.

## Scope

argus-redact is a PII detection and pseudonymization **library**. It does not include:

- HTTP routing, proxy middleware, or API gateway features
- Admin UIs, audit logs, or compliance evidence chains
- LLM upstream adapters (OpenAI / Anthropic / Ollama / etc.) beyond the basic integration examples in `src/argus_redact/integrations/`
- License or subscription management

Wrap argus-redact in your own service, or use a downstream product built on top of it. PRs outside this scope will be redirected.

## Quick Start

**Users:** Pre-built wheels available — just `pip install argus-redact`. No Rust needed.

**Developers:** Need Rust toolchain to build from source:

```bash
git clone https://github.com/wan9yu/argus-redact.git
cd argus-redact

# Install Rust toolchain (required for development)
brew install rust        # macOS
# or: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Install in development mode (maturin builds Rust automatically)
pip install maturin
pip install -e ".[dev]"

# Run tests (PYTHONPATH=src so CLI subprocess tests import the in-tree package)
PYTHONPATH=src pytest -m "not ner and not semantic and not slow" -p no:recording

# Pure-Rust core unit tests:
cargo test -p argus-redact-core
```

### Workspace layout & build notes

argus-redact is a Cargo workspace with three crates:

- `crates/argus-redact-core/` — pure Rust algorithms (no PyO3). Published to crates.io.
- `crates/argus-redact-py/` — the PyO3 binding (`_core` extension → the wheel).
  `publish = false`.
- `crates/argus-redact-wasm/` — the browser wasm build (`demo/`). `publish = false`.

The three crates share one version (lockstep) declared in the workspace
`Cargo.toml`. `maturin develop` (with the `python-source = "src"` layout) rebuilds
`src/argus_redact/_core.*.so` in place.

> **Do NOT** run `cargo build --workspace` / `cargo test --workspace` — on macOS
> they fail with unresolved libpython symbols (the binding needs the link env
> `maturin develop` provides). Use `cargo test -p argus-redact-core` for pure
> tests; `pytest` for everything else.

> Both `cargo` and `maturin develop` use the workspace-root `target/`. Don't pass
> `--target-dir` — it splits the build cache.

## Good First Issues

### Add a Language Pack (easiest)

Layer-1 pattern data is Rust-side SSOT since v0.7.1: one RON file per pack,
compiled into `_core`. `lang/<code>/patterns.py` is only a `core_patterns(code)`
reader. The reference packs to copy are `de`, `uk`, `in`, `br` (`data/br.ron` is
the smallest). Full guide: [docs/language-packs.md](docs/language-packs.md#creating-a-language-pack).

1. Add `crates/argus-redact-core/data/<code>.ron` (`PatternData` entries — see
   `data/br.ron`) and register it in the `lang_ron!` table in
   `crates/argus-redact-core/src/data.rs`. A checksummed pattern names a validator
   in `crates/argus-redact-core/src/validators.rs` (built-in validators are
   Rust-only since v0.7.7).
2. Add `src/argus_redact/lang/<code>/__init__.py` (`LANG_CODE`, `LANG_NAME`) and
   `patterns.py` with `PATTERNS = core_patterns("<code>")` (optional
   `ner_adapter.py` / `hints.py`).
3. Register in `src/argus_redact/glue/redact.py`: `_LANG_PATTERNS`,
   `_LANG_DISPLAY_NAMES`, and `_LANG_NER_ADAPTERS` if you ship an adapter; add the
   optional-dependencies extra in `pyproject.toml`.
4. Register `PIITypeDef`s in `src/argus_redact/specs/<code>.py` (or `intl.py`) and
   run `make catalog` + `make compliance-mappings`.
5. Add `tests/fixtures/<code>_patterns.json` and
   `tests/detection/lang/test_<code>.py`; rebuild with `maturin develop` and run
   the parity guards: `tests/architecture/test_lang_claims_parity.py`,
   `tests/core/test_default_strategy_lang_parity.py`,
   `tests/specs/test_typeinfo_drift_guard.py`.

### Add Test Scenarios

Add realistic test cases to `tests/fixtures/realistic_scenarios.json`. Each case needs:
- Synthetic (fake) PII — never use real data
- Clear description
- Expected PII values

### Add a Benchmark Dataset

Evaluation uses public PII datasets via the `tests/benchmark/` framework. Adding a new dataset:

1. Create `tests/benchmark/adapters/your_dataset.py`
2. Implement `DatasetAdapter.load()` → normalize to `Sample(text, lang, entities)`
3. Add `@register` decorator, import in `adapters/__init__.py`
4. Run: `python -m tests.benchmark your_dataset --limit 100`

See [Benchmarks](tests/benchmark/README.md) for details and existing adapters.

### Add a Framework Integration

Existing integrations: LangChain, LlamaIndex, FastAPI, Presidio, MCP. Missing:
- CrewAI tool
- Haystack pipeline

Workflow platforms such as Dify and FastGPT need no in-repo adapter: point them at
the MCP server or the HTTP API — see
[Workflow platforms](docs/integration-frameworks.md#workflow-platforms-dify-fastgpt).

## Development Workflow

1. **Tests first** — write failing tests, then implement
2. **BDD naming** — `test_should_xxx_when_xxx`
3. **Run `./build.sh`** before committing — it formats, lints, tests, builds, and runs the ratchet gates from `ratch_checks.py` (`python -m ratch check --compact`). Use `--only <check-id|label>` to rerun one gate, `--format json` for a schema-v1 report, and `python -m ratch diff old.json new.json` to compare two reports. Adding a new path exclusion or regex allow to the manifest needs a `Ratch-Exemption-Growth: <check_id> <kind> <value>` commit trailer (one per entry); changing rule configuration to be looser needs a `Ratch-Gate-Change: {...}` JSON trailer (GateIntegrity). CI also replays the base branch's `gate-integrity` + `exemption-growth` rules against the current tree via `--rules-from`.
4. **Small commits** — one logical change per commit

## Releasing

Pushing a version tag triggers GitHub Actions to publish everywhere automatically.

### Steps

```bash
# 1. Bump the version in pyproject.toml only, then propagate it:
#    make sync-docs-version rewrites __init__.py, Cargo.toml (workspace version),
#    the pyo3 crate pin, README.md, README.zh.md, docs/cli-reference.md and demo strings.
#    Add the top CHANGELOG entry yourself.
make sync-docs-version
make changelog-version-check

# 2. Commit
git commit -am "release: v0.x.x — summary"

# 3. Tag and push (or: make release)
make release
```

`make release` reads the version from `pyproject.toml`, creates a git tag, and pushes. GitHub Actions (`.github/workflows/release.yml`) then:

1. Runs preflight (tag == pyproject == CHANGELOG top) + the full test suite
2. Builds wheels (Python 3.12/3.13 × 7 platforms) and the sdist
3. Publishes to **PyPI** (trusted publishing)
4. Creates a **GitHub Release** with auto-generated notes
5. Publishes `argus-redact-core` to **crates.io**
6. Deploys the **HF Space** (`demo/` folder)

### One-time setup (already done)

- **PyPI:** Trusted publisher configured at pypi.org → project settings → publishing
- **HF Token:** `HF_TOKEN` secret in GitHub repo settings → Secrets → Actions

## Code Structure

```
crates/argus-redact-core/src/   # pure Rust core — hot-path algorithms, no PyO3
├── lib.rs              # crate root + re-exports
├── types.rs            # PatternMatch struct
├── patterns.rs         # match_patterns() + PatternConfig — regex engine
├── merger.rs           # merge_entities()
├── restore.rs          # restore()
└── pseudonym.rs        # PseudonymGenerator<R: RandomSource>

crates/argus-redact-py/src/     # PyO3 binding — thin wrappers, the _core module
├── lib.rs              # #[pymodule] _core registration
├── types.rs            # PyPatternMatch (wraps core PatternMatch)
├── patterns.rs         # PyDict -> PatternConfig + match_patterns
├── merger.rs restore.rs
└── pseudonym.rs        # PyRandomSource (Python random.Random) + PyPseudonymGenerator

src/argus_redact/
├── pure/           # Python wrappers (delegate to Rust, fallback to Python)
│   ├── patterns.py     # match_patterns()
│   ├── replacer.py     # replace() — stays in Python (config dispatch)
│   ├── restore.py      # restore()
│   ├── merger.py        # merge_entities()
│   └── pseudonym.py     # PseudonymGenerator
├── impure/         # I/O, models
│   ├── ner.py           # NERAdapter + detect_ner()
│   ├── semantic.py      # SemanticAdapter + detect_semantic()
│   └── ollama_adapter.py
├── glue/           # Composes pure + impure
│   └── redact.py        # redact() public API
├── lang/           # Language packs
│   ├── zh/ en/ ja/ ko/ de/ uk/ in_/ br/
│   └── shared/
├── specs/          # PII type registry (single source of truth)
│   ├── registry.py     # PIITypeDef + global registry
│   ├── zh.py           # Chinese PII type definitions
│   └── _gen_ron.py     # generates the Rust data/*.ron tables from specs
├── integrations/   # Framework adapters
└── cli/            # CLI commands
```

## Test Data

All test data in `tests/fixtures/*.json` is **synthetic**. Never commit real PII.

Test data format:
```json
{
  "id": "descriptive_snake_case",
  "input": "synthetic text with PII",
  "should_match": true,
  "type": "phone",
  "expected_text": "13812345678",
  "description": "what this tests"
}
```

## Maintenance & Governance

argus-redact is currently maintained by a single author. The project is past its
"hobby" phase (v0.6.x with downstream production users, mutation testing that
runs on the core crate within a CI time budget, perf-budget CI gate,
multi-platform release pipeline) but the bus factor is **1**.
Contributions that lower it are explicitly welcomed:

- **Co-reviewers for the Rust core** (`crates/argus-redact-core/`) — most needed;
  PyO3 + fancy-regex expertise is rare in the current contributor pool.
- **Sub-area owners** — language packs, integrations, and benchmark adapters can
  be owned end-to-end. Open an issue tagged `governance` describing the area you
  want; maintainers can add you to `CODEOWNERS` for that path.
- **Release shadow** — the release pipeline is documented above; a second person
  who has run it once gives the project a real bus factor of 2.

This is not a CLA. By contributing under the existing Apache 2.0 license you keep
your copyright; the only ask is that you stay reachable for follow-ups on the
code you contributed.

## Questions?

Open an issue at https://github.com/wan9yu/argus-redact/issues

## License

By contributing, you agree that your code will be licensed under Apache License 2.0, the same as the rest of the project. No separate CLA is required.
