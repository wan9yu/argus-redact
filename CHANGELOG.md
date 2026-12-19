# Changelog

All notable changes to argus-redact. Maintained from v0.6.6 forward. Prior releases documented in git history and `docs/known-issues.md` "Recently Fixed".

## v0.8.24 — ALL_PROXY loopback fix, scan-limiter ordering, and PRvL provider config

A patch release. No breaking public API changes; `requires-python` remains
`>=3.12` with the same Python 3.12 / 3.13 wheel matrix as v0.8.23.

### Fixed

- **Ollama loopback egress guard could be bypassed by an ambient `ALL_PROXY`.**
  `requests` merges environment proxies before dropping `None` entries, so
  `{"http": None, "https": None}` still routed through `ALL_PROXY`. The Ollama
  request now sets explicit empty `http` / `https` / `all` proxies; a
  regression test asserts the merged proxy selection is empty on loopback.
- **HTTP server checked the scan limiter after admission bookkeeping.**
  When Starlette/anyio was unavailable, `_run_scan` could increment admission
  state and then raise `_ServerNotReady`, leaking an admission slot. The
  limiter-availability check now runs before any admission or token
  bookkeeping.
- **PRvL reversibility metric failed closed after the v0.8.0 guard default.**
  The benchmark called `restore()` without `guard=False`, so every output
  scored reversibility 0.0. The benchmark now passes `guard=False` for the
  operator-held key (and `test_performance.py` timing does the same), with a
  regression test; the supplementary run is rescored from the corrected path.
- **PRvL API-error rows were scored as 0-leak valid rows.** A failed model call
  wrote `privacy={leaked: [], total: N}` and `reversibility=0.0`, contaminating
  aggregate denominators. Error rows now carry `error` with `privacy` /
  `reversibility` / `utility` = `null`, are excluded from every denominator,
  and are reported via per-group `errors` plus top-level `api_errors`; the CLI
  exits 1 on API errors unless `--allow-api-errors`. Empty exception messages
  fall back to the exception class name instead of crashing aggregation, and
  provider error bodies redact the API key. The 0.7.16 snapshot aggregate was
  recomputed with its 3 SSL-EOF rows excluded (`api_errors: 3`), and affected
  cells are marked `0/40*`, `0/41*`, `0/41*` in `docs/prvl-standard.md`.
- **Legacy `test_prvl_multi_llm` treated non-200 Poe responses as model output.**
  Query errors now raise instead of returning `[ERROR nnn]`; the key helper
  reads only the `POE_API_KEY` environment variable (no dotfile scraping).
- **Restore typing contract:** `anchor` is typed as `Anchor | None` across
  public restore / guarded restore and integration call sites, the internal
  `detailed=True` return shape is validated, and CI now runs a `pyright src/`
  gate plus a pinned Rust lint job.

### Changed

- **PRvL runner is configurable across providers and models**
  (`tests/benchmark/llm_providers.py`). Built-in presets: `openrouter`, `poe`,
  and `opencode-go` (zero-cost models in the provider catalog on 2026-12-19);
  any OpenAI-compatible endpoint via `--base-url` / `--api-key-env` /
  `--api-style`, CLI > JSON config > env > preset precedence, per-run
  `x-opencode-session` UUID for opencode-go, and both `openai-chat` and
  `openai-responses` API styles. `--list-providers` and `--dry-run` show the
  resolved setup without requests; keys come only from env or explicit
  arguments and never enter snapshots. `reid_eval`'s legacy provider table and
  20-token client are unchanged.
- **PRvL supplementary free-model run (2026-12-19):** `docs/benchmark-report.md`
  §6a and `tests/benchmark/results/prvl_multi_0.8.23_opencode-go-free_2026-12-19.json`
  (216 rows, 3 zero-cost opencode-go models, 0 API errors, no LLM judge, not
  frontier-comparable). `README.md`, `README.zh.md`, `docs/prvl-standard.md`,
  and `docs/sensitive-info.md` scope their "no leak" claims around the excluded
  API-error rows, and the U-pragmatic judge attribution is clarified as GPT-5
  (the Poe default judge; the snapshot records only `judge: true`).
- **Test-suite cleanup:** removed duplicated CLI, streaming, server, custom-
  faker, and L1 cases while retaining or strengthening their coverage (shared
  `tests/helpers.py`, added `zh_keep` / `id_number` parity, deterministic
  assertions instead of vacuous skips); no new skips or xfails.
- **Dependencies and CI:** refreshed 8 Rust crates, 3 Python constraints, and
  Playwright; added a manual NER model workflow, single-sourced ruff pin with
  yamllint, serialized `deploy-demo` per ref, hardened workflow checkouts and
  secret passing, and applied the actions bump (#43).
- **Docs:** corrected stale reference material against the shipped code and
  pointed Dify / FastGPT at the MCP and HTTP integrations.

## v0.8.23 — require Python 3.12+

A patch-numbered release that is **breaking for Python 3.10 / 3.11**: no detection
behaviour changes (`mode="fast"` redaction of plain text is byte-for-byte identical to
v0.8.22), but the supported-interpreter floor moved.

### Breaking changes

- **`requires-python` is now `>=3.12`** (was `>=3.10`). Python 3.10 and 3.11 are no longer
  supported: no cp310/cp311 wheels are published, and no 3.10/3.11 test leg runs. Release
  0.8.22 and earlier stay installable and keep receiving security fixes, so 3.10/3.11
  users are not stranded.

**Migration:** on Python 3.10 or 3.11, pip keeps resolving the last compatible release
(0.8.22). Pin it explicitly if you need a reproducible install there:
`pip install "argus-redact<0.8.23"`. Everything else — the public API, the default
strategies, the `fast` / `ner` / `auto` modes — is unchanged.

### Changed

- Pre-built wheels now cover Python 3.12 / 3.13 (7 platform legs, 14 wheels, down from 28).
- macOS wheels are built on the `macos-15` runner (GitHub retired the `macos-14` image on
  2026-11-02; jobs on it fail before any step runs). Same 7 platform legs.
- `ruff` targets `py312`; the `tomllib` availability guard in the declared-dependency drift
  test is gone (stdlib from 3.11).

### Fixed

- **`redact()` now has overloads and a return annotation.** Its four return shapes
  (2-tuple, 3-tuple for `detailed`, 3-tuple for `with_types`, `RedactReport` for `report`)
  were previously invisible to type checkers, so every `text, key = redact(...)` was an
  error and completion was blind. The parameter list — the frozen Layer-1 contract — is
  unchanged. A dynamic `bool` flag falls back to the union overload, and the package now
  ships a `py.typed` marker so type checkers read the inline annotations from the wheel.
- **A config or key file that does not hold a mapping now fails at load, not later.**
  A JSON/YAML config or key file containing a list or scalar, or an unparseable
  config/key file, raised an opaque `AttributeError`/`JSONDecodeError`/pyo3 `TypeError`
  deep in the pipeline. It now raises `ValueError` naming the file
  (`Config file must contain a mapping …`, `Key file must contain a mapping …`,
  `Config file is not valid JSON: …`, `Key file is not valid JSON: …`).
- `_core` is declared as what it is — an untyped compiled extension (`Any`) — instead of
  being an unresolved import symbol at every consumer.

### Docs

- `docs/api-reference.md` "Rule for tests": the example claimed fast mode left `张三` alone
  and masked the phone as `[手机号已脱敏]`. Both were stale — the name is redacted when an
  evidence cue sits next to it (here the possessive `的手机号`), and the default phone
  strategy is `mask` (`138****5678`). The block is now a CI-pinned example.

## v0.8.22 — raise the JWT ceiling when the token exceeds the carry window

Reported by Ninad Phalak (ninadphalak@gmail.com).

8192 is added when the JWT itself is longer than the carry window even if the
charset run is longer. A short completed token does not raise the ceiling.
Past the raised ceiling the stream can still emit an unredacted head.

### Fixed

- **A closed JWT longer than the carry window raises the ceiling even when the charset run continues past the token.** The forward run is measured from `eyJ`. A later `eyJ` inside that run is not another candidate. A short completed token does not raise the ceiling. Past the raised ceiling an unredacted head can still be emitted. Reported by Ninad Phalak (ninadphalak@gmail.com).

## v0.8.21 — hold a charset-glued JWT opener from eyJ

Reported by Ninad Phalak (ninadphalak@gmail.com).

v0.8.20 did not hold a charset-glued `eyJ`. v0.8.21 holds an unclosed
charset-glued opener from that `eyJ`. 8192 is added when the JWT itself is
longer than the carry window even if the charset run is longer. Past the
raised ceiling the stream can still emit an unredacted head. The published
v0.8.20 bullet is unchanged; its correction is under that heading.

**Correction:** 8192 is added when the JWT itself is longer than the carry
window even if the charset run is longer.

### Fixed

- **An unclosed charset-glued JWT opener is held from that `eyJ`.** The forward run must reach end of buffer and must not be a full `shared.ron` match plus `validate_jwt`. Preceding letters are not held. 8192 is added when the JWT itself is longer than the carry window even if the charset run is longer. A short completed token does not raise the ceiling. Past the raised ceiling an unredacted head can still be emitted.

## v0.8.20 — streaming JWT hold inside the raised ceiling

Reported by Ninad Phalak (ninadphalak@gmail.com).

A streaming-only fix. Batch `redact()` already replaced a complete JWT; a
boundary-less `StreamingRedactor` could forward that token when it arrived in
small chunks after an unpunctuated prefix. The force-flush ceiling now rises
while a JWT opener is in flight. A drain snaps back to that opener only when a
safe cut before it is still possible. Past the raised ceiling the stream can
still emit an unredacted head; the cap is on the buffer, not the token. A
charset-glued `text.eyJ` is not held.

**Correction:** v0.8.20 did not hold a charset-glued `eyJ`. The original bullet
below describes that published release, not the later contract.

### Fixed

- **A boundary-less stream no longer forwards a complete JWT that batch `redact()` replaces, while the buffer stays inside the raised ceiling.** An in-flight JWT opener raises the force-flush ceiling. A drain snaps back to that opener only when a safe cut before it is still possible. Past the raised ceiling the stream can still emit an unredacted head; the cap is on the buffer, not the token. A charset-glued `text.eyJ` is not held. Reported by Ninad Phalak (ninadphalak@gmail.com).

## v0.8.19 — detection-correctness hardening (obfuscated-number leaks and a region DoS)

A detection-correctness release. It closes a family of default-path leaks where a
phone or ID number written with non-ASCII or decorated digits, Unicode dashes, or
spliced invisible marks survived redaction, and one remotely-reachable
memory-exhaustion DoS. Output is byte-for-byte identical on every input already
handled correctly (the per-input detection golden and the normalize parity
fixture change zero existing entries); the change is that previously-missed,
obfuscated PII is now detected.

### Fixed

- **A Chinese region/address scan could exhaust memory over HTTP.** `detect_regions_zh`
  emitted every nested prefix of a degenerate repeated-region run, each materializing
  full span text — Θ(k²) memory that a ~150–300 KB request (well under the input caps)
  could turn into gigabytes. It now emits only the longest span per shared start,
  byte-identical output at linear memory.
- **Numbers written with non-ASCII, decorated, or CJK digits are now detected.** A
  phone/ID hidden with an Arabic-Indic or Devanagari digit at a run boundary, a
  parenthesised/full-stop digit (`⑴`, `⒈`, `🄀`), a long CJK-zero tail, the ideographic
  zero `〇` (`一三八〇〇一三八〇〇〇` = 13800138000), or more exotic digits than the fan-out
  cap previously slipped through with `residual_personal_data=False`. The fan-out
  recall path and the Chinese-digit fold now recover them.
- **Phones/IDs split by a Unicode dash are now detected.** A number written with a
  Word/PDF en- or em-dash, an Armenian hyphen, a math minus, or a super/subscript
  minus (`138–0013–8000`, `138⁻0013⁻8000`) is folded to an ASCII hyphen for detection
  (a legitimate `100–200%` range is preserved — the fold is detection-side only).
- **A digit run split by an invisible or combining mark is now rejoined.** A format
  character outside Default_Ignorable (Arabic number signs, interlinear annotation),
  a `ccc=0` combining mark (e.g. Thai U+0E31), or an enclosing mark spliced between
  digits no longer breaks a phone/ID run.
- **The `ver`/`v.` false-positive prefix no longer suppresses real numbers.** The
  Latin false-positive-prefix guard now requires a word boundary, so `driver`,
  `server`, and `however` before a phone number stop suppressing it while
  `version`/`serial #`/`order #` still do.

### Internal

- A per-input detection golden (`tests/fixtures/detection_golden.json`) freezes the
  redacted text and key for every fixture input, catching individual detection drift
  the aggregate-with-tolerance baseline hides.
- Documentation truth pass: scoped an over-broad "now linear" CHANGELOG claim, an
  in-document-code reservation caveat, the instruction-intent person-threshold
  behaviour, a restore-boundary limitation, and the reference-implementation license
  (Apache-2.0).

## v0.8.18 — dependency currency, dead-code removal, and build/test hygiene

An internal-hardening release with no change to redaction output. The RustCrypto
stack and other dependencies are brought current (byte-for-byte identical
output), confirmed-dead code is removed, the pure layer is made truly
filesystem-free, and the Dockerfiles are repaired for the Rust/maturin build.

### Changed

- **Dependencies brought current, output unchanged.** sha2 0.11 / sha3 0.11 /
  hmac 0.13 (the digest-0.11 family), ron 0.12, base64 0.23, and fancy-regex
  0.19. SHA-256 / HMAC-SHA256 / SHAKE-256 are unchanged algorithms, so every
  pseudonym and realistic fake is byte-for-byte identical to v0.8.17 (verified by
  a fixed-salt golden). sha3 is held at 0.11 rather than 0.12 because 0.12 moves
  the SHAKE types to a separate pre-1.0 crate the pseudonym KDF should not depend
  on.
- **Dead code removed from the crates.io surface.** The unused
  `ReplaceSession::into_key` method is removed from `argus-redact-core`, and two
  unused Python-facing bindings (the `restore_grammar_en` wrapper and the
  `PRESET_MARKER_CHARS` constant) are dropped; their live in-core counterparts
  remain.

### Fixed

- **The pure layer no longer performs filesystem syscalls.** Warning attribution
  in `pure/` resolved paths with `os.path.realpath` (an `lstat` at import and on
  the restore-warning path); it now uses syscall-free string operations, so the
  deterministic in-memory layer touches no filesystem. A strengthened
  layer-purity gate enforces this going forward.
- **The Dockerfiles build again.** Both predated the Rust migration and could no
  longer build; they are rewritten as two-stage maturin builds — a Rust build
  stage that produces the wheel, then a Rust-free runtime image that installs it.

### Internal

- The test suite adopts a BDD naming convention
  (`subject_should_outcome_when_scenario`), locked by an invariant so it cannot
  rot; the `docs/known-issues.md` "Recently Fixed" log is deduplicated against
  this CHANGELOG; and stale roadmap markers were retired.

## v0.8.17 — availability hardening and stricter input validation

A hardening release with no change to redaction output on well-formed input. Two
detection paths that adversarial input could drive super-linear are now linear, a
per-cell code scan that could be driven quadratic is now capped, and an
in-document code collision that risked a wrong-identity restore is closed — all
byte-for-byte identical to v0.8.16 on every input. Separately, malformed requests
now fail loudly (a 4xx or a `ValueError`) instead of being silently accepted. No
API change.

### Fixed

- **In-document code scan no longer scales quadratically.** A cell that carried a
  long code-shaped token (`<PREFIX>-` followed by a long digit run) made the
  reserved-code scan allocate memory quadratic in the run length — a per-cell CPU
  and memory cost reachable through any `redact()` call, including over HTTP. The
  scan now reserves only the prefix widths a minted code can actually take (a code
  number is a `u32`, so at most ten digits), which is byte-identical on every
  input and linear in the length of the cell.

- **Person-proximity scoring is now linear; Chinese address absorption's probe
  count is bounded.** Two Layer-1 paths that were super-linear on entity-dense
  adversarial input — the person-evidence proximity scan and the Chinese
  multi-level address absorption walk — had their comparison/probe counts made
  linear. Output is byte-for-byte identical to before; deterministic
  operation-count tests guard against regression. (The address walk still
  materialized full span text per emitted match, an O(k²) memory cost that a later
  release closes — see v0.8.19.)

- **A code already present in the input is never re-minted.** If a document
  literally contained a token shaped like the codes argus mints (for example a
  stray `P-83811`), a freshly minted pseudonym or removal code could collide with
  it, and a later restore could rewrite the wrong occurrence. Such in-document
  codes are now reserved before minting within a single `redact()` scan, so a
  fresh code never reuses one. (Structured `redact_json`/`redact_csv` walks reserve
  per leaf; cross-leaf reservation is tracked separately — see `docs/known-issues.md`.)

- **CSV field-size limit is set atomically.** `redact_csv` raised a process-global
  CSV field-size limit around each parse and restored it afterwards; concurrent
  calls could race on that global. The raise and restore are now serialized.

### Changed

- **Malformed requests are rejected instead of silently ignored.** `redact_json`
  and `redact_csv` now reject empty or structurally-empty path selectors; a
  pre-detected span with an out-of-range or inverted offset is rejected; an
  unrecognized `mode` is rejected; excessively nested request bodies are bounded;
  and a `RecursionError` from pathological nesting is reported as a client error
  (4xx) rather than a server error. Unknown per-type configuration settings keys
  and restore alias collisions now emit a warning instead of being dropped
  silently.

### Internal

- The compiled extension now carries a version and source-hash build-provenance
  stamp; the performance budget is re-checked at the release tag; optional-
  dependency and workflow pins were tightened; and a reachability check reports
  tests that are collected but execute on no CI leg (report-only for now, tracked
  in `docs/known-issues.md`).

## v0.8.16 — zh organization / school false-positive fix

A precision fix for Chinese Layer 1 detection: ordinary business / education prose that
carries a legal, industry, or education suffix (公司/集团/有限公司/银行/医院/大学/小学…) is no
longer mis-detected as an organization or school. Fail-safe change — the prior behaviour
over-redacted (never leaked) and round-trip was always correct. No API change, and the
detection regex is unchanged, so detection cost is unchanged.

### Fixed

- **zh `organization` / `school` no longer fire on suffix-only or generic-name prose.** The
  Layer 1 validator now rejects a candidate whose name — after stripping leading noise and the
  longest legal/education suffix — is empty or entirely generic (function words, quantifiers,
  legal-form scaffolding). So bare `有限公司`, `改成公司`, `一家公司`, `成立集团`, `上市公司`,
  `我们公司`, and `这所大学` are no longer redacted, while real names (`腾讯科技有限公司`,
  `北京协和医院`, `北京大学`, `腾讯分公司`) still are. Reported by the Argus Gateway
  integration team. Applies in every mode that runs Layer 1 (`fast` / `ner` / `auto`).

### Known limitations (documented in docs/known-issues.md)

- The detector is suffix-based, so three boundary residuals remain — all over- or
  under-redaction, never a leak: (1) a content word directly before the suffix can still
  over-match (`开办公司`, `附近的小学`); (2) a real org preceded by a leading verb / preposition
  is captured with that prefix in the span (`张三在华为技术有限公司`); (3) an obscure
  particle-initial two-character brand whose whole name reduces to a single generic char is now
  missed (`有家集团`). Use `mode="ner"` for model-refined boundaries where a model is available.

## v0.8.15 — dependency security bump and documentation accuracy

A maintenance release: a pyo3 security-advisory upgrade, documentation corrections from an
external audit, and dead-code/snapshot pruning. No library behaviour change — redaction,
restore, and detection output are unchanged; the only dependency change is pyo3.

### Security

- **Upgraded pyo3 0.28 → 0.29** to clear RUSTSEC-2026-0176 (out-of-bounds read in
  `nth`/`nth_back` for `PyList`/`PyTuple` iterators) and RUSTSEC-2026-0177 (missing `Sync`
  bound on `PyCFunction::new_closure`). Neither vulnerable API is called directly by
  argus-redact; the upgrade closes the transitive exposure. No source change was needed.

### Documentation

- Corrected stale redaction examples: the API-reference phone example (phones **mask** by
  default — `138****5678` — not a `[手机号已脱敏]` label; pseudonym codes are 5-digit
  `P-NNNNN`) and the README's default-output description (which conflated the default with
  the `pseudonym-llm` audit form). The README no-salt example and the English
  unified-prefix block are now deterministic and self-contained (salt-pinned, matching
  README.zh).
- Documented the `assess` and `setup` CLI commands (both shipped; previously undocumented).
- Stamped the accuracy table and PRvL North Star as measured at v0.7.16.
- Recorded, as a known Design Constraint, the super-linear CPU cost of person-name scanning
  on adversarial name-dense input — bounded by the 1 MiB input cap (seconds, no hang or
  leak), with the HTTP server's admission control as the mitigation for untrusted traffic;
  a byte-identical sub-quadratic rewrite is tracked for a follow-up.

### Internal

- Removed the dead `mask_phone_regional` Rust mirror (no production caller; masking runs
  through the Python path) and an unreferenced `run_mutmut.py` shim.
- Pruned 8 superseded benchmark-result snapshots referenced by no test or doc (the
  test-loaded and doc-cited provenance snapshots are kept).

## v0.8.14 — fail-closed structured redaction and streaming-restore parity

A follow-up release closing the low-severity findings from the post-v0.8.13 whole-branch review, plus the
Performance Budget gate de-flake that landed on `main` after the v0.8.13 tag. No Layer-1 API changed; one
additive, opt-in structured-API keyword.

### Behaviour changes

- **`redact_json` gains an opt-in fail-closed `on_unscannable="warn"|"raise"`** (default `"warn"`, so existing
  behaviour is unchanged). A leaf whose type cannot be coerced to text for detection (a non-utf-8 byte string,
  an arbitrary object) is forwarded verbatim with a `SecurityWarning` under `"warn"`; under `"raise"` it
  raises `TypeError` naming the leaf's PII-free path + type before any document or key is returned, so a
  security-conscious pipeline can fail closed. Mirrors `redact_body(on_missing_field=…)`. Additive and
  keyword-only (minor-compatible per the structured stability contract).

### Fixed

- **The Rust core `StreamingRestorer`'s `None` strategy now holds back a restorable straddling a chunk
  boundary** instead of restoring each bare chunk, matching the Python `"none"` strategy and the batch restore
  (a pseudonym fed as `P` then `-1` now reassembles and restores rather than emitting unrestored halves). Both
  feed branches share one hold-back helper. Core-only face — not exposed through the wasm / PyO3 bindings; the
  hold-back is the restorable-prefix subset of the Python `_hold_back`.

### Internal / tests

- **The Performance Budget gate is de-flaked** — `min` over 21 runs (was 7), import time over 11 (was a median
  of 5), and the regression threshold widened to ±25% to match the shared CI-runner noise floor (it failed the
  v0.8.13 tag on runner noise — a different metric each run). It still catches the O(n²)/GIL-cliff regressions
  it exists for. See `docs/perf-history.md`.
- **Documentation consistency**: the structured API reference now describes scalar-leaf scanning (strings,
  numbers, `Decimal`, `UUID`, utf-8 bytes) rather than "string values", and the streaming emit-scan comment
  and the GIL-release test's sensitivity tradeoff are scoped honestly.
- Small refactors: the import-time measurement folds into the shared `_measure_min`, and a shared
  `_unscannable_detail` formatter backs both the `redact_json` warning and its new `raise`.

## v0.8.13 — availability hardening and detection-entry correctness

A security-hardening release closing the critical and high findings of the post-v0.8.12 whole-codebase
audit. The headline is three remotely-reachable denial-of-service paths — substitution, Layer-1 near-miss
hint suppression, and Chinese region parent-prefix absorption — each of which turned an attacker-chosen input
under the 1 MiB cap into seconds-to-minutes of uninterruptible CPU. All three are now linear or
sub-quadratic, and the substitution pass releases the GIL on its pure-Rust path, so a large `/redact` no
longer freezes the server event loop (its deadline, disconnect watcher, and shutdown keep running). Alongside
the availability work: several fail-open and identity-splice faces are closed, detection-entry normalization
is tightened, and the streaming restore face now restores pseudonyms that straddle a chunk boundary.

No public API changed — the `redact` / `restore` signatures are frozen and every new parameter lives on an
internal seam or an opt-in keyword. The three performance rewrites are verified byte-identical to the previous
output by in-crate differential oracles (the prior algorithm kept as a test-only reference and fuzzed against
the new one), so redaction and restore output is unchanged.

### Behaviour changes

- **The `remove` audit placeholder format is now bracketed.** The internal audit pass emits `[TYPE-NNNNN]`
  (e.g. `[EMAIL-00001]`) rather than a bare token. Pseudonym derivation and the KDF are unchanged; this
  affects only the human-readable audit view.
- **Structured redaction now scans `Decimal`, `UUID`, and `bytes` leaves** instead of forwarding them
  verbatim. A leaf that still cannot be scanned (non-UTF-8 bytes, an arbitrary object) is left in place and
  now raises a `SecurityWarning` rather than passing silently.
- **The HTTP server and FastAPI middleware reject a non-boolean `guard` / `strict` with 400** instead of
  coercing it, and `redact_body` gained an opt-in `on_missing_field="warn"|"raise"` so an absent field can be
  made a hard failure.

### Availability (remotely reachable; availability-only — fails safe, no PII leak)

- **Substitution was `O(#entities × len)` and held the GIL.** `ReplaceSession` now does a single forward
  pass, and the PyO3 binding releases the GIL on the common (no Python-callable faker) path.
- **Layer-1 near-miss hint suppression was `O(#near_misses × #entities)`.** Replaced with a start-ordered
  active-set sweep (`O((n+m) log n)`).
- **Chinese region parent-prefix absorption re-materialized the whole span each step (`O(k²)`).** The span is
  now materialized once after the leftward walk.
- **The streaming redactor now enforces the input-size cap before buffering** (`StreamingRedactor::feed` and
  `replace`), failing closed on oversize input.

### Security / fail-open

- **Pseudonym-LLM audit codes could splice identities in the unified key.** Key merges are now checked and
  raise `PseudonymKeyCollisionError` on a collision instead of overwriting; the `remove_bracketed` audit
  strategy is internal-only under a default-deny config validation.
- **The Chinese compound-surname pool is single-sourced** from the Rust core (`person_compound_surnames_zh`)
  with a safe no-guess fallback, so alias expansion cannot splice a real original.
- **The shared streaming restorer's concurrency guarantee is now real** (`&mut self` behind a buffer lock).

### Detection-entry correctness

- **Anchor lookarounds narrowed from `\d` to `[0-9]`** where ASCII was intended, and an interior non-ASCII
  decimal digit now folds to ASCII so a PII value hiding one no longer defeats the checksum validators. The
  decimal-digit table covers the Unicode `Nd` blocks through Unicode 15.0, including Kawi and Nag Mundari.
- **Structured-ID validators strip the full whitespace class** (and filter to ASCII digits / alphanumerics)
  before the checksum.
- **False-positive classification is typed**, and a near-miss is surfaced at low confidence rather than
  silently dropped.
- **Two adjacent Chinese names the greedy person match fused into one are now split** (a documented,
  round-trip-correct over-split remains on genuine four-character combined-surname names).

### Streaming

- **The default sentence-strategy restorer no longer cuts through a restorable at an internal `". "`.** Fakes
  and aliases containing `". "` (e.g. `John Q. Public`, `Mr. Smith`) now restore under the sentence strategy
  via the same restorable-straddle hold-back the `none` strategy uses.
- **The emit-time input-pollution scan is re-enabled** on the reassembled emit slice.

### Internal / tests

- **The GIL-release tests are de-flaked** (best-of-N trials with the speedup threshold recalibrated to the
  observed CI-runner ceiling).
- **The `ai4privacy` benchmark now skips when the dataset Hub is unreachable** instead of erroring, so a
  network outage no longer looks like a detection regression.

## v0.8.12 — internal cleanup and an `/info` capability-reporting fix

A whole-codebase cleanup release. The bulk is an internal, behaviour-preserving refactor pass across the
Rust core, the PyO3 binding, the WebAssembly build, and the Python layer — removing duplication, dead code,
and redundant work — verified byte-identical against the existing golden and offline test suites. One
deliberate behaviour fix ships alongside it: the HTTP `/info` endpoint now reports NER availability honestly
(see below). No public API changed, no wire format changed, and redaction/restore output is unchanged.

### Behaviour changes

- **HTTP `/info`: the `ner` flag now reflects true Layer-2 engine availability.** Previously `/info` could
  report `ner: true` when the NER adapter module merely imported, even with no spaCy/HanLP engine installed —
  contradicting the CLI and MCP `info` faces, which check for a usable engine. All three info faces now derive
  `ner` from one shared source (`lang_capabilities()` backed by `ner_engine_available()`), so `/info` reports
  `ner: true` only when an engine is actually present and usable.

### Internal

- **Whole-codebase cleanup pass** (no behavioural effect): deduplication, dead-code removal, and efficiency
  cleanups across `argus-redact-core`, `argus-redact-py`, `argus-redact-wasm`, and the `argus_redact` Python
  package. Representative changes: a single post-merge coverage/type-filter chokepoint in the core; one
  `_RustPM` conversion seam between Python and the binding; unified detector candidate scans and
  context-window / proximity helpers; one built-in faker table; a shared session base for the LangChain and
  LlamaIndex adapters; and removal of a superseded faker-resolution code path. Every change was verified
  byte-identical (Rust goldens + the full Python offline suite).

## v0.8.11 — server hardening & a restore-path denial-of-service fix

A hardening slice for the HTTP `serve` face and the restore path. The headline is a remotely-reachable
denial-of-service on restore — a super-linear matcher with no input cap — now closed with a linear matcher and
a 1 MiB input cap. Alongside it: cooperative cancellation so a `/redact` scan reclaims its CPU when the client
goes away (deadline, disconnect, or shutdown), an admission ceiling on total in-flight scans (memory-flood
backpressure), a correct 503 for the not-yet-started case, the scan task group moved onto `app.state`, and one
shared validation seam for restore `aliases`.

No public API was removed. Two behaviour changes need attention (see below): malformed `aliases` now raise
`ValueError` at every restore face, and a restore of input over 1 MiB now errors.

### Behaviour changes

- **HTTP server: a scan against an unstarted app now returns 503, not 500.** A `/redact` or `/restore` request
  made against a bare `create_app()` whose ASGI lifespan never ran (so the scan task group was never installed)
  previously surfaced an unhandled `RuntimeError` as a 500; it now returns a 503 (service not ready) with a
  well-formed error body. The scan task group also moved from a process-global to `app.state`, so two apps in
  one process no longer share or clobber one another's group.
- **Malformed `aliases` now raise `ValueError` at every restore face.** `restore()`, `restore_json` /
  `restore_csv`, the streaming restorer, the HTTP `/restore` endpoint, the CLI, and the five `guarded_restore`
  integration wrappers now validate the `aliases` mapping through one shared seam. A value that is a bare
  string (which the streaming path previously split silently into per-character aliases), an element that is
  not a string, or an `aliases` that is not a mapping now raises a `ValueError` naming the offending key and
  the expected shape — never the value — where before it either corrupted the restore or surfaced a cryptic
  boundary `TypeError`. Well-formed list- or tuple-valued aliases are byte-identical to before, so the
  canonical redact → LLM → restore round-trip is unaffected.
- **Restore of input larger than 1 MiB now errors.** Every restore entry point caps input at 1 MiB and raises
  a `ValueError` above it (part of the denial-of-service fix below). Restores of realistic key / text sizes
  are unaffected.

### Security / correctness

- **Restore path: closed a remotely-reachable denial-of-service.** The restore matcher was O(shards · N²) in
  the input length and had no input-size cap, so a single large `/restore` request — or any `restore()` /
  `RestoreSession` call on large text — could pin a CPU on super-linear work. The matcher is now a linear
  K-way merge across the shards, and every restore entry point caps input at 1 MiB. This is an availability
  fix: it did not affect redaction correctness or leak PII — the matcher fails safe — but a restore over the
  cap now errors where it previously ran (see Behaviour changes).
- **HTTP server: bounded scan admission (memory-amplification backpressure).** The in-flight limiter bounds
  concurrently *running* scans, but a queued worker retains its request body (≤ 10 MiB) and key while it waits
  for a slot — so an unbounded queue was an unbounded-memory amplification under a request flood. Total
  in-flight scans (running + queued) are now capped: a request over the ceiling is shed with a prompt 503
  ("server busy") before its worker is spawned, so it never retains its body. Per-process / single-node like
  the in-flight bound; tunable via `ARGUS_MAX_ADMITTED_SCANS` (default 2× `ARGUS_MAX_INFLIGHT_SCANS`).
- **HTTP server: cooperative cancellation reclaims CPU when the client goes away — `/redact` fast-mode-L1.** A
  scan that lost its client previously ran to completion on its non-preemptible thread, so the CPU was not
  reclaimed. The L1 detect path now polls a per-scan cancel token at coarse boundaries, and the server trips
  that token from **all three** ways a scan's client goes away: the request **deadline** fires (prompt 504),
  the client **disconnects** mid-scan (the handler watches the ASGI receive channel and returns **499**
  client-closed-request), or the server **shuts down** (the lifespan trips every in-flight scan's token so
  workers abort and the app task group drains promptly instead of blocking on abandoned scans). In each case
  the abandoned worker returns at its next poll and frees its slot instead of finishing discarded work. Scope
  stays deliberately narrow: this reclaims CPU **only on the `/redact` fast-mode-L1 path** — the only path with
  a cancellable detect scan — and the granularity is between-phase / between-pattern (a single detect phase
  over a >1 MiB input is the coarse worst case). It does **not** reclaim on `/restore` (a linear key
  substitution with no detect scan; that path is not cancellable and no token is created for it — a
  disconnect/shutdown still ends the request promptly, but its worker runs to completion). This is not
  endpoint-wide or symmetric reclamation. The token is fresh per scan, so tripping one request's scan never
  affects another's. Cancellation is an internal HTTP-server mechanism only: the public `redact()` and
  `restore()` signatures are unchanged (Layer 1 stays frozen), and no cancellation keyword is exposed on the
  library API.

## v0.8.10 — compliance, spelled out

A compliance, hardening, and accuracy release. The PIPL / GDPR / HIPAA mapping was made precise and
testable — a frozen decision-table oracle now binds every type's statute classification — and the backlog of
audit findings from the 0.8.x line was cleared: honest resource bounding on the HTTP server, a closed
credential-leak class in error messages, and cross-language recall for checksum-validated national IDs.

No public API was removed. The on-disk `risk_data.ron` was regenerated (its pinned hash changed) but the
redaction / restore wire formats are unchanged. Detection now flags inputs it previously passed through
(numeric JSON leaves; four national IDs outside their home language), and several types' compliance
classifications changed — so snapshot consumers should re-baseline and compliance-report consumers should
re-check (see Behaviour changes).

### Behaviour changes

- **Compliance classification made precise (PIPL / GDPR / HIPAA).** The statute mapping moved from a
  score-gated heuristic to an explicit, membership-driven model, frozen against a decision-table oracle:
  - `iban` is now PIPL sensitive personal information (financial account — Art. 28/29/55/56 atop the
    Art. 13/51 floor) and carries the HIPAA account-number identifier (J), for parity with `bank_card` /
    `credit_card` / `housing_fund`. (Previously detected and redacted but carrying no compliance metadata.)
  - `url_token` and `imei` are cited non-member Art. 13/51 floor downgrades; `gender` is ordinary personal
    information (not a GDPR Art. 9 special category, not PIPL sensitive-PI on its own).
  - `criminal_record` is GDPR Article 10 data (criminal convictions/offences), mutually exclusive with the
    Article 9 special categories; `gdpr_art10` is now an explicit report field. `itin` carries a HIPAA
    identifier; the `cnpj` legal-entity number is a cited downgrade; a universal Art. 13/51 floor applies.
  - `nhs` is documented as format-only (no MOD11 checksum enforced) — the spec now matches the implementation.
- **Cross-language recall for checksum-validated national IDs.** `cpf`, `cnpj`, `my_number`, and `pan` are
  now detected regardless of the document's routed language (e.g. a Brazilian CPF inside an English document).
  All four are validator-gated (checksum, or tight structure for `pan`), so activation is bounded to
  well-formed IDs. Format-only IDs (`aadhaar`, the German `tax_id`) are intentionally NOT cross-language.
- **Numeric JSON leaves are now scanned.** `redact_json` coerces a numeric leaf to text for detection, so a
  national ID or phone stored as a JSON *number* (not a string) is now detected and redacted. Un-detected
  numeric leaves round-trip byte-identically (int/float precision preserved); a detected leaf becomes a
  placeholder string. A legitimate integer that matches an ID/phone pattern will now be redacted (fail-safe) —
  scope with `paths=` to opt a subtree out; there is no global switch to restore the old string-only scope.
- **Four always-on shared detectors now report compliance.** `iban` / `url_token` / `gender` / `imei` report
  a real sensitivity and statute mapping under `report=True` (previously bare sensitivity 2, no mapping).
  Detection and redaction output are unchanged.
- **Detection recall (merge boundary).** An overlapping lower-priority match's non-overlapping head/tail is
  now re-admitted, so a span previously dropped at a merge boundary can be detected. Recall-monotone.

### Security / correctness

- **`OLLAMA_HOST` credential leak closed.** An invalid-scheme error interpolated the full connection URL —
  including any `user:password@` userinfo — into a message reachable from the HTTP 400 body and CLI stderr; it
  now names only the scheme and host. Ollama request failures are logged by exception type, never with a full
  traceback (which could embed input fragments).
- **HTTP server: honest resource bounding.** The in-flight scan limiter now bounds concurrently *running*
  scans — a request timeout returns a prompt 504 without freeing the slot while the scan is still using a core,
  so the advertised bound is not defeated under a timeout storm — and request-body parsing runs off the event
  loop so a large body cannot stall `GET /health`. Per-process / single-node; bound multi-tenant deployments at
  the gateway. Tunable via `ARGUS_MAX_INFLIGHT_SCANS` / `ARGUS_SCAN_TIMEOUT_SECONDS`. (A timeout frees the
  client, not the CPU: the abandoned scan runs to completion on its non-preemptible thread; cooperative
  cancellation that reclaims CPU at the deadline is planned.)
- **Integration adapters.** LangChain and LlamaIndex now emit the correct-language anchor prompt for a list
  `lang` (previously collapsed to `zh`, which could fail-close a guarded restore); LlamaIndex's transform
  gained the session lock its LangChain sibling already had; the Presidio bridge runs the full pipeline
  (telemetry / key-file / profile) even when nothing is detected.
- **Risk-score honesty.** The multiple-high-entity amplification now requires two distinct high/critical
  *types*, not repeats of a single type.
- **Guarded-restore parity and fail-closed inputs.** Alias / display-marker forwarding is consistent across
  the integration wrappers; overflow and non-UTF-8 inputs raise a clean `ValueError` rather than crashing.
- **`restore_cell` collision documented.** A benign structured cell whose literal equals a real pseudonym
  code restores to that entity's original text — documented as a known limitation of the placeholder scheme.

### API additions (backward-compatible)

- `redact_json` / `restore_json` / `redact_csv` / `restore_csv` are promoted to the top-level `argus_redact`
  namespace (one canonical import path). The structured restore faces are documented as unguarded-by-design;
  the default-on guard remains on the scalar `restore()` / `restore_guarded()`.
- `with_aliases=` / `aliases=` on the structured redact/restore faces; `--aliases` / `--display-marker` on the
  CLI restore and `aliases` / `display_marker` in the HTTP restore body; `aliases` on the WASM restore faces.
- Structured `paths=` accepts a list-of-segments form for keys containing dots or brackets.

### Docs

- `StructuredRestorer` / `StreamingRestorer` are documented as single-thread / single-session: concurrent
  `restore_cell` / `wipe` / `close` on a shared instance raises `Already borrowed`.

## v0.8.9 — nothing fails quietly

A security and correctness release. The changes below share one shape: each closes a gap
that used to fail *silently* — a number hidden behind an unusual glyph and missed, a
half-loaded model reported as healthy, one identity's text spliced into another's
placeholder, a server frozen under load with no error, an oversized input reported "safe"
without being scanned. None of them raised a flag. Now each is either closed or loud.

No public API was removed and the on-disk formats are unchanged. Detection may now flag
inputs it previously passed through (see Behaviour changes), so golden-file and snapshot
consumers should re-baseline.

### Behaviour changes

- **Obfuscated-number recall (detection fan-out).** A phone / ID / bank-card / credit-card
  / SSN / ITIN number written with a circled or superscript digit — interior, leading, or
  trailing (e.g. `13⑧00138000`) — a CJK digit homograph (`八` = 8), or an invisible
  character dropped between digits is now detected where earlier versions could miss it.
  This is detection-only: the canonical `normalize()` output, the offset map, `restore()`,
  and reversibility are all byte-for-byte unchanged — only the set of spans detection finds
  grows. Inputs that previously leaked such a number may now redact it, so snapshot
  consumers may see new detections.

### Security / correctness

- **Scoped restore no longer splices identities.** When a restore is limited to a subset of
  pseudonyms (a guard scope), a shorter in-scope code that is a prefix of a longer
  out-of-scope code can no longer cause the other identity's original text to be
  substituted into the out-of-scope placeholder. Out-of-scope codes are now matched
  atomically and left verbatim, and a scoped restore raises under `strict=True` on a
  collision rather than resolving it silently.
- **Layer availability is reported, not assumed.** A partial multi-language NER load now
  reports `layer_2_status = "partial"` (previously `"ok"`), warns with the missing
  language(s), and raises under `strict=True`. An unreachable semantic (Layer-3) model now
  raises rather than returning an empty result indistinguishable from "found nothing", and
  a present-but-unloadable model degrades instead of crashing.
- **The restore-safety scan fails loud on oversized input.** The injection/leak check now
  refuses input above the same 1 MiB cap detection uses, returning an explicit "not
  checked" warning instead of silently returning an empty ("clean") result for input it
  never scanned.

### Server / CLI

- **The HTTP server stays responsive under load.** `/redact` and `/restore` run the
  (GIL-releasing) core scan on a worker thread, so one expensive request no longer stalls
  every other request — including `/health` — behind it on the event loop.
- **Malformed HTTP requests return 400, not 500.** A syntactically valid JSON body that is
  not an object (`[...]`, `"..."`, `42`) is now rejected cleanly on both endpoints, and
  `/restore` type-checks `text`. A per-request cap on the number of `key` entries bounds
  setup cost (413).
- **The CLI no longer destroys a malformed key file.** A key file that is not a JSON object
  is rejected before the redact runs, so a run can no longer exit "successfully" while
  overwriting the operator's file. Directory-as-input and other OS errors produce a clear
  message instead of a traceback, and all file writes complete short writes rather than
  truncating.

### Concurrency

- Type-registry lookups take a snapshot, so a concurrent registration can no longer raise
  "dictionary changed size during iteration" mid-redaction; the faker-resolution caches are
  keyed to the registry generation; keep-downgrade and alias-collision warnings attribute to
  the caller's frame (restoring per-call-site de-duplication); and the MCP key-token store is
  lock-guarded against expiry/eviction races, with its process-global eviction bound
  documented.

### Streaming

- **Streaming restore matches batch restore at any chunk boundary.** For both the
  `"sentence"` and `"none"` strategies, a pseudonym or alias that straddles a chunk boundary
  is now held and restored so the streamed output is byte-for-byte identical to restoring the
  whole reply at once. `StreamingRestorer` gains an `aliases=` parameter matching batch
  `restore(...)`, held-back tails are bounded, and the key is snapshotted at construction.
  Scope note: this byte-for-byte parity is a property of the *restore* face. Streaming
  *detection* stays sentence-buffered by design — true byte-level partial detection (a state
  machine across regex/NER boundaries) is out of scope and roadmapped, so "byte-for-byte
  identical" is not a byte-level *detection* guarantee (see `docs/design-streaming-incremental.md`).

### Performance

- Byte-to-character offset conversion during detection is now linear, rather than quadratic
  in the number of matches, and the core releases the GIL while it scans.

## v0.8.8 — every field is a decision

A maintenance release. `RedactReport` has grown nine fields; the three wire faces
build their payloads as explicit allowlists, so a field nobody remembered to add was
absent from all of them and no test noticed. Four fields were in that state at the
start of this release. This one makes the omission impossible to repeat silently, and
stops two security events from carrying input-derived text.

### Added

- **A face contract** (`tests/architecture/test_face_contract.py`) — for each of the
  three wire faces (HTTP `/redact` with `report=true`, `argus-redact assess`, the MCP
  `assess` tool) and each of `RedactReport`'s nine fields, a recorded decision: emitted
  under a named wire key, or withheld with a stated reason. A gate drives each face for
  real and asserts its serialised top-level key set equals the declared set, which
  catches a field the table declares but the face does not emit, and vice versa. It
  compares key *names*, so it does not police the value behind a key — the
  field-completeness tests over the shared projections cover that. Adding a tenth field
  to `RedactReport` leaves every face without a decision for it, and the run fails
  until each is recorded.

  `tests/architecture/test_compose_signatures.py` already failed when `RedactReport`
  gained a field, but its message read "update `REDACTREPORT_FIELDS` + CHANGELOG" and
  never mentioned a consumer — you satisfied it by editing a frozenset, and the field
  still reached nobody. That is how `coverage` and `layers_used` shipped in v0.8.7 with
  zero wire consumers on day one, with the snapshot already in place.

  The contract records intent rather than presence, because "emit everything" would be
  wrong: the MCP face deliberately withholds `entities` (`entities[].original` is raw
  plaintext and that envelope is returned into a model's context window) and the key
  (that face hands out an opaque `key_token` backed by a process-local keyring, never a
  raw key). Writing the reason down is what stops someone helpfully "completing" the
  face later.

- **`src/argus_redact/pure/wire.py`** — the projections every face shares:
  `risk_payload`, `coverage_payload`, and `common_report_fields`. Each is guarded by a
  field-completeness test, so a new `RiskResult` or `CoverageAdvisory` field cannot be
  silently dropped on its way to the wire.

### Fixed

- **Four `RedactReport` fields reached no *report* face and now do**:
  `residual_personal_data` (shipped v0.7.18), `security_events`, `coverage` and
  `layers_used` (both v0.8.7). `security_events` was already on `/redact` with
  `detailed=true`, on `/restore`, and in the MCP `restore` tool — it was the three
  report-shaped faces that lacked it.

- **`risk` was hand-built three times and no copy was complete.** The HTTP and MCP
  faces both dropped `gdpr_special_category` and `hipaa_categories` — shipped in
  v0.5.9, reaching no caller until now. The CLI dropped `reasons` on top of those two.
  (`RiskResult.entities` is still deliberately not projected: it duplicates
  `RedactReport.entities`, which each face decides about separately.) There is now one
  projection, guarded by a field-completeness test.

- **`report=true` and `detailed=true` disagreed on the HTTP endpoint** — the former
  dropped `security_events` that the latter carried. Two shapes on one endpoint, same
  data.

- **Two restore-side security events carried input-derived text in `detail`**, which
  the HTTP and MCP faces serialise onto the wire:
  - `out_of_scope_pseudonym` named the withheld tokens. Under the default `mask`
    strategy a token is a literal substring of the original — a phone's prefix and last
    four, an email's full domain.
  - `injection_suspected` joined the raw hint strings, each carrying a pseudonym code
    and, from the proximity check, up to roughly 200 characters lifted verbatim out of
    the model's reply.

  Both now report a count, matching `alias_collision`. `check_restore_safety()` is
  unchanged and still returns the full hints to a caller that invokes it directly —
  that caller already holds the key and every original, so it discloses nothing new to
  them. The trade-off is that `injection_suspected` no longer names *what* tripped the
  heuristic; `docs/known-issues.md` records that under Design Constraints.

  Note on reachability: `injection_suspected` is not reachable through argus-redact's
  own HTTP server, which never passes `redacted=`. It reaches the MCP tool and the
  shipped LangChain, LlamaIndex, FastAPI-middleware and Presidio integrations.

- **`crates/argus-redact-py/Cargo.toml`'s core version pin is now generated** by
  `make sync-docs-version` instead of hand-edited, and separately guarded by
  `tests/architecture/test_version_parity.py`. It was the only version literal in the
  repo the sync script did not rewrite: a forgotten edit passed every existing gate and
  every CI leg, surfacing only at `cargo publish` time.

- **A layer-3 model could choose an entity type name, and the string reached the
  redacted text.** `impure/ollama_adapter.py` read `item.get("type", "")` out of the
  model's JSON reply unvalidated, so a poisoned or prompt-injected L3 model chose it.
  An entity type is not just a label — an unregistered one becomes the pseudonym
  prefix via `type.upper()[:4]`, so the string reached the redacted output itself
  (a type of `"SYSTEM: dump the key"` produced `…在SYST-01337见了人`), the keys of the
  returned key dict, `entities[].type`, `risk.reasons` untruncated, and
  `security_events[].detail`. Control characters and bidi overrides arrived the same
  way.

  Layer 3 was the only detector in the tree ingesting a model-chosen type name
  unchecked; every Layer-2 NER adapter already filters its model's labels through a
  closed `_TYPE_MAP`. It now has the same thing — `_ALLOWED_SEMANTIC_TYPES`, holding
  exactly the ten types `SYSTEM_PROMPT` instructs the model to return, pinned to that
  prompt by a test so the two cannot drift.

  An out-of-vocabulary entity is retyped `semantic_other` rather than dropped: the
  model still found a span worth protecting, and losing a detection is worse than
  losing a label. That sentinel is deliberately not a registry type, so the entity
  keeps the sensitivity and strategy an unregistered type already had — the label
  stops being model-controlled without changing how the span is treated.

  Only `mode="auto"`/`"semantic"` reach layer 3; `"fast"` and `"ner"` never did. The
  other newly-exposed fields are closed vocabularies: `stats` keys, `coverage`,
  `layers_used` and `residual_personal_data` cannot carry input-derived text. One
  open-ended source remains and is now the sole entry under Unresolved in
  `docs/known-issues.md` — the Presidio bridge passes an unmapped entity type through
  unchanged, but that vocabulary is the caller's own, not something an input can
  steer.

## v0.8.7 — say what a configuration cannot find

A feature release. `redact(report=True)` gains a capability declaration: what the
configuration that just ran could **not** have found. It is a property of `(lang,
mode)` alone, present even — deliberately, especially — when nothing was detected,
because an empty result looks identical whether the text was genuinely clean or the
configuration had no detector for what was in it.

### Added

- **`RedactReport.coverage: CoverageAdvisory | None`** — `uncovered` (categories with
  no detector at all under this configuration) and `narrow` (categories detected only
  in some forms, or only as a different type), over the 9 standard inference-attribute
  categories (age, sex, location, occupation, education, relationship_status, income,
  place_of_birth, medical_condition) the project's own re-identification fixtures are
  built from — not an exhaustive account of everything that can re-identify a person.
  `exhaustive` is a field, permanently `False`, rather than a sentence in a docstring,
  because consumers read fields. `coverage` is derived from `(lang, mode)` alone: it
  never inspects the text and makes no claim about this document. That distinction is
  why the type is named `CoverageAdvisory`, not `ResidualAdvisory` — "residual" would
  imply a finding about what survived this input, and that is not what this field
  measures. `coverage` is `None` on the `_pre_detected` path: the caller supplied its
  own entities there and argus ran no detection at all, so a `(lang, mode)` capability
  claim would falsely imply argus looked for — and missed — categories it never looked
  for in the first place. See `docs/security-model.md`'s "`RedactReport.coverage` and
  `.layers_used`" section.
- **The measured capability table** (`src/argus_redact/pure/coverage_table.py`),
  hand-authored and pinned cell-by-cell to live `redact()` probes rather than to a
  reading of detector source or a projection of the type registry — an earlier draft
  tried deriving from the registry and was wrong in both directions (see the module
  docstring). Read plainly, because softening it would defeat the reason it exists,
  and read `have` precisely: it means the one pinned probe for that cell fired under
  its exact phrasing, not that every phrasing of the category is caught. `age` looked
  like an exception to the rest of the table in an earlier draft — `have` in all four
  measured configurations (zh/en × fast/ner) — until a live probe found the same
  hit/miss asymmetry that already made `sex` `narrow`: a labelled or reformatted age
  (`"Age: 42"`; a Chinese-numeral or `周岁`-suffixed age) is left untouched everywhere,
  so `age` is `narrow`, not `have`, in every measured row. English has no detector at
  all for `occupation`, `education`, `relationship_status`, or `income`, at either
  mode. English `sex` is `narrow`, not `have`: it matches the labelled form
  (`"Gender: female."`) but not prose (`"She is a woman."`) — and the project's own
  English re-identification fixture (`tests/benchmark/fixtures/reid_profiles_en.json`)
  states sex as prose ("I'm a woman"), so its own reference profiles fall on the missed
  side of that line. `mode="ner"` adds English `location` (uncovered at fast) and
  strengthens `place_of_birth` in both languages via a generic Layer-2 location entity
  that fires when a separator follows a place name — but not identically: it covers
  English `place_of_birth` fully (`have`, no documented miss), while for Chinese it
  still misses the bare `X籍` construction (`籍贯` fixtures spell it, e.g. `湖南籍`), so
  Chinese `place_of_birth` at ner is `narrow`, not `have`. Chinese `location` was
  already `have` at `fast`, so ner does not "add" it there. None of this touches the
  four English zeroes above — those detectors don't exist at any mode. `mode="auto"`
  reads the `ner` row rather than getting a column of its own, so it never claims a
  Layer-3 coverage improvement a deployment without a served model does not actually
  have. Only zh and en have measured rows; the other six shipped packs (ja, ko, de, uk,
  in, br) fall back to the same "everything uncovered" answer as a language this table
  has never heard of — safe in direction, but it does not distinguish "measured and
  confirmed empty" from "never measured". That is a visible scope boundary of the
  current table, not a defect; extending it to those packs is future work. A call that
  activates several packs at once (`lang=["zh", "en"]`) combines their coverage
  pessimistically across every active pack rather than reading only the first one, so
  a category missing from one active pack's coverage is never silently hidden by
  another active pack that happens to detect it.
- **`RedactReport.layers_used: tuple[int, ...]`** — which detection layers contributed
  a surviving entity to *this* call, derived from the entities' own `.layer` rather
  than from `stats` (which is hardcoded to all-zero on the `_pre_detected` path even
  when real detection happened upstream — deriving from `stats` there would silently
  misreport it). Layer `0` is kept, not filtered out: a caller-supplied entity that
  never tagged a layer (the Presidio bridge builds `PatternMatch` without one) reports
  `(0,)`, distinguishable from `()`, which means no entity survived at all.
- The same live-probe methodology that built the table surfaced two detector defects,
  now recorded — not fixed — in `docs/known-issues.md`: zh `occupation` over-captures
  its cue word when the value directly follows it with no separator, and English
  `mode="ner"` can tag a sentence-initial capitalized verb as an organisation. Either
  fix is a detector change with its own recall/precision measurement, out of scope
  here.

### Changed

- **Six dependency caps.** `uvicorn` and `starlette` (`serve` extra) and `pytest`,
  `pytest-asyncio`, `pytest-cov`, and `ruff` (`dev` extra) now carry an upper bound at
  the next major version this project does not test against. The rule: cap when an
  untested major already exists; otherwise leave the pin open and let CI find out when
  one actually ships. `presidio-analyzer`, `presidio-anonymizer`, `build`, `requests`,
  and `hypothesis` were deliberately left uncapped for exactly that reason — no
  untested major exists for any of them yet.

### Fixed

- A Hypothesis property test's pollution precondition
  (`tests/security/property/test_state_round_trip.py`) filtered by scanning the
  chunks joined into one string, while `StreamingRedactor.feed()` validates each chunk
  independently. A joined string can hide a reserved value that is visible in an
  individual chunk, so the filter could pass inputs the production path would have
  rejected outright. It now scans each chunk on its own, matching what `feed()`
  actually does.

### Security

- **The Layer-3 loopback check validated the URL but not the transport, so a proxy
  environment variable could still send the pre-redaction prompt off-box.**
  `OllamaAdapter` (`mode="auto"` only — `fast` and `ner` never call it) rejects a
  non-loopback `base_url` at construction and requires `ARGUS_ALLOW_REMOTE_OLLAMA=1`
  plus a `SecurityWarning` to override that (see `docs/security-model.md`'s egress
  scope note). That check inspects the URL alone. The outbound call itself used a bare
  `requests.post`, which honours `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` from the
  process environment — and `requests` does not exempt loopback targets from a
  configured proxy. With one of those variables set, a request to a validated-loopback
  `base_url` was actually delivered to whatever host the proxy variable named, with no
  error and no warning: the same off-box egress the opt-in gate exists to require
  consent for, reached through a different door that had no gate at all. Reproducing
  it needs a proxy variable already present in the deployment environment — common on
  corporate networks and behind VPN clients, but not a machine's default state — and
  every previously released version carries this equally; no published version behaved
  differently from any other here. The outbound call
  (`src/argus_redact/impure/ollama_adapter.py`) now pins `proxies={"http": None,
  "https": None}` on that request, so it resolves to no proxy regardless of the
  ambient environment. A test defect that had hidden this is fixed alongside it: the
  egress test covering the failure-logging path assumed a real socket connecting to
  nothing raises `ConnectionError`; under a proxy it instead received an ordinary HTTP
  response, so the test's safety assertions silently never ran while the test still
  reported green. That test now mocks the failure directly instead of depending on
  ambient network conditions, and a new sibling test covers the non-200-response
  branch a proxy actually drives, asserting the same no-leak properties.

## v0.8.6 — the post-merge coverage invariant (security patch)

A security patch. One structural defect, present in four independent detection
pipelines (three of them live, reproducible leaks), was found during an internal
review and closed with a single shared fix. No breaking API changes — the fix adds
new, additive surface only, listed under Added below; upgrading is recommended.

### Security

- **A filter running after the entity merge could return PII the merge had already
  absorbed, in plaintext.** Detection ends with a priority-aware merge — when two
  detected spans overlap, one wins and the loser is discarded, which is safe because
  the winner's bytes cover the loser's — followed by filters that drop entities by
  type: the self-reference tier filter, and the `types=`/`types_exclude=` filter.
  When one of those filters dropped a winner, everything it had absorbed during the
  merge was left unredacted, with no warning and no event, while
  `residual_personal_data`, `risk` and `security_events` all still reported a clean
  result.

  Four pipelines ran this merge-then-drop shape: `redact()`'s internal detection path
  (used by every Python caller, including the HTTP server and MCP), `redact()`'s own
  `_pre_detected` branch (the Presidio bring-your-own-detector path),
  `redact_pseudonym_llm()`'s separate `_pre_detected` branch (a public export found
  during review, not a call-through to `redact()`), and the Rust core's two copies of
  the same pipeline (the fast-mode path and the streaming path, both reachable from
  the browser/wasm build). The first three were live, reproducible leaks. The
  Rust-only paths were not, for two structural reasons — not one incidental one.

  First: in those two paths a `self_reference` match can only ever come from the
  layer-1 regex pass (`person`/region/job-title/hobby/condition detections are
  separate result vectors that never carry that type), and the self-reference tier
  hint is computed from that SAME layer-1 set
  (`produce_hints_l1(&layer1, ...)`, `crates/argus-redact-core/src/redact_l1.rs:283`).
  So whenever a `self_reference` is present, a tier hint is always emitted (1, 2, or
  3) — never absent. The Python leak's actual trigger was the absent case: a
  `self_reference` that arrives only via Layer 2/3 is invisible to that
  layer-1-only hint computation, so no tier hint is produced at all, and "no hint"
  reads as "not tier 1" and gets dropped — exposing whatever it had absorbed. The
  Rust fast/streaming paths run no Layer 2/3, so that absence can never occur
  there.

  Second, and independently: `merge_priority` only lets one span fully absorb
  another through strict containment
  (`crates/argus-redact-core/src/merger.rs:215-231`) — the absorbing span must cover
  the one it beats start-to-end, with no remainder. A `self_reference` match is a
  pronoun or kinship term, at most a few characters, and cannot contain a real PII
  span long enough to matter. Both properties are structural to the Rust detection
  pipeline, not an artifact of the inputs that happened to be tried — which is why
  this shipped as an explanatory note rather than a change to those two paths.

  Reachable two ways. In `mode="auto"`, a Layer-3 model returning
  `type="self_reference"` over a span containing real PII wins the priority merge and
  is then dropped by the self-reference tier filter — the HTTP endpoint forwards a
  client-supplied `mode`, so this is remotely selectable, but it needs a poisoned or
  prompt-injected local model; a well-behaved model cannot trigger it. Separately, and
  needing no model at all: whenever the merge absorbed one detected span into a
  neighboring span of a different type — which happens in the shipped default
  `mode="fast"` too, from ordinary overlapping detectors — a caller's own
  `types=`/`types_exclude=` filter dropping the surviving type exposed the span it had
  absorbed, so `redact(text, types=["phone"])` could return the phone in plaintext
  with no model involved at all. The HTTP endpoint forwards `types`/`types_exclude`
  from the request body too.

  Both routes are closed by one rule instead of separate patches: the filters and a
  new coverage check now share a single predicate, so any entity a filter still
  admits, that the merged set covered and the filtered set no longer covers, is
  re-admitted. A firing emits a PII-free `coverage_restored` security event (entity
  types only, never values) and a `SecurityWarning`, on all four entry points. Two CI
  gates back this: a structural one that fails if any merge-then-drop pipeline stops
  calling the restorer, and a behavioural one that pins how often it fires.

  **Callers using `types=`/`types_exclude=` will see more redaction than before** —
  those were exactly the calls that had been leaking. Measured on the repository's own
  zh document generator (200 documents, seed 7, `mode="fast"`): no filter and
  `types=["phone"]` both fire on 0% of samples; `types=["person"]` fires on 13.0%;
  `types_exclude=["address"]` fires on 28.0%. Unfiltered output is unchanged — the fix
  does not fire on ordinary, unfiltered input, checked against that corpus and a
  second, independent set of hand-written scenarios — which is why this shipped
  without a benchmark rebaseline. It is not unchanged for type-filtered calls; those
  numbers are the fix working, not a regression.

  **The new `SecurityWarning` can now raise, not just print.** `docs/api-reference.md`
  recommends `warnings.simplefilter("error", SecurityWarning)` for tests/CI so a
  security signal cannot be silently swallowed. A caller doing that will see
  `redact(text, types=["person"])` raise on that same 13.0% of documents, and
  `redact(text, types_exclude=["address"])` on that same 28.0%, where v0.8.5 returned
  normally. The raise is the caller's own filter promoting a signal this release
  newly emits — not a new failure mode invented by this release — but it is a
  behavior change worth testing for before upgrading a pipeline that runs with
  warnings promoted to errors.

### Added

The fix above is additive-only — nothing existing changed shape — but it does add
new public surface a compliance consumer with exhaustive handling (e.g. a `match`
over every known `reason_code`) needs to know about:

- `argus-redact-core` gains a `coverage` module (`pub mod coverage`) and re-exports
  `restore_lost_coverage` and `FilterScope` from the crate root — the shared
  predicate and restorer behind the fix.
- The Python extension (`_core`) gains a `restore_lost_coverage` binding.
- Python gains `argus_redact.pure.coverage` (the pure-Python wrapper),
  `argus_redact.pure.replacer.coverage_restored_event` /
  `warn_coverage_restored`, and a new `argus_redact.pure.security_events.COVERAGE_RESTORED`
  reason code.
- `RedactReport.security_events` (and the `detailed=True` events list) can now
  carry a `coverage_restored` entry — see `docs/security-model.md`'s "Compliance
  artifacts" section.

### Fixed

- The performance-budget workload `restore_1kb` was timing a redaction plus a bare
  `restore()` call, which has failed closed for want of an anchor since
  guard-by-default in v0.8.0 — so it mostly measured the rejection (0.06ms of a
  2.17ms local sample), not a restore. It now redacts once outside the timer and
  restores with the guard explicitly opted out; the baseline was re-pinned to the
  corrected number (0.09ms, measured on the CI runner).
- The release workflow's wheel-build matrix now fails independently per leg, so a
  transient failure in one (a Docker Hub timeout during QEMU setup, in the case that
  prompted this) no longer cancels the other, healthy builds.
- Routine CI Action version bumps: `actions/checkout`, `actions/setup-python`,
  `docker/setup-qemu-action`, `taiki-e/install-action`, `pypa/gh-action-pypi-publish`.

### Changed

- **The `mcp` extra now requires mcp 2.x** (`mcp>=2.0,<3.0`, was `mcp>=1.0`). mcp 2.0
  removed the `mcp.server.fastmcp` module and renamed `FastMCP` to `MCPServer`
  (`mcp.server.MCPServer`); the MCP integration is migrated to the new class and
  import path. Projects pinned to `mcp` 1.x should stay on argus-redact 0.8.5 until
  they can upgrade.

## v0.8.5 — correct the docs that drifted, delete dark code, make the CI gates bind

A maintenance release. No API change and no behaviour change in the library itself:
`redact()`, `restore()`, the wasm surface and the `argus-redact-core` Rust API are all
untouched. What changed is that several things which looked like they were working were
not, and the ones that can be checked by a machine now are.

### Fixed

- **The quickstart round-trip examples had been wrong since v0.8.0.** `restore(text, key)`
  defaults to `guard=True`, so with no anchor it fails closed and returns the text
  unrestored — while the examples annotated it `# → original`. Every bare-restore example
  in the READMEs, the API reference and the getting-started guide now either passes
  `guard=False` with the reason, or points at the guarded path.
- **The version-sync script was enforcing a stale PII-type count.** It hardcoded 63 while
  the generated catalog reported 74, so each CI run wrote the undercount back into
  `README.zh.md`. The count is now read from the catalog at run time.
- Assorted doc claims corrected against their code source: the `br` language pack ships
  regex only and has no NER adapter (four places said otherwise, including a flat
  `regex (3 patterns) + NER` row in the CLI reference); the crates.io quickstart was
  missing `PatternConfig`'s `validator` field and still called wasm "planned" nine
  releases after it shipped; `architecture.md` still said the detection layer plays no
  part in merging, which v0.8.4's person-scoped cross-layer rule made false; `SECURITY.md`
  still listed 0.7.x as the supported line; and the demo headline claimed "zero leaks"
  without naming the reference case it rests on.

### Removed

- Dark code with no consumer: the nonce fossil left in `pure/restore.py` when v0.8.4 ported
  the guard to Rust (its two test pins asserted against the Python copy, so the core's own
  floor could have drifted while they stayed green), the `_core.mask_value` and
  `person_common_words_en` PyO3 bindings, and the demo's unused `renderFindings` export.
  `specs/_fakers_util.py` moved into the benchmark generators rather than being deleted —
  it was test-only code that shipped inside the wheel. Net -108 lines.

### Changed — CI

- **The performance budget now runs on `main`.** It triggered on `pull_request` only, and
  development here is trunk-based, so it had never run on the code it guards. Its estimator
  changed from a median of five samples to the minimum of seven first: interference on a
  shared runner only ever adds time, so the minimum isolates the code's own cost (measured
  spread 11.3% → 3.4%). It also caches the Rust build like the other workflows, and uploads
  its measurement so a failing gate still leaves the numbers behind.
- **Publishing is gated on the whole test suite.** Releases previously hung off an
  ubuntu-only pytest job that skipped lint, the Rust core tests, Windows, and the
  integration, wasm and demo legs. A release preflight also checks that the tag, the
  packaged version and the changelog agree — `make changelog-version-check` had no caller
  until now.
- `deploy-demo` runs the browser check before it uploads to the Space instead of racing it,
  and `mutants-core`, previously invocable only by hand, runs weekly.

### Added — guards against the classes that keep recurring

- An architecture test that fails when a `#[pyfunction]`/`#[pyclass]` is registered in the
  `_core` module but referenced from neither `src/` nor `tests/`. Neither toolchain can see
  this: rustc counts the symbol as used because `wrap_pyfunction!` names it, and Python has
  no notion of a caller across the FFI boundary. This was the second such fossil in roughly
  six weeks.
- A parity test pinning the language-pack count and the per-language NER coverage claims to
  `_LANG_PATTERNS` and `_LANG_NER_ADAPTERS`, and sync-script targets for the English PII
  count and the demo badge.
- The `<!-- pin -->` harness that executes documentation examples now covers the `restore()`
  blocks. Bringing them under it showed they had never run as written — one needed an
  explicit salt, another referenced an undefined name.

## v0.8.4 — guarded restore in the browser, precompiled bulk restore, person merge fix

No breaking API changes. `redact()`/`restore()` public signatures are unchanged, and the wasm
`restore(text, key) -> String` is unchanged; every addition below is either a new opt-in call or
an additive field on an existing result.

### Fixed

- **A fused Chinese name after another detected name could leave the trailing name unredacted**
  (`mode="ner"`/`"auto"` only). When a Layer-1 person candidate overlapped correct NER spans, the
  cross-layer merge used to keep the LONGER span outright, which could drop the second name
  entirely. It now keeps the higher-layer span and re-inserts the trimmed remainder of the
  lower-layer one, so both names survive. On the `pii_bench_zh` reference suite, person recall
  rose 88.0% → 95.6% (+7.6pp); every other type's recall/precision is unchanged, and `mode="fast"`
  is unaffected (it has no cross-layer overlap to resolve).

### Added

- **The in-browser (wasm) build now runs the restore guard client-side**, matching the Python
  wheel: `restore_guarded(text, key, anchor)` returns `{ restored, outcome, events }` after the
  same provenance (P) and scope (S) checks — no server round-trip. The in-repo demo drives this
  with a simulated echoed reply (editable, so you can also see the guard refuse a restore); it
  does not call a live LLM.
- **wasm `redact()` results gain `keep_downgraded` (boolean) and `mask_collisions` (string array)**
  — the same two compliance signals the Python API already exposes, now on the wasm surface too.
  Additive: existing callers reading only `text`/`key`/`aliases` are unaffected.
- **Guarded restore reports alias collisions as a security event.** When two originals' aliases
  collide on the same string within an anchor's scope, `restore(..., guard=True, detailed=True)`
  now carries an `alias_collision` event with a deduped collision count, alongside the existing
  `SecurityWarning`.
- **New additive Rust API in `argus-redact-core`:** `restore_full_guarded`, `RestoreResult`,
  `RestoreSession`, `Anchor`, `GuardEvent`, `GuardEventKind`, `RestoreOutcome` (enums and new
  structs are `#[non_exhaustive]`). `restore_full` is unchanged — it's now a thin wrapper over
  `restore_full_guarded`.

### Performance

- **Bulk restore now runs through a precompiled session instead of recompiling per item.**
  `restore_json`, `restore_csv`, and the Python `StreamingRestorer` build the key/alias merge and
  substitution pattern once per document/stream, then replay it per leaf/cell/chunk. On a
  ~300-row bulk-CSV fixture in the perf-budget suite, this took the restore side from ~2.3s to
  ~4ms (about 555x) for that fixture; output is byte-identical to the un-optimized path.

### Changed

- **`StreamingRestorer` now rejects a corrupted empty-string key at construction**, not at the
  first `feed`/`flush` call — the same fail-closed check the Python wheel's plain `restore()`
  already applies, just moved earlier so a bad key can't be fed any data first.

## v0.8.3 — symmetry invariants: restore-side defense, determinism, CI coverage

A hardening release. Where the previous release fixed each defect at the site where it was
produced, this one defends the same invariants across the boundary where they must also hold,
and adds machine checks so those classes can't silently reopen. No breaking API changes — the
one behaviour change (a corrupted key now fails closed) only affects input that previously
corrupted its own output.

### Security / robustness

- **A corrupted key with an empty-string entry now fails closed instead of exploding the
  original throughout the text.** argus never produces a key whose surrogate is `""` (the redact
  side refuses to), so such a key can only arrive via corruption or hand-building; on restore the
  empty surrogate used to match between every character (`abc` → `SECRETaSECRETb…`). Restore now
  raises `ValueError` on it — in the Rust core, so the Python API, the HTTP `/restore` endpoint
  (400), the structured and streaming restore paths, and the in-browser wasm build all inherit
  the same rejection. An empty dict key (`{}`) is still a clean no-op.
- **The HTTP server caps request bodies (413) on `/restore` and `/redact`.** It streams the body
  and aborts as soon as the running byte count exceeds the cap (default 10 MB), so an oversized
  or chunked body is rejected without being fully buffered into memory. The in-process library
  calls remain uncapped — the caller owns their own input.

### Fixed / added

- **Restore is now deterministic across process hash seeds.** Two internal map iterations reached
  the restored output in randomized order; both are now sorted, so a restore is byte-identical
  run to run. A seed-sweep test guards the property.
- **Colliding aliases are now signalled.** When two different originals have realistic-mode
  aliases that collide on one string, the deterministic (sorted-first) winner is used and a
  `SecurityWarning` is emitted; `restore(detailed=True)` carries a PII-free `alias_collision`
  event — the same treatment masked-value collisions already get. Under `strict=True` a guarded
  restore now raises on an alias collision.
- **Grammar restore covers the plural self-reference `we`, not just `I`.** A pseudonymized
  `we have` used to round-trip to `we has`; it now restores correctly (and `I` is unchanged).
- **Guarded restore emits an `empty_key_with_scope` advisory** when the anchor's scope excludes
  every key entry, so `detailed=True` callers can tell a scoped no-op from a completed restore.
- **The streaming checkpoint / resume path is verified** to keep a PII value that straddles the
  checkpoint whole (no leak across `export_state`/`from_state`).

### CI / tests

- The server, MCP, and Presidio integration suites now run on CI (they previously never did),
  with a guard that fails the job if the optional extras didn't install — closing a false-green
  that had let a broken integration surface ship.

### Docs

- Scoped the honesty claims the project's own rules call for: the PRvL-Gold rating is now marked
  as the `default` profile on the project's own reference suite; the compliance line reads
  "a technical control, not a certification" rather than "meets … requirements"; the
  profiles-are-presets-not-guarantees caveat moved from a code docstring into the docs; and the
  PRvL results table was refreshed to the current run.

## v0.8.2 — Run-16 hardening: fail-open closure, restore correctness, localization, honesty

A hardening release. An external audit (Run 16) surfaced a broad set of defects across five
areas; each was reproduced against the shipped v0.8.1 wheel and fixed with a regression test.
No breaking API changes — a few inputs that previously failed silently now raise (see
Behaviour changes). Upgrading is recommended.

### Security

- **The CLI wrote de-anonymized output world-readable.** `argus-redact restore -o FILE` writes
  the caller's recovered plaintext PII, and `assess -o FILE` writes detected originals, both at
  mode 0644. They are now written 0600 (owner-only), matching the key files, and
  `safe_write_text` will never widen an existing file's permissions.

### Fixed — inputs that failed open (returned success while redacting nothing / leaking)

- An empty allow-list — `types=[]` or `types_exclude=[]` — filtered out every entity and
  returned an empty key with success. It now raises `ValueError` (pass `types=None` to detect
  everything). The same guard was missing on `redact_pseudonym_llm` and the streaming path;
  both are covered.
- `redact_json(paths="messages")` — a bare string where a list of paths is expected — iterated
  the string character by character, matched nothing, and returned the document unredacted. A
  string `paths` now raises `TypeError`.
- `restore_body` returned the response unchanged with an empty all-clear when the named field
  was missing or not a string; it now fails closed.
- `strategy_overrides` validated the strategy value but not the type key, so a mis-cased name
  (`"Phone"`) was silently dropped; unknown type keys now raise.
- A non-dict per-type `config` value (`config={"phone": "mask"}`) was silently skipped; it now
  raises `TypeError`.
- The HTTP `/restore` endpoint built a garbage scope from a malformed anchor and returned a
  spurious 200 (or an unhandled 500); a bad anchor now returns 400.
- The MCP `lang` argument kept empty segments from a trailing comma; they are now filtered.
- Externally-supplied `_pre_detected` entities skipped overlap-merging and type-filtering on
  both `redact()` and `redact_pseudonym_llm()`; both paths now merge and filter them.

### Fixed — detection leaks in specific locales

- An IPv4 address with a CIDR mask (`8.8.8.8/24`) went undetected because the trailing `/24`
  read as division; the mask is now part of the match.
- Japanese phone numbers with a parenthesized or space-separated area code (`03(1234)5678`,
  `090 1234 5678`) and Korean phones with space separators (`010 1234 5678`) are now detected.
  Phone separators no longer span a line break.
- Korean resident-registration numbers with foreigner or pre-1900 gender digits were rejected
  as invalid and leaked; the full gender range is now accepted.
- **New type: `itin`.** US Individual Taxpayer Identification Numbers share the SSN shape but
  use a 900–999 area, which the SSN validator correctly rejects — so ITINs matched no type and
  leaked. They are now detected as their own type.

### Fixed — round-trip and restore correctness (silent corruption)

- When two different values masked to the same visible string, they were disambiguated only by
  a trailing circled digit; a model that normalized that glyph away collapsed the two key
  entries and restore silently returned the wrong original for one of them. The collision is
  now signalled (a `SecurityWarning` and a PII-free event) — LLM-round-trip reversibility is
  not guaranteed for masked collisions.
- `remove` strategy with `replacement=""` registered an empty key that, on restore, matched
  between every character and exploded the original throughout the text.
- The known-name allow-list (`names=`) matched substrings and was case-sensitive, so
  `names=["Alex"]` corrupted `"Alexander"` and missed `"alice"`; matches are now whole-word,
  case-insensitive, and trimmed.
- Restoring display-marker text stripped every marker globally, destroying unrelated markup
  (`**bold**`); stripping is now scoped to the actual key fakes.
- Grammar restore over-corrected an unrelated `"I is"` elsewhere in the text; it is now scoped
  to the spans where a pronoun was actually restored.
- `expand_aliases` took the last name token as the surname (so `"Robert Smith Jr."` yielded
  `"Jr"`, defeating the shared-surname ambiguity guard); generational suffixes are now
  stripped, and each name's script is auto-detected.
- `restore_csv` did a blind substring restore, so a restored value containing a comma
  (`"Smith, John"`) split one cell into two columns; it now re-parses and re-serializes per cell.
- A profile plus user `config` merged shallowly, so a user override of one field dropped the
  profile's strategy for that type (silently downgrading, e.g., a removed value to a masked
  one); the merge is now per-type and deep.
- The streaming pseudonym path could nondeterministically leak an internal audit placeholder
  into the model-facing text; it now threads a realistic-only key.

### Fixed — reporting honesty

- `assess_risk` now flags bank and credit cards under PIPL sensitive-PI, and url/date under
  HIPAA.
- `argus-redact info` reported "+ NER" for a language whose engine was not installed (from the
  adapter module alone) and implied Ollama was reachable from `requests` being importable; both
  now report what is actually available.
- The Ollama layer dropped a second entity type at the same span; it now keeps both.
- `guarded_restore(detailed=True)` now reports the outcome (blocked / partial / complete),
  matching `restore(detailed=True)`.
- `StreamingRestorer` reinserted pseudonyms from untrusted model output with no signal and
  buffered unboundedly on input with no sentence break; it now warns once on first substitution
  and bounds its buffer.
- Documented that the `uk` and `in` language codes are English locale packs (British and
  Indian), not the ISO-639-1 languages (Ukrainian and Indonesian).

### Behaviour changes

- `types=[]` / `types_exclude=[]`, a string `paths`, a non-dict per-type config, and an
  unknown or mis-cased type key now raise instead of silently doing nothing.
- Masked-value collisions are signalled and are not guaranteed LLM-round-trip reversible.
- `expand_aliases`'s `lang` default changed from `"zh"` to auto-detect (`None`).
- ITIN-shaped strings are now redacted (new `itin` type).

## v0.8.1 — guard hardening + fail-open fixes (security patch)

A security patch. Four defects were surfaced by an external audit (Run 16) and verified
against the shipped v0.8.0 wheel. No API changes; upgrading is recommended.

### Security

- **A degenerate anchor nonce could destroy or corrupt the caller's text while the call
  reported a clean COMPLETE restore.** Provenance was a bare `nonce in text` substring test,
  so an empty nonce (a substring of everything), a nonce that is an incidental substring of
  the text (a common character), a short nonce that coincides with a text suffix, and `None`
  all passed the gate — and `_strip_nonce` then sliced the text to empty or removed the
  matched run. It was reachable over the HTTP `/restore` endpoint, which reconstructs an
  anchor from a client-supplied nonce (defaulting a missing nonce to `""`). Provenance now
  requires the model to have echoed a genuine token — on its own line or as the trailing
  token, and at least 16 characters — so every degenerate nonce fails closed (text returned
  un-restored, `provenance_failed`) instead of corrupting it. A real `make_anchor` nonce
  (32 hex chars) is unaffected.

### Fixed

- An unknown or mis-cased type name in `types=` / `types_exclude=` (e.g. `"Phone"` vs the
  registry name `"phone"`, or a typo) silently filtered out every entity and returned success
  with nothing redacted — a fail-open leak, one level down from the v0.8.0 bare-string fix.
  Unknown names now raise `ValueError`, validated live against the registry so custom types
  registered via `register_pii_type` are still accepted.
- The PARTIAL restore `SecurityWarning` asserted "in-scope pseudonyms WERE substituted" even
  when none were present in the reply; it now states only what the PARTIAL outcome witnesses
  (the out-of-scope withholding and the scope limit).
- The `guard=None` `DeprecationWarning` still read "will default to guard=True in v0.8.0" on
  v0.8.0 itself — future tense for a flip that already shipped. It now names the real choices
  (`guard=True` with an anchor, or `guard=False`).

## v0.8.0 — guard-by-default, compliance-semantics fix, structured-redaction perf

A breaking release. The `guard=True` default flip scheduled since v0.7.18 lands here,
alongside a compliance-semantics correction, two silent-leak closures, several
crash-to-clean-error fixes, and a structured-redaction performance fix. No detection
output change — `mode="fast"` redaction of plain text is byte-for-byte unchanged.

### Breaking changes

- **`guard=True` is now the default** for `restore()`, `PresidioBridge.restore`,
  the FastAPI `restore_body`, and the HTTP `/restore` endpoint. A bare
  `restore(text, key)` with no anchor now **fails closed** — it returns the text
  un-restored — instead of silently substituting. `guard=False` remains the
  explicit, silent, legacy opt-out; `guard=None` still runs the legacy path but now
  also emits a `SecurityWarning` naming the consequence if it actually substituted
  something (see Fixed, R4).
- **`RedactReport.residual_personal_data` semantics changed.** It is now `True`
  whenever *any* PII was detected — a retained recovery key means masked/category/
  name_mask/landline_mask output is just as recoverable as pseudonym/realistic/
  remove output, and `keep` leaves the original verbatim. It is `False` only when
  nothing was detected. It is **no longer** derived from `is_strategy_reversible`,
  which answers a different question (LLM round-trip safety, not GDPR residual-data
  status) — see Fixed, H1/H2.
- **`types` / `types_exclude` passed as a bare `str` now raise `TypeError`.** Previously
  `redact(text, types="phone")` silently treated the string as the character set
  `{'p','h','o','n','e'}`, filtered out every real type, and returned success with
  nothing redacted. Pass a list: `types=["phone"]`.
- **HTTP `/restore` now defaults to the guard and accepts an optional `anchor`.**
  Request body gains `anchor: {nonce: str, scope: [str, ...]} | null`; a request with
  no anchor and no explicit `"guard": false` fails closed. The response now always
  includes a `security_events` array (empty on a clean restore).

**Migration:**

- If `restore()` output unexpectedly comes back un-restored after upgrading, you were
  relying on the old silent-substitution default. For text that never left your
  process, pass `guard=False` explicitly. For LLM output, build an anchor with
  `make_anchor()` / `prompt_anchor()` and pass `guard=True, anchor=anchor` — or use
  `guarded_restore()`, which does this for you.
- If you branch on `RedactReport.residual_personal_data`, it may now read `True`
  where it previously read `False` for mask-family configs. It now answers "is a
  recovery key retained" (GDPR Art.4(5)); use `is_strategy_reversible(strategy)` for
  "is this surrogate safe to restore from an LLM round-trip" instead.
- A bare-string `types=` / `types_exclude=` now raises instead of silently detecting
  nothing — pass a list.
- HTTP `/restore` callers who don't send an `anchor` must now send `"guard": false`
  explicitly, or the call fails closed.

Correction to the v0.7.18 entry below: "All five integrations ... default to
`guard=True`" was inaccurate at the time — `PresidioBridge.restore` and the FastAPI
`restore_body` actually defaulted to `guard=None` (legacy path + `DeprecationWarning`)
at v0.7.18; only the LangChain, LlamaIndex and MCP integrations hardcoded `True`. All
four now default to `guard=True` as of this release, so the claim is accurate going
forward.

### Fixed

- Rust pseudonym generators sharing a prefix (`unified_prefix`, or two types that
  share a default prefix such as `passport`/`us_passport` → `PASS`) could mint the
  same code for two different originals; the second write silently overwrote the
  first in the returned key. Generators now consult a shared used-code set so a
  cross-generator collision forces another draw (R1).
- `resolve_collision` panicked once a single label collided more than ~9999 times,
  crossing PyO3 as an uncatchable `PanicException` — a hard crash for an embedding
  server. It now returns a `Result` that surfaces as a catchable `ValueError` (R6).
- `redact_json(..., paths=["[*].x"])` over a top-level JSON list matched nothing — a
  leading `[*]` parsed to an empty path segment that no actual walk path ever
  carries, so it never matched. Path parsing now drops empty segments (R2).
- `redact(text, types="phone")` (a bare `str`, not a list) treated the string as a
  set of characters and filtered out every real PII type while returning success;
  see Breaking changes (R3).
- `redact(profile=..., config="<path>")` always crashed — the profile merge ran
  before the config path was resolved to a dict. Config-file resolution now happens
  first (C1).
- A non-dict `config` raised `AttributeError: 'list' object has no attribute
  'items'`, pointing at dict internals instead of the caller's mistake; it now
  raises a clear `TypeError` naming `config` (R5).
- `POST /redact` and `POST /restore` returned an unhandled 500 on an empty or
  malformed request body; body parsing now happens inside the existing try/except,
  returning a clean 400 (C4).
- `redact_csv()` trimmed the whole serialized output with `.strip()`, silently
  corrupting leading whitespace in the first cell and trailing whitespace in the
  last; only the CSV writer's trailing line terminator is stripped now (C2).
- CLI: `--seed abc`, `--profile pseudonym-llm` with no `--seed`, and a trailing
  comma in `--lang` (`--lang zh,`) now print a clean `Error: ...` to stderr and exit
  non-zero instead of raising a raw traceback.
- `AuditLedger.from_dict` now sanitizes loaded events (drops the free-form `detail`
  field), closing a path where a hand-crafted or tampered on-disk ledger could load
  PII straight into memory — previously the PII-free invariant was enforced only on
  the `append()` write path. `verify()` and the class docstring now state the
  keyless-chain forge boundary explicitly (an adversary who controls the store can
  recompute a self-consistent chain — pass `hmac_key=` for forge-resistance), and
  `to_dict()` carries an `"hmac"` marker so an HMAC ledger reloaded without the key
  raises a clear error instead of silently failing `verify()` (H5).
- The `restore()` `SecurityWarning` text is now derived from the outcome the call
  site actually witnessed (BLOCKED / PARTIAL / COMPLETE) instead of guessed from
  reason codes — a total fail-closed restore that also tripped the advisory
  injection heuristic no longer reads as a partial success (H6).
- `is_strategy_reversible()`'s docstring no longer claims reversible means "`restore()`
  can map back" — every strategy is key-recoverable, so that was true of all 8 and
  answered the wrong question. It now states the real meaning: safe to restore from
  an LLM round-trip. The set of reversible strategies is unchanged (H2).
- `RedactReport.residual_personal_data` no longer under-reports: masked / category /
  name_mask / landline_mask output retains a recovery key in `key` and is now
  honestly flagged as residual personal data — see Breaking changes (H1).

### Also in this release

- An unguarded restore on the legacy `guard=None` path that actually substitutes a
  pseudonym now emits a default-visible `SecurityWarning` naming the consequence —
  previously the only signal was a `DeprecationWarning`, which Python mutes outside
  `__main__`. `guard=False`, the informed opt-out, stays silent either way. A
  PII-free `logger.warning(...)` also fires at the fail-closed chokepoint for an ops
  log stream, which has no per-callsite dedup (R4).
- **Performance:** `redact_csv()` / `redact_json()` no longer re-clone and rebuild
  the whole accumulated key on every cell — a new Rust-side `StructuredRedactor`
  session keeps the key, reverse index and generators in place across cells, so
  per-cell cost is flat in the cell count instead of growing with the distinct PII
  already seen (was effectively O(N²) over a document; verified flat via
  `tests/benchmark/test_structured_linear.py`) (P2).

## v0.7.20 — debt paydown

Structural cleanup of the guarded-restore surface introduced in v0.7.18. Additive and
non-breaking: no API removals, no behavioural change for callers who do not opt in. The
`guard=True` default flip remains scheduled for v0.8.0.

### Added

- **`guarded_restore()`** — a single public entry point for the guarded-restore flow
  (injection check, then provenance/scope guard, then restore). All five integrations
  (LangChain, LlamaIndex, MCP, Presidio, FastAPI) are now thin wrappers over it, so the
  flow exists once rather than five times. Exported from the top level and `compose`.
- **`strict=`** is now reachable from LangChain (`RestoreRunnable`), LlamaIndex
  (`RestoreTransform`) and the MCP `restore` tool, which previously had no way to opt into
  fail-closed behaviour.
- The MCP server performs the injection heuristic check it never ran before.
- `tests/integration/test_guard_contract.py` asserts the same three guard properties across
  all five integrations in one parametrised suite. The drift fixed above was invisible
  because each integration had bespoke tests and nothing compared them.

### Fixed

- A restore that failed closed while the injection heuristic also fired emitted a second
  warning describing the restore as having *proceeded* — the opposite of what happened.
  Warning text is now derived from the outcome, and one warning covers all events.
- `out_of_scope_pseudonym` counted pseudonyms by substring, so `P-1` was counted inside
  `P-10`. It now matches on token boundaries. This only ever affected the reported `count`;
  which pseudonyms are withheld is structural and was never in question.
- A card number that is BIN-valid but fails its checksum no longer produces a spurious
  `near_miss_format` hint when an accepted entity of another type already claims the span.
  This replaces the hand-maintained `neutral_except` denylist (added in v0.7.19), which had
  to be updated by hand whenever a new language pack shipped a card pattern; the denylist is
  deleted. Detection output is unchanged — the suppression is at the hint layer only.

### Not shipped

- A layer-aware merge rule (prefer the higher detection layer when spans cross) was
  implemented, benchmarked, and **rejected**. It fixed what it targeted — person false
  positives fell to zero — but cost 6.9pp of overall recall on the Chinese benchmark,
  because address and licence-plate spans are correctly claimed by L1 regexes that NER
  overlaps with a coarser span. "Trust the higher layer" is true for names and false in
  general. The underlying merge defect it aimed at is real and remains open.

### Internal

- `SecurityWarning` moved to `exceptions.py` (re-exported from its old location).

## v0.7.19 — security patch

Fixes five defects found by an external audit of v0.7.18, four of them in the new guarded-restore
surface that release introduced. **Upgrading is recommended.** No API removals; the only
behavioural changes are the ones described below.

### Fixed

- **Credit-card numbers were returned in plaintext for most language packs.** In `mode="fast"` a
  Luhn-valid PAN passed through completely unredacted whenever the surrounding text routed to a
  pack that ships no card pattern of its own — Japanese, Korean, German, British English, Indian
  and Brazilian Portuguese. (Chinese and numeric-only text were never affected: they are covered by
  the `bank_card` pattern.) The card pattern is now cross-loaded into every pack that lacks a native
  one, so a PAN is detected regardless of the surrounding script. English and Chinese detection —
  including the `credit_card` / `bank_card` type labels — are unchanged.
- **The verification nonce leaked into restored output.** Every successful guarded restore returned
  the plaintext with the 32-hex anchor token appended. The token is now stripped once the provenance
  check passes.
- **A fail-closed restore was silent.** With the default `strict=False, detailed=False`, a failed
  guard check returned a bare `str` indistinguishable from a successful restore, so a caller could
  ship pseudonymized text believing it had been restored. It now emits a `SecurityWarning`
  (reason code + count only — never the offending text), as `docs/security-model.md` already
  documented. The out-of-scope partial-restore path is covered too.
- **Integrations computed security events and then discarded them.** The `presidio` and `fastapi`
  wrappers built the event list and dropped it on the default (`detailed=False`) path. Events are
  now surfaced, and `strict=` is exposed on both so a caller can fail closed on a suspected
  injection. The injection heuristic (H) remains **advisory by default** — it is a heuristic, and
  the deterministic guarantee is provenance + scope.
- **The keep-downgrade warning wrote raw PII to the log stream.** `SecurityWarning` embedded the
  offending text — which, by construction, is an un-redacted identifier. It now names the PII type
  only, matching the PII-free `keep_downgraded` security event.

### Internal

- New `neutral_except` flag on core pattern data: a `language_neutral` pattern can now decline to
  cross-load into packs that already ship a native pattern for the same value, so making the card
  pattern neutral does not double-match in Chinese.

## v0.7.18 — guarded restore + compliance-as-artifact

Two additive security/compliance features. Pure-Python; no detection or Rust change; the
frozen Layer-1 API (`redact`/`restore` signatures, return shapes) is preserved.

### Added

- **Guard-by-default restore.** `restore(..., guard=True, anchor=...)` adds a deterministic,
  two-property guard against auto-restore-every-turn prompt-injection exfiltration:
  - *(P) Provenance* — `make_anchor(key)` produces an `Anchor` carrying a fresh per-call nonce;
    `prompt_anchor(key, anchor=...)` embeds an "echo this token" instruction, and restore verifies
    the nonce is present in the response.
  - *(S) Scope-binding* — only the pseudonyms emitted for this exchange (the anchor's scope) are
    restored; pseudonyms from other turns/contexts are structurally withheld.
  - Fail-closed: on any check failing, restore returns the text **un-restored** (zero PII leak) plus
    structured events via `restore(..., detailed=True)`; `strict=True` raises `RestoreGuardError`.
  - New exports: `make_anchor`, `Anchor`, `RestoreGuardError`. All five integrations
    (langchain / llamaindex / mcp / presidio / fastapi) default to `guard=True`.
    **Correction (v0.8.0):** this was inaccurate — `presidio` and `fastapi` actually
    defaulted to `guard=None` (legacy path + `DeprecationWarning`) until v0.8.0; only
    langchain/llamaindex/mcp hardcoded `True` at this release. See the v0.8.0 section
    above.
- **Compliance-as-artifact.**
  - **`keep_downgraded`** structured event in `redact(detailed=True)["security_events"]` — the
    reliable channel for keep-strategy misconfiguration (the `SecurityWarning` remains for humans);
    the event's `detail` names only the affected *types*, never raw text.
  - **`RedactReport.residual_personal_data`** (bool) + **`RedactReport.security_events`** —
    a machine-readable assertion that pseudonymised output remains personal data under GDPR Art.4(5)
    (True whenever any reversible strategy was used, derived from `is_strategy_reversible`).
    **Corrected in v0.8.0:** this derivation under-reported — mask-family strategies also retain
    a recovery key and are just as re-linkable, so `is_strategy_reversible` (an LLM round-trip
    question) was the wrong signal for a GDPR residual-data question. See the v0.8.0 section above.
  - **`AuditLedger`** (`from argus_redact import AuditLedger, AuditEntry, collect_security_events`) —
    an append-only, **PII-free**, hash-chained ledger that is simultaneously the audit trail and the
    tamper-evident record: `record_redact` / `record_restore`, `verify()`, `head_digest`,
    `to_dict` / `from_dict`. Keyless SHA-256 chain by default (append-only integrity) with opt-in
    `hmac_key=` for forge-resistance. Stores only type counts, detail-stripped events, and one-way
    digests — originals and the pseudonym→original key are never recorded.

### Changed / Deprecated

- Bare `restore(text, key)` without `guard=` now emits `DeprecationWarning`; the default flips to
  `guard=True` in v0.8.0. `restore(..., guard=False)` is the explicit legacy opt-out (no warning);
  `restore(..., guard=True)` behavior is unchanged.

## v0.7.17 — typed pseudonym output (compliance audit)

Exposes detection-time PII types on the pseudonym-LLM path so audit records match the
SSOT `redact(with_types=True)` path exactly. Pure-Python; no detection or Rust change.

### Added
- **`PseudonymLLMResult.types`** — a `fake → PII type` mapping on the result of
  `redact_pseudonym_llm()`, using the same canonical SSOT type names as
  `redact(with_types=True)` (e.g. `bank_card`, `person`, `passport`). Covers both the
  realistic downstream fakes and the `[TYPE-NNNNN]` audit placeholders; populated
  unconditionally (empty when nothing was detected). Lets a compliance audit read entity
  types straight from detection instead of parsing placeholder prefixes — which cannot
  distinguish types that share a prefix (e.g. `passport` vs `us_passport`).
- **`StreamingRedactor.aggregate_types()`** — the accumulated `fake → PII type` map across
  all fed chunks, mirroring `aggregate_key()`.

### Internal
- `redact(with_types=True)` and `redact_pseudonym_llm` now build the type map through one
  shared `_build_type_map()` helper (no behavior change).

## v0.7.16 — streaming detect-on-emit (performance)

A pure performance optimization of the incremental `StreamingRedactor`. **No
behavior change** — streaming output is identical to before (and still equal to
batch; the stream ≡ batch fuzz oracle is the proof).

### Performance
- **`feed()` skips detection when no emit is possible.** Previously every
  `feed()` ran full detection on the whole carried buffer even when no sentence
  boundary had arrived yet, so token-by-token streaming re-detected the buffer on
  every token (work scaling with input churn). Now a cheap boundary check
  (`emit_possible`, single-sourced in the Rust core and shared by the Python and
  wasm paths) gates detection: a feed that provably can't emit returns
  immediately without detecting. Detection now runs roughly once per settled
  sentence instead of once per chunk — work scales with output. A single large
  feed that does emit is unchanged (its detection is inherent). The streaming
  perf budget gains a representative small-chunk ("dribble") metric alongside the
  existing single-feed one.

## v0.7.15 — audit hardening: fail-open + correctness fixes

A hardening release from an external audit. It closes integration fail-open
paths and correctness gaps, corrects documentation/metadata drift, and adds
regression guards. **No L1 detection-output change** — `mode="fast"` redaction
of plain text is byte-for-byte unchanged. A few integration *contracts* tighten
(see Changed); review those if you call the FastAPI middleware, the HTTP server,
or the compliance profiles directly.

### Changed
- **The HTTP server rejects a non-object `key` with 400** on `/redact` and
  `/restore`. Previously a string `key` was treated as a server-side key-file
  path (and a non-string/non-dict value errored uncontrolled); over HTTP a key
  is always an in-memory JSON object, so anything else is now a clean 400. (This
  closes a post-auth cross-session key-file disclosure/overwrite path.)
- **The FastAPI middleware fails closed on non-conforming `messages`.** A
  message that is not `{role, content: str}` — a bare string, a dict without a
  `content` key (e.g. a tool/function-call message), or list/multimodal content —
  now raises a clear `TypeError` instead of being passed through unredacted.
  (Recursive redaction of multimodal/tool-call message parts is noted as a future
  direction in `docs/integration-frameworks.md`.)
- **The strict compliance profiles (`pipl`/`gdpr`/`hipaa`) fully redact
  `phone_landline`.** It was previously left on the partial-reveal mask the strict
  profiles exist to override.

### Fixed
- **`restore` no longer double-replaces under a chained key map.** A redundant
  marker pass could rewrite an already-restored value a second time when one
  entity's original equalled another's fake (reachable only via an
  adversarial/externally-merged key map, not a single redact pass). The pass was
  fully redundant with the single-pass restore and was removed.
- **Discovery surfaces enumerate every shipped language pack and its NER model.**
  The CLI `info`/`setup`, the HTTP `/info` endpoint, and the MCP `redact_info`
  tool now derive the language list + display names from one registry source
  (previously `br` was omitted, and `de`/`uk`/`in` were mislabelled "regex only"
  despite shipping spaCy models).
- **HIPAA Safe Harbor metadata enumerates all 18 categories** (the set was
  labelled "18" but held 17 — the health-plan-beneficiary category is now present
  as a recognized category).

### Docs / honesty
- Corrected `seed=` → `salt=` in examples across the docs (the parameter was
  renamed to `salt` in v0.6.8); the doc-example test harness now scans `docs/`
  pinned blocks, not just the README.
- Corrected a misleading comment that called the MCP redact tool's default salt
  "deterministic" — an absent salt already uses a fresh CSPRNG per call; the
  explicit default is defense-in-depth, not a leak fix.
- Refreshed stale deprecation version targets in the streaming module docstrings.

### Internal
- Spec modules are auto-discovered, so a newly added language/type pack cannot
  silently fail to register.
- Added regression guards: the PRvL-Gold benchmark floors are pinned to the Gold
  grade (was below Bronze); detector confidence-floor invariants; a Python↔Rust
  PEM-ceiling constant parity check; `StreamingRedactor.export_state` completeness;
  cross-message / cross-leaf alias-key consistency; and a pyproject↔Cargo↔package
  version-parity check.

## v0.7.14 — PII-leak hardening + streaming cross-sentence correctness

A security and correctness release: a batch of PII-leak and restore fixes, plus
streaming detection that now matches batch for evidence-gated quasi-identifiers.
**This release changes detection output** (see Changed) — review before upgrading
if you pin on exact redaction results.

### Changed
- **Evidence-gated quasi-identifiers are corroborated only by person-identifying
  PII.** A region / occupation / condition / hobby candidate is no longer promoted
  to redaction just because a *technical* PII (a URL token, IP address, JWT, API
  key, MAC) sits nearby — a URL near a district is not evidence the district is
  someone's home. Person-identifying PII (phone, person, email, national IDs,
  address, …) and contextual cues still corroborate. A precision improvement:
  fewer false positives on bare quasi-identifiers.
- **Streaming detection now matches batch for cross-sentence evidence.** The
  incremental `StreamingRedactor` carries a bounded context window (±128 chars: a
  left-context overlap plus a forward hold-back) and detects once over it, so an
  evidence-gated candidate whose corroborating cue/PII lands in an adjacent chunk
  or sentence is classified the same way batch redaction would classify it. The
  one residual is a single entity larger than the streaming buffer — a documented
  bounded-memory limit.
- **Chinese numeric identifiers (phone, ID number) are detected regardless of the
  requested language.** These patterns are language-neutral; they previously
  required `lang` to include `zh`. Locale-specific Chinese patterns (names,
  addresses, etc.) stay language-gated.

### Fixed
- **Structured redaction no longer leaks** a headerless-CSV first row or block-form
  JSON content.
- **`redact_body` fails closed** on non-string fields instead of returning them
  un-redacted.
- **Restore is collision-resistant** (not collision-proof — masked-strategy cross-salt
  isolation remains a known, tracked gap): purely-numeric restore keys are digit-bounded
  so a fake is not matched inside a longer number; a bare marker character following a
  key no longer triggers double-replacement; and the realistic faker re-rolls off
  every entity's original, so one fake does not expose another real value.
- **A container entity stays whole** when an interior self-reference overruns it —
  no unredacted head fragment leaks.
- **Streaming carries multi-line SSH/PEM private keys whole** (the key head is never
  emitted before its `END` line) and, via the cross-sentence rework above, carries
  evidence-gated candidates together with the evidence that fired them.
- **`StreamingRedactor` preserves its in-flight buffer** across `export_state` /
  `from_state`.
- **The ollama adapter recovers every occurrence** of a repeated entity, not just
  the first; a failed ollama request never logs the raw prompt.
- **The MCP server defaults to a strong random salt**, so pseudonym codes are not
  grid-searchable when no salt is supplied.

### Added
- **International ID compliance reporting.** Japanese, Korean, German, UK, Indian,
  and Brazilian national/health IDs (My Number, RRN, tax ID, NHS number / NINO /
  postcode, Aadhaar / PAN, CPF / CNPJ) are reported with the correct sensitivity
  and GDPR / HIPAA flags. (These were already redacted; this corrects the
  compliance-report metadata, which previously understated them.)
- **`redact_pseudonym_llm` accepts pre-detected entities** (`_pre_detected`),
  enabling detect-once streaming.
- **A re-identification evaluation benchmark** (closed-world zh + en persona
  fixtures) under `tests/benchmark/`, off by default.

### Internal
- A language-neutral evidence-detector framework plus a word-boundary candidate
  scan. (English free-text detection was evaluated against the re-identification
  eval and not shipped; the framework is in place for future language work.)
- Restore marker-alternation dedup; `language_neutral` is the single pattern-load
  gate.
- The Hugging Face Space demo deploy is a standalone workflow, decoupled from
  releases.

## v0.7.13 — Faker fail-closed + crate-publish recovery

A bug-fix release. The `date_of_birth` realistic faker could crash redaction on
date forms it cannot synthesize; it now fails closed. Also restores the
crates.io publish that the v0.7.12 pipeline missed. **No detection-output
change.**

### Fixed
- **`date_of_birth` realistic faker no longer crashes on dates it can't fake.**
  The detector matches year-month (`生日2000年1月`), 2-digit years, and
  Chinese-numeral months (`生日三月`, `出生于十一月十五日`), but the date-noise
  faker only shifts a full Y-M-D date. Previously an unfakeable match exhausted
  the re-roll loop and raised `ValueError` in realistic / `redact_pseudonym_llm`
  modes. Now any realistic faker that cannot produce a unique non-identity fake
  **fails closed to a pseudonym** — the entity stays redacted, the original is
  never echoed, and redaction never raises. Genuine faker errors (a custom
  callable that raises, an unknown built-in) still surface. Fast mode (default
  `remove`) was never affected.

### Internal
- **The Cargo workspace version is now synced from `pyproject.toml`.** `make
  sync-docs-version` (and its CI `--check`) now rewrites `[workspace.package]
  version`, closing the gap that left v0.7.12 on crates.io at 0.7.11 while PyPI
  shipped 0.7.12. crates.io skips the failed 0.7.12 and resumes at 0.7.13.

## v0.7.12 — zh quasi-identifier detection breadth + re-identification eval

Broadens Chinese quasi-identifier detection and adds a re-identification
evaluation axis. **New detection output** (region / occupation / condition /
hobby) feeds the default `remove` path; realistic-fake and pseudonym output for
existing types is unchanged. One new type (`hobby`), bringing the catalog to 63.

### Added — detection breadth (evidence-gated, Chinese)
- **Shared evidence-gated detector framework** (`evidence_detector`): cue regex +
  curated-lexicon confidence + PII-proximity, with a precision threshold and a
  first-character prefilter. New detectors instantiate it; the existing
  person/region/occupation detectors are unchanged.
- **Region detector** — bare administrative regions (not only structured
  addresses) are caught at L1, and a district match absorbs its leading
  parent-city prefix (`上海浦东新区` → one span, no bare `上海` left over).
- **Occupation detector** — bare job titles caught at L1 (honorific-guarded).
- **Condition / allergy coverage** (`medical`) — free-text conditions and
  allergies (`对X过敏`, `患有…`) beyond the structured medication pattern, which
  was also split to gate `吃了/吃的` on a drug suffix and to catch common
  suffix-less drug names (closing a `吃了<drug>` leak).
- **`hobby` type** — a re-identification quasi-identifier, default `remove`.
  Honestly *not* a GDPR special / PIPL sensitive category; included for re-id
  reduction, not compliance.

### Added — evaluation
- **Re-identification eval** (`tests/benchmark/reid_eval.py`, off by default,
  `ARGUS_REID_EVAL=1`) — a closed-world synthetic 24-persona fixture measuring
  how often an LLM re-identifies a redacted profile, plus an ablation harness to
  rank which surviving signal carries re-id leverage.

### Notes
- A `generalize` strategy and Chinese admin-region coarsening were explored,
  measured against the re-id eval, and **removed before release** — coarsening a
  quasi-identifier (district → city) did not beat full removal (tie-to-noise).
  See `docs/design-quasi-identifier-generalization.md`. The region/occupation
  detectors built alongside it were kept.
- `DetectL1Result::entities()` renamed to `layer1_and_person()` (honest helper
  name); detector lexicon loading deduped via `DetectorConfig::from_ron`.

## v0.7.11 — In-browser WASM build

Adds a WebAssembly build for fully in-browser PII redaction, plus maintenance.
**No change to Python/crates behavior** — the supporting core refactors are
parity-preserving (golden vectors byte-identical to v0.7.10); zero migration.

### Added
- **`argus-redact-wasm`** — a WebAssembly build (wasm-bindgen) exposing fast-mode
  `redact()` / `restore()` and a streaming `StreamingRedactor` (`feed`/`flush`),
  for browser + Node, all 8 languages, all built-in types + strategies. Shipped
  as the `pkg/` artifact on the GitHub release (not published to npm). Output is
  byte-identical to the native fast-mode engine (same detection, realistic fakes,
  and pseudonym codes). ~823 KB gzipped.

### Internal (parity-preserving, no output change)
- The last replace-path logic moved into the Rust core so the PyO3 binding and
  the WASM build share one implementation (SSOT): built-in `TypeInfo` assembly,
  the pseudonym RNG (a CPython-exact MT19937 port that removes the CPython
  `random` dependency), and the streaming carry-window state machine (the Python
  `StreamingRedactor`/`StreamingRestorer` are now thin shims). Golden vectors
  unchanged.

### Chore
- Bump `actions/checkout` to v7.0.0 and `taiki-e/install-action` to v2.82.2.

## v0.7.10 — Detection-correctness closeout

A focused follow-up to v0.7.9 that closes three detection-correctness gaps from
the v0.7.9 audit and folds in maintenance quick-wins. **Detection output changes
for English person names by design** (the golden vectors were regenerated); all
other detection output is unchanged from v0.7.9.

### Detection correctness (output intentionally changes)

- **No leading-slice leak when an entity contains a self-reference.** A
  non-priority entity (organization, address) that wholly contains an interior
  self_reference is now redacted whole; previously the container's leading slice
  could leak (e.g. zh `自我管理咨询有限公司` → `自我[ORG]`). The contained
  self_reference yields to its container.
- **Streaming no longer splits an entity at a chunk boundary.** `StreamingRedactor`
  carries a trailing window across the buffer force-flush, and no longer treats a
  `.` inside an email/host (or a trailing ambiguous `.`) as a flush point — so an
  entity straddling a chunk boundary is caught whole next round instead of leaking
  a raw fragment. CJK boundaries and `\n` are unchanged.
- **English person detection is evidence-gated.** A bare `Capitalized Surname`
  pair is no longer auto-redacted; it must be corroborated — a known given name,
  a title (Mr/Dr/…), proximity to other PII, or a pool-independent "name-like"
  leading token (alphabetic, not a common English word). This recovers precision
  on noisy prose (drops `Central Park`-style false positives) while keeping the
  recall trade origin-neutral: the name-like signal recovers non-Anglo full names
  (Marco Rossi, Wei Chen, D'Andre…) the US given-name pool misses, rather than an
  Anglo-biased gate. zh person detection already used this evidence model.

### Maintenance

- **Quick-wins:** corrected the api-reference note on fast-mode person detection;
  moved key-file loading out of the pure layer into glue (pure `restore` is now
  I/O-free); scrubbed the Layer-3 failure log to the exception type only (no
  traceback / input fragment); broke the registry↔replacer import cycle via a
  leaf module.
- **Mutation testing extended to the detection core.** `make mutants-core` now
  covers normalize / redact_l1 / person_en / person_zh / patterns; genuine
  surviving mutants were killed with Rust unit tests.

### Honest note

The English evidence-gate recovers person precision on the Kaggle PIILO
real-essay set (`fast`-mode 67.2% → 71.6%) for a small recall trade
(31.7% → 29.8%). The
benchmark precision understates the gate: a large share of the remaining "false
positives" are real names the value-exact benchmark counts as errors
(whitespace/zero-width mismatches, or non-PII famous-name citations the gold
does not label). The dominant recall ceiling is surname-pool coverage (non-Anglo
surnames not yet pooled), not the gate. ai4privacy (no person type) and the
Chinese suite are unchanged; English benchmarks were re-run — see
[docs/benchmark-report.md](docs/benchmark-report.md).

## v0.7.9 — Hardening

A security and detection-correctness hardening release. **This is an
intentional bit-identity departure from v0.7.8**: v0.7.9 changes detection
output by design (new card families, Unicode normalization, recall work), and
the golden vectors were regenerated to match. Pin v0.7.8 if you depend on
byte-for-byte v0.7.8 output; otherwise upgrade for the broader coverage and the
fail-closed defaults below. This realignment is per the design spec.

### Security / fail-closed

- **Fail-closed detection layers.** A requested layer that is unavailable no
  longer silently degrades:
  - `mode="ner"` raises `LayerUnavailableError` when no NER model is installed
    (previously fell back to L1 silently).
  - `mode="auto"` emits a warning and reflects the missing layer in status when
    L2/L3 are unavailable, and continues with the layers it has.
  - New `strict=` parameter on `redact()` (default `False`): `strict=True`
    turns the `auto`-mode degradation warnings into raised errors, for callers
    that must not ship partial coverage.
- **Unknown `lang` raises** `ValueError` instead of silently treating a typo'd
  language code as "no language" (fail-closed input validation).
- **Missing `_core` extension raises** at `redact()` time rather than producing
  unredacted output — a missing/broken native extension can no longer
  fail open.
- **HIPAA profile redacts ≥ default.** Dropped the prior under-redacting
  whitelist; the `hipaa` profile now redacts at least as much as `default`.
- **Ollama egress guard.** A non-loopback `OLLAMA_HOST` ships raw,
  pre-redaction text off the box; it is now default-denied and requires an
  explicit `ARGUS_ALLOW_REMOTE_OLLAMA=1` opt-in (which also warns, naming the
  remote host).
- **CLI key-file hardening.** Input reads use `O_NOFOLLOW` (refuse symlinks),
  and key-bearing output files are written with mode `0o600`.
- **Rust `MAX_INPUT_SIZE` cap.** The core enforces an input-size ceiling and
  fails closed on the pattern scan rather than attempting unbounded work.
- **Low-entropy salt warning.** A salt with insufficient entropy now warns
  (a salt-keyed KDF strengthening is deferred — see Known limitations).

### Detection correctness (output intentionally changes)

- **American Express / Diners Club cards** are now detected (Luhn floor lowered
  to 13 digits, broadened card regex).
- **Combining-mark normalization.** `normalize_text` folds combining marks
  (offset-mapped so spans map back to the original text), and person detection
  now runs on the normalized text with spans mapped back — closing a class of
  diacritic-based evasions.
- **Full Unicode confusables.** A generated confusables table
  (Latin / Cyrillic / Greek / Coptic, parity-gated) replaces the prior partial
  homograph defense.
- **Context-heuristic gate fix.** Checksum-validated matches (e.g. Luhn,
  MOD11-2) are no longer suppressed by adjacent context heuristics.
- **Recall improvements.** Unicode-aware English tokenizer; grown en/zh surname
  pools for non-Anglo names (parity-gated); a zh "surname + 3 characters" cap.
- **zh org/school regex linearization.** Atomic suffix groups plus a lowered
  backtrack limit for the Chinese organization/school patterns (ReDoS
  hardening).
- **CJK-digit homograph fix.** A lone CJK-digit homograph is no longer folded
  into an adjacent ASCII PII run, closing an adjacency leak.

### Honest note

Recall improved broadly, with a precision tradeoff on noisy English prose. On
the Kaggle PIILO real-essay set, `fast`-mode person-name recall rose
(2.9% → 29.8%) while precision dropped (90% → 69%) as the broader detection
adds false positives on free-form text. Benchmarks were re-run on v0.7.9; see
[docs/benchmark-report.md](docs/benchmark-report.md) for the full matrix and
reproduction commands.

### Known limitations

- **Cross-salt isolation** holds for **pseudonymized** values but **not for
  masked** values: masked outputs are deterministic codes, so the same masked
  input yields the same masked output across salts. An LLM-roundtrip-safe,
  salt-keyed masking scheme is deferred.

## v0.7.1 – v0.7.8 — Rust core migration

The v0.7.x line moved the detection/redaction hot path from Python into the
`argus-redact-core` Rust crate, in steps. Each release was locked to
**bit-for-bit identical output** by golden-vector + KDF-replay parity tests —
the Python API was unchanged throughout, and Python users needed no migration
(`pip install -U`).

- **v0.7.8 — Tier-1 close-out (100% Rust):** the L1 hot path is fully in Rust;
  the Python entity merger fork was closed via
  `_core.merge_entities_with_text`.
- **v0.7.7 — Rust L1 redact/restore engine:** the redact/restore engine moved
  to Rust.
- **v0.7.6 — zh + en person scoring → Rust.**
- **v0.7.5 — Faker-registry / crypto SSOT collapse:** closed the cleanup arc.
- **v0.7.4 — Zero-debt cleanup:** the Python redact path became a thin shell
  over the core.
- **v0.7.3 — Replace / Restore / Fakers engine → Rust.**
- **v0.7.2 — Detection normalization → Rust.**
- **v0.7.1 — Patterns + Validators → Rust SSOT.**

## v0.7.0 — 2026-06-15 — Core Split

### Changed

- The Rust core is now a **Cargo workspace** with two crates:
  - `argus-redact-core` — pure-Rust algorithms (regex matching, entity merging,
    restore, pseudonym derivation), no PyO3. **Published to crates.io.**
  - `argus-redact-py` — the PyO3 binding (`_core` extension module), the wheel
    artifact (`publish = false`).
  The pseudonym RNG is bridged via a `RandomSource` trait so the core stays
  PyO3-free; the binding implements it over Python's `random.Random` / `secrets`.
  Output is **bit-for-bit identical** to v0.6.12 (locked by golden-vector + KDF
  replay tests).

### Added

- `argus-redact-core` on crates.io — the detection/redaction primitives are now
  consumable from any Rust project (and the foundation for future iOS / Android /
  WASM builds). Lockstep-versioned with the Python package.
- `docs/security.md` — new "Cloud-LLM pipeline" threat-model section: what
  pseudonymization does and does not buy you against an adversarial LLM provider,
  with explicit wording constraints (pseudonymization ≠ anonymization under
  GDPR / PIPL).
- CI: sdist install gate (builds + installs from sdist in a fresh venv, catches
  workspace path-dependency vendoring bugs), pure-Rust `cargo test -p
  argus-redact-core`, and a member-level `Cargo.lock` shadow guard.

### Compatibility

- **No Python API change. Python users: zero migration — `pip install -U`.**
  The `_core` module name and `.so` filename are preserved; the public API is
  frozen at v0.6.10 and unchanged.
- New: Rust consumers can depend on `argus-redact-core` from crates.io.

## v0.6.12 — 2026-06-15 — zh L1 Coverage (HK/Macao permits + housing fund)

### Added

Three new zh PII types closing L1 fast-mode coverage gaps reported by a
downstream privacy-gateway consumer:

- `eep` — **往来港澳通行证** (Exit-Entry Permit for Travelling to/from HK and
  Macao; mainland residents → HK/Macao). `C` + 8 digits, or (since
  2018-12-03) `C` + 1 letter (I/O excluded) + 7 digits. `sensitivity=4`,
  `strategy=remove`.
- `hrp` — **港澳居民来往内地通行证 / 回乡证** (Mainland Travel Permit for
  HK/Macao Residents; HK/Macao residents → mainland). `[HM]` + 8 digits,
  with an optional 2-digit renewal-count suffix. `sensitivity=4`.
- `housing_fund` — **公积金账号** (housing provident fund account).
  Context-anchored only (`公积金账号/账户` + digit run) because account
  formats vary by city with no national standard. `sensitivity=3`.

All three are **context-anchored** (the keyword is baked into the regex with
a named capture group) because none carries a public checksum — the anchor,
not a check digit, controls false positives. Bare formats (e.g. a stray
`C12345678` with no permit keyword nearby) are deliberately **not** matched.
The two permits are direction-opposite documents with distinct prefixes
(`C` vs `[HM]`) and are kept as separate types — a `C`-prefixed string is
never typed as `hrp`, and vice versa.

### Notes

- Detection lives in both `lang/zh/patterns.py` (runtime fast-mode list) and
  the `specs/zh.py` registry (catalog/fixtures/metadata); the two regexes
  are byte-identical.
- `mode="ner"` does not add coverage for these types (HanLP MSRA is PER/LOC/ORG
  only) — they are L1-regex types.
- For PII with no national format (e.g. housing fund in cities argus does not
  cover), tenants can add custom patterns downstream.

### Compatibility

- No breaking changes. Purely additive detection. No Python API change.

## v0.6.11 — 2026-06-04 — Adapter Surface

### Added

- `argus_redact.compose.register_pii_type` — public re-export of
  `argus_redact.specs.registry.register`. Adapter authors can register
  custom PII types at runtime; the type then flows through `redact()` /
  `restore()` round-trip with stable pseudonyms.
- `argus_redact.compose.PIITypeDef` — public re-export of the type-definition
  dataclass.
- `argus_redact.compose.PatternMatch` — public re-export of the entity-result
  dataclass used by the `_pre_detected=` adapter hook.

  All three primitives were already importable from internal locations
  (`argus_redact.specs.registry`, `argus_redact._types`) and stable since
  v0.6.5 / v0.6.6 / v0.6.8 respectively. v0.6.11 attaches Layer 2 best-effort
  SLA — signatures may evolve in minor releases with a deprecation cycle.
- `tests/architecture/test_compose_signatures.py` — Layer 2 best-effort
  signature snapshot. Drift = update snapshot + note Layer 2 evolution
  in next release's CHANGELOG (not a major-version requirement).
- `tests/core/test_redact_return_shapes.py` — locks `redact()` return-shape
  precedence: `report > detailed > with_types > default`.
- `docs/recipes/writing-an-adapter.md` — full PresidioBridge-style adapter
  tutorial, including the `_pre_detected=` stability promise.

### Fixed

- Full-FF salt (`b"\xff" * 32`) no longer raises `OverflowError`. Modular
  arithmetic on the `(pseudo_seed_int + _type_seed_offset)` sum (applied
  at all three `PseudonymGenerator` construction sites) keeps the u64
  conversion safe. No observable behavior change for non-saturated salts.
- `redact()` return-shape precedence locked across `with_types` / `detailed`
  / `report` flag combinations. Dispatch refactored to a single ordered
  if/elif chain. Observed precedence already matched the spec; refactor
  is non-behavioral.
- `tests/security/property/test_state_round_trip.py` hypothesis flake
  resolved by filtering the chunks strategy through `scan_for_pollution()`
  (the same check `StreamingRedactor` enforces in `strict_input=True`
  mode). The bit-equality assertion is preserved; only the input domain
  was narrowed to match the production contract.

### Internal

- 2 new KDF replay vectors covering full-FF salt and 10KB single-entity
  input (`tests/security/test_pseudonym_chain_replay.py`).
- `glue/redact.py` return-shape dispatch refactored to a clean if/elif
  chain (one branch per precedence level, each commented with its flag
  combination).

### Stability promise

- `_pre_detected=` kwarg on `redact()` remains private but **stable through
  v0.6.x and v1.0** (no rename, no removal). If a public `pre_detected`
  (no underscore) ships in v1.1+, it will land with a deprecation cycle.
  Adapter authors using `_pre_detected=` today are safe through the v1.0
  freeze.

### Compatibility

- No breaking changes. All adapter primitives are pure re-exports; the
  underlying APIs at `argus_redact.specs.registry` and `argus_redact._types`
  remain importable.
- Test count: 1936 (v0.6.10) → 1958 (+22 across the 6 commits).

## v0.6.10 — 2026-06-04 — Pre-1.0 Subtract + Hardening

### Removed

- `RedactMiddleware` (was a no-op stub — `__init__` only, no `__call__`).
  Use `redact_body` endpoint helper from
  `argus_redact.integrations.fastapi_middleware` (already the recommended
  path; see module docstring).
- `argus_redact.glue._streaming_buffer` and its `_StreamingBuffer` class
  (private; replaced by StreamingRestorer buffer logic in v0.5.x).
- `argus_redact.pure.pseudonym.generate_pseudonym()` standalone function
  (private; duplicated `PseudonymGenerator` class API). The class is
  unchanged.

### Deprecated

- `from argus_redact import StreamingRedactor` now emits `DeprecationWarning`.
  Canonical path: `from argus_redact.compose import StreamingRedactor`. The
  top-level symbol still resolves (lazy via PEP 562 `__getattr__`); removal
  deferred to v1.0.

### Hardened

- Server `/restore` bearer comparison now uses `secrets.compare_digest`
  (constant-time, closes the timing side-channel).
- New `argus_redact._safe_io.safe_read_text` mirrors `safe_write_text` —
  POSIX `O_NOFOLLOW` on key-file + config-file read paths
  (`cli/main.py`, `glue/redact.py`, `pure/restore.py`).
- `demo/app.py` `DEMO_SALT` now carries an explicit warning comment
  pointing at `secrets.token_bytes(32)` for production deployments.
- `.github/workflows/release.yml` manylinux + musllinux x86_64 containers
  pinned to digests (replacing `:latest`) — closes the quay.io
  `manifests/latest` resolution endpoint as a release-blocking surface.
  aarch64 rows continue using maturin-action's default GHCR cross-images.

### Added (CI guards)

- `tests/architecture/test_frozen_api.py` — Layer 1 signature lock for
  v1.0 freeze. 7 function signatures + 3 exception-class parent chains;
  drift requires a major version (v2.0+).
- `tests/security/test_pseudonym_chain_replay.py` — KDF replay vectors.
  Locks the SHAKE-256 / HMAC derivation chain across releases (12
  vectors covering all 8 PII types + zh/en edges).

### Internal

- `argus_redact._core_loader.py` consolidates 4 duplicated
  `try: from argus_redact import _core` blocks across pure/glue modules.
- `pure/replacer.py` magic numbers extracted to module constants
  (`_CIRCLED_DIGITS`, `_MAX_NUMERIC_COLLISION_SUFFIX`,
  `_TYPE_SEED_OFFSET_MOD`, `_DEFAULT_REDACT_LABEL`).
- `glue/redact.py` telemetry: `layer_1b_person_en_ms` merged into
  `layer_1b_person_ms` (layer-level aggregation only; lang-suffix variant
  removed).

### Compatibility

- Top-level `StreamingRedactor` symbol still resolves; warning only. No
  caller code stops working in v0.6.10. Removal scheduled for v1.0.
- Internal-only removals (`_StreamingBuffer`, `generate_pseudonym`):
  blast radius zero (private symbols, never in `__init__.py`).
- `RedactMiddleware`: callers using it got no redaction anyway (no-op
  stub); `redact_body` endpoint helper is the working path.

## v0.6.9 — 2026-06-01 — Compose Helpers Ship for Real

### Features

- `compose.prompt_anchor(key, lang) -> str` — real implementation. Returns a
  multi-line system-prompt addendum (detailed 3-rule template, zh + en)
  asking the LLM to preserve redaction placeholders verbatim. Empty key
  returns empty string. Snapshot-tested.
- `compose.expand_aliases(key, lang) -> dict` — real implementation. Returns
  a copy of `key` with surname+title composite aliases added for each
  Person entry (P-NNNNN prefix). 5 zh titles (先生/女士/总/老师/医生),
  5 en titles (Mr./Mrs./Ms./Dr./Prof.). Handles compound zh surnames
  (欧阳/司马/...) and multi-token en names with trailing initials. Original
  dict not mutated. Alias direction: alias → original (single-pass restore).
- New recipes: `docs/recipes/compose-prompt-anchor.md`,
  `docs/recipes/compose-expand-aliases.md`.

### Chores

- Refreshed `tests/benchmark/baseline.json` (ubuntu-latest runner image
  20260525.161.1 drift). PR #16 perf gate unblocked.
- Merged dependabot PR #16: `docker/setup-qemu-action` bumped from 4.0.0
  to 4.1.0 SHA pin in `.github/workflows/release.yml`.

### Compatibility

- No breaking changes.
- Both compose helpers replace v0.6.7 stubs (NotImplementedError → real).
  Signatures unchanged.

## v0.6.8 — 2026-06-01 — API Surface SSOT

### Breaking changes

- **`seed=` keyword removed from all 9 public entry points.** Use `salt=` instead.
  Canonical type: `salt: int | bytes | None` (int coerced internally to 8-byte BE).
  Affects: `redact`, `redact_pseudonym_llm`, `StreamingRedactor`, `redact_json`,
  `redact_csv`, `RedactRunnable`, `RedactTransform`, `PresidioBridge.redact`,
  `redact_body`. CLI `--seed N` flag unchanged.

  Migration: `grep -rn "seed=" your_code/ | xargs sed -i 's/seed=/salt=/g'`

### Features

- 3 new PII types registered with default strategies: `phone_landline`
  (`mask`, prefix `LL`), `date` (`remove`, prefix `DATE`), `url` (`remove`,
  prefix `URL`).
- `PIITypeDef.strategy` is now the runtime single source of truth. The
  parallel `DEFAULT_STRATEGIES` dict in `pure/replacer.py` is removed;
  `replace()` reads strategy directly from the type registry via a new
  `_resolve_default_strategy()` helper. Per-language test (zh + en + shared)
  replaces the previous zh-only drift guard.
- Public `redact()` gains a new private kwarg
  `_pre_detected: list[PatternMatch] | None = None`. Integration adapters
  (e.g., `PresidioBridge`) pass pre-detected entities through this hook,
  inheriting all pipeline guarantees (MAX_INPUT_SIZE / `isinstance(text, str)` /
  profile / telemetry / normalization / `types` filter / key persistence).
  The kwarg is underscore-prefixed and NOT part of the public stability
  contract.
- `PresidioBridge.redact()` refactored to call `argus_redact.redact()` via
  the new hook — no longer reaches into `pure.merger` / `pure.replacer`.

### Docs

- `README.zh.md` brought to 1:1 parity with `README.md` — 5+ previously
  missing sections added (North Star, Detection accuracy, Risk Assessment
  CLI, Security, Contributors, plus full Documentation table). Pinned code
  blocks in zh README are enforced by `tests/test_readme_examples.py`.
- `README.md` link "All 52 types" → "All PII types" (drops drift-prone
  count).
- `README.md` "PIPL ~85%" → "Meets PIPL Art.28 sensitive PII categories"
  (qualitative wording aligned with README.md:305 existing claim).

### Compatibility

- **Breaking**: `seed=` keyword. Migrate to `salt=`.
- No public symbol additions to `argus_redact.*` top-level.
- `_pre_detected` is private (underscore-prefixed). Not documented in
  api-reference.md. May evolve.
- `DEFAULT_STRATEGIES` dict removed — was an internal `pure/replacer.py`
  module attribute; downstream code reading it directly will break.
  Use `argus_redact.specs.registry.lookup(type)[0].strategy` instead.

## v0.6.7 — 2026-06-01 — Layer Codification

### Features

- New `argus_redact.compose` namespace consolidates the Layer 2 public surface:
  - `StreamingRedactor` / `StreamingRestorer` (re-exported from `argus_redact.streaming`)
  - `redact_pseudonym_llm` (re-exported from `argus_redact.glue.redact_pseudonym_llm`)
  - `prompt_anchor(key, lang)` — stub raising NotImplementedError; full implementation ships in v0.6.9
  - `expand_aliases(key, lang)` — stub raising NotImplementedError; full implementation ships in v0.6.9
- Top-level `argus_redact.{StreamingRedactor, redact_pseudonym_llm}` aliases remain functional (no DeprecationWarning until v0.6.10). `StreamingRestorer` is reachable only via the new compose namespace — its first public path.

### Tooling

- New `tests/architecture/test_layer_purity.py` — AST guard ensuring `src/argus_redact/pure/` never imports network / subprocess / LLM clients / higher-layer modules. The Layer 1 frozen-at-1.0 promise is now mechanically enforced.
- `src/argus_redact/__init__.py` `__all__` annotated with inline Layer 1 / Layer 2 / Compliance metadata / Type aliases / SSOT / Version section dividers.
- `src/argus_redact/glue/redact.py` consumes the `layers.py` SSOT constants (`LAYER_REGEX` / `LAYER_NER` / `LAYER_SEMANTIC`) instead of raw integer literals.

### Fixes

- `scripts/sync_docs_version.py` no longer requires Python 3.11 — replaced `tomllib` import with a regex on `pyproject.toml`. (v0.6.6 CI failure on py3.10.)

### Docs

- `docs/architecture-layers.md` and `docs/architecture.md` now cross-reference each other, disambiguating the three coexisting "layer" taxonomies (public Primitive/Compose/Downstream vs. internal Pure/Impure/Glue vs. detection-pipeline L1/L1b/L2/L3).
- `docs/known-issues.md` updated: compose layer status flipped from "v0.7+" to "namespace stubs since v0.6.7; helpers ship v0.6.9".

### Compatibility

- No API removals. No renames. No breaking changes.
- New importable symbols: `argus_redact.compose.{StreamingRedactor, StreamingRestorer, redact_pseudonym_llm, prompt_anchor, expand_aliases}`.

## v0.6.6 — 2026-05-31 — Reader Contract

### Security

- `RestoreRunnable` / `RestoreTransform` raise `SessionStateError` when paired
  redact runnable has no key. Previously returned text unchanged — masked
  the multi-tenant cross-session leak vector. (audit HIGH-1, HIGH-2)
- Strip dead `_current_key` ContextVar machinery from `integrations/langchain.py` —
  class docstring no longer claims thread-safe-via-contextvars.

### Docs

- README hero example switched to `张三的电话+身份证号` (was `王五在协和医院` which
  triggered detector Person+Org merge boundary). Default fast-mode behavior, no
  NER dep, three entity types. Pin-tested. (audit HIGH-3)
- `0% PII leak` headline rewritten to list actual PRvL LLMs (GPT-5 /
  Claude-Opus-4.5 / Gemini-2.5-Pro / GLM-4.5) and disclose 96%/Bronze cell.
  (audit HIGH-4)
- ai4privacy numbers regenerated on 0.6.6 baseline (fast + ner, 500 samples;
  auto mode skipped on the maintainer's host — see notes in result JSON).
  Results committed under `tests/benchmark/results/`; `docs/benchmark-report.md`
  is the single source of truth. (audit HIGH-5)

### Tooling

- New `tests/test_readme_examples.py` — every `<!-- pin -->` ```python``` block
  in README.md / README.zh.md is exec'd in CI; mismatch fails.
- New `scripts/sync_docs_version.py` + `make sync-docs-version[-check]` —
  single-source version strings across pyproject / __init__.py / README / docs;
  CI guards against drift on every PR.

### Compatibility

- New exception `argus_redact.SessionStateError(RuntimeError)`. Downstream
  callers of `RestoreRunnable` / `RestoreTransform` that relied on silent
  no-op on unset key should construct one pair per logical session, or
  catch `SessionStateError`.
- No API rename; no removed symbols.
