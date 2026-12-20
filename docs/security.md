# Security model

argus-redact's threat model and the cryptographic guarantees it makes (and
those it deliberately does not).

## Threat model

argus-redact runs locally. The threats it defends against are:

1. **PII leakage to the LLM**: anything the library returns as `downstream_text`
   must contain no original PII the library detected.
2. **De-anonymization of redacted output**: an adversary who observes one or
   more `(fake, original)` pairs (e.g. recovered from a leaked log) must not
   be able to recover the rest of the originals from the redacted output.
3. **Cross-tenant linkage**: two tenants of a multi-tenant deployment using
   different salts must not have their fake values collide.
4. **Audit-trail integrity**: the `key` dict returned alongside redacted
   output is the canonical fake → original mapping; restoration via that
   dict must not require re-deriving fakes.

argus-redact does NOT defend against:

- A locally-rooted attacker with read access to the salt or in-process memory.
  The salt is the cryptographic root of trust; if it leaks, everything
  derivable from it leaks.
- Statistical re-identification from quasi-identifiers retained by design
  (e.g. `mask` strategy keeping 7 of 11 phone digits visible). Use compliance
  profiles (`profile="pipl"` / `"hipaa"`) to harden these defaults.
- Side channels (timing, memory, logs the caller writes themselves).
- Re-identification by a cloud LLM provider from residual signal (writing
  style, accumulated content, rare attributes) — see "Cloud-LLM pipeline" below.

## Cloud-LLM pipeline: what redaction does and does not buy you

The threat model above covers whether the redaction itself is cryptographically
sound. This section covers a different question: when you send redacted text to a
**cloud LLM provider**, what does the provider learn?

### Preferred wording (and avoided wording)

Under GDPR (Recital 26) and China PIPL (Art. 4, 73), pseudonymized data is still
personal data — pseudonymization is NOT anonymization. So argus-redact does not
claim, and downstream products built on it should not claim:

- ❌ "anonymous" / "匿名"
- ❌ "trust no one" (as a guarantee of un-identifiability)
- ❌ "no personal data is sent to the LLM"

What is accurate:

- ✅ pseudonymization is a technical safeguard
- ✅ re-identification keys (salt + key dict) stay on the device
- ✅ structural / explicit identifiers (names, phones, IDs, addresses) are removed
  from what leaves the device in the clear

### Design goal

argus-redact minimizes the trust you must place in the provider: real names,
locations, and IDs never leave the device in the clear, and the keys to restore
them stay local. It does NOT make you anonymous — accumulated content, writing
style, and rare attributes can still enable inference. Route the most sensitive
content to an on-device model.

### What the provider can and cannot learn

| Threat | Defended? | Note |
|---|---|---|
| Provider stores conversations | ✅ | stores placeholders; structural PII pseudonymized |
| Provider trains on conversations | ✅ | training data is placeholders |
| Provider insider / breach reads logs | ✅ | sees placeholders |
| Regulatory data seizure | ✅ | seized data is placeholders (salt + key stay local) |
| Naive lookup linkage (plaintext name → DB) | ✅ | plaintext identifiers never leave the device |
| Cross-session identity linkage | ⚠️ | use per-session salt; accumulated corpus can still be re-segmented by stylometry |
| Quasi-identifier inference (age + occupation + city → narrow cohort) | ⚠️ | partially mitigated by detecting + removing quasi-identifier types; the *combination* of residuals can still narrow a cohort, so not eliminated |
| Stylometry / authorship fingerprint | ❌ | not defended; salt rotation does not touch this channel |
| Semantic content leakage ("P-12345 mentions diabetes") | ❌ | retained by design (it is the utility); use an on-device model |
| Rare-attribute single-out (rare condition + city + age band) | ❌ | population size is the anonymity source; rare attributes remove it |
| LLM active inference (provider runs a model to re-identify) | ❌ | raises cost, does not prevent |

See the **Threat model** section above for the cryptographic guarantees on the
redaction itself.

## Salt handling (v0.6.1+)

Realistic-strategy fake derivation uses **HMAC-SHA256** keyed by the salt the
caller provides, with the entity's `(type, value)` as the message:

```
master_key = HMAC-SHA256(salt, type + ":" + value)         (32 bytes)
fake_bytes = SHAKE-256(master_key)                         (extendable)
fake_value = faker_reserved(value, ShakeRng(fake_bytes))
```

Properties:

- **Full-salt entropy preserved**: the caller's full salt bytes flow into the
  HMAC. Pre-v0.6.1 truncated to 8 bytes (≈63-bit effective entropy); fixed.
- **Forward-secure mapping**: knowing a `(fake, original)` pair does not let
  an attacker recover the salt without brute-forcing HMAC-SHA256.
- **Process-stable**: identical `(salt, type, value)` produces an identical
  fake regardless of which process / Python interpreter runs the redaction.
  Pre-v0.6.1 used `hash(entity_type)` which was randomized per-process via
  PYTHONHASHSEED; fixed.

## Salt sources, in priority order

The realistic / pseudonym-llm path resolves the salt as follows:

1. **Explicit `salt=<bytes>`** kwarg: used verbatim. Recommended; preserves
   full entropy.
2. **Explicit `salt=<int>`** kwarg: encoded as 8-byte big-endian (provides
   64-bit entropy — lower than a full byte salt).
3. **`ARGUS_REDACT_PSEUDONYM_SALT` env var**: bytes of the UTF-8 encoded
   string. Convenient for deployments; document the value as an operator
   secret.

If none are set, the realistic path raises `ValueError`. Pre-v0.6.1 silently
fell back to `b""` which collapsed HMAC to a deterministic public hash.

## Faker output guarantees

- **Reserved range**: realistic fakers emit only values in officially-reserved
  ranges (RFC 5737 IP, NANP 555-01XX, SSA 999-XX SSN, etc.). Not a real
  person's PII alias.
- **Identity-pass guard** (v0.6.1+): a faker can never return the input
  itself — the wrapper rolls the RNG up to 10 times to find a fake distinct
  from `value`. Pre-v0.6.1 the small reserved-name pool (10 entries each for
  zh/en) could pick the input back with ~10% probability.
- **No real common names in EN reserved pool** (v0.6.1+): `James Smith` and
  `Bob Loblaw` removed; replaced with additional Doe/Roe legal placeholders.

## Strategy reversibility

`is_strategy_reversible(strategy)` returns whether `restore()` can map the
redacted form back to the original via the key dict.

| Strategy | Reversible | Default for |
|---|:---:|---|
| `pseudonym` | ✓ | person, organization |
| `realistic` | ✓ | (pseudonym-llm profile) |
| `remove` | ✓ | id_number, ssn, address, location, ... |
| `keep` | ✓ | self_reference (whitelisted text only — see H6 fix) |
| `mask` | ✗ | phone, email, bank_card |
| `name_mask` | ✗ | (opt-in) |
| `landline_mask` | ✗ | (opt-in) |
| `category` | ✗ | (opt-in) |

Mask strategies are irreversible by design: they keep some plaintext digits
visible (`138****5678`). Use `profile="pipl"` / `"hipaa"` to override these
defaults to `remove` for stricter privacy.

## `keep` strategy whitelist (H6, v0.6.1+)

`strategy="keep"` preserves an entity's text verbatim. v0.6.1 restricts this
to a whitelist of self-reference forms — pronouns (`I` / `我` / `我们`) and
kinship phrases (`我妈` / `我老公` / ...). Any other use downgrades to the
type's default strategy with a `SecurityWarning`.

This guards against Layer-3 (LLM-driven semantic detection) misclassifying
a sensitive value (e.g. an SSN string) as `self_reference`. Pre-fix, the
keep path would emit the original verbatim into `downstream_text`.

## What is in `result.key` and `key` files

The `key` dict (returned alongside redacted text and persisted by the CLI to
`-k <path>`) maps every fake to its original. **It contains plaintext
originals.** Treat it as sensitive material:

- Never commit `key.json` to source control.
- Encrypt at rest if persisted.
- v0.6.2+ writes key files mode 0600 (POSIX) and refuses to follow symlinks
  on either the temp file or the final target during atomic-replace.

## What is in `StreamingRedactor.export_state()`

v0.6.2+ omits the salt by default. Caller holds the salt out-of-band and
passes it to `from_state(state, salt=...)` on resume. Pass `include_salt=True`
to `export_state()` for v0.6.0/v0.6.1-shaped output — deprecated (it emits a
`DeprecationWarning`) and slated for removal in a future release; no removal
version is scheduled. Even with the salt out of the dict, `accumulated_key`
still carries plaintext originals — encrypt the serialized state at rest.

## Server deployment

`argus_redact.server.create_app()` refuses to start when `ARGUS_API_KEY` is
unset. Pass `allow_no_auth=True` (CLI: `argus-redact serve --insecure`) to
opt out for local development; a `SecurityWarning` is emitted in that case.
The `/restore` endpoint exposes PII recovery — running it open to the
network is unsafe.

## MCP token store

`argus_redact.integrations.mcp_server` keeps a process-scoped store keyed by
128-bit `secrets.token_urlsafe(16)` tokens. The raw key never enters the LLM's
context — the `redact` tool returns only the token.

Each entry retains three things plus a timestamp:

- **the key dict** — fake → original. The sensitive item; it is what `restore`
  substitutes with.
- **the anchor** — the per-call nonce and pseudonym scope, so the `restore` tool
  can run the deterministic provenance + scope checks without the caller
  round-tripping them through the LLM.
- **the redacted prompt** — pseudonyms only, no originals. This is what lets the
  server run the supplementary injection heuristic (H): the check compares the
  reply against the prompt it was answering. Without the prompt retained
  server-side there is nothing to compare against and H cannot run at all.

The added items are strictly less sensitive than the key dict already in the
store, and they live under the same bounds as it:

- 5-minute idle TTL, sliding window — a successful lookup bumps the timestamp
  (`time.monotonic`, so it is robust to system clock adjustments).
- 100-entry LRU bound; the oldest entry is evicted on overflow.

Tokens are process-scoped: restarting the server invalidates all of them.

**Not implemented:** per-session binding, so that two MCP consumers of the same
server process cannot replay each other's tokens. It was floated as a v0.7
candidate and did not land in the v0.7 line; it is **not currently scheduled**.
Until it exists, treat a token as a bearer credential valid for any consumer of
that server process, and do not share one MCP server process across mutually
untrusted consumers.

## Reporting issues

Email: wangyu@go2imagination.com. Please do not file public GitHub issues
for security-sensitive findings.
