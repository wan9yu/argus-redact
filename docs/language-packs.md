# Language Packs

A language pack teaches argus-redact how to detect PII in a specific language. Each pack provides three things:

1. **Regex patterns** — deterministic patterns for that country/language (phone numbers, ID cards, etc.)
2. **NER adapter** — connects a NER model for entity recognition (person, location, organization)
3. **Semantic prompts** — instructions for Layer 3 LLM to understand language-specific PII context

You can contribute any one of these independently. A pack with only regex patterns is still useful.

### Current Status

| Language | Regex (Layer 1) | NER (Layer 2) | Install |
|----------|:---------------:|:-------------:|---------|
| **Shared** (all langs) | email, IP, age, gender, MAC, IMEI, URL token, IBAN, credentials (OpenAI/Anthropic/AWS/GitHub keys, JWT, SSH private key) | — | core |
| **Cross-loaded** (all langs) | payment-card number (Luhn-validated) | — | core |
| Chinese (zh) | 20+ types (phone, ID, bank card, passport, address, medical, ...) | HanLP | `[zh]` |
| English (en) | SSN, phone, credit card, DOB, passport, medical, ... | spaCy | `[en]` |
| Japanese (ja) | phone, My Number | spaCy | `[ja]` |
| Korean (ko) | phone, RRN | spaCy | `[ko]` |
| German (de) | tax ID, IBAN, phone | spaCy | `[de]` |
| UK (uk) | postcode, NINO, NHS number, phone | spaCy | `[uk]` |
| Indian (in) | Aadhaar, PAN, phone | spaCy | `[in]` |
| Brazilian (br) | CPF, CNPJ, phone | — | `[br]` |

> **Note on `uk`/`in`.** These are argus locale-pack codes, not ISO-639-1
> language codes. In ISO-639-1, `uk` is Ukrainian and `in` is Indonesian
> (the legacy code for `id`). Here `uk` selects the **British English**
> pack and `in` selects the **Indian (English)** pack — not Ukrainian or
> Indonesian. The values are kept as-is for backward compatibility; passing
> a plausible ISO code instead (`ua` for Ukrainian, `id` for Indonesian)
> raises an error naming the collision.

### Language-neutral patterns

Some identifiers are the same digits no matter what script surrounds them. A pattern can
be marked **language-neutral**, and it is then cross-loaded into *every* pack, not just the
one it is defined in — so it fires even when the caller never asked for that language.

The payment-card number is the practical case: the Luhn-validated card pattern is defined in
the `en` pack, but a Luhn-valid card number is detected in **every** pack (`ja`, `ko`, `de`,
`uk`, `in`, `br`, `zh`, `en`), including under `mode="fast"`. The same mechanism cross-loads
several structured Chinese numeric identifiers.

The **type labels deliberately did not change**: a card in English text is still typed
`credit_card`, and a card in Chinese text is still typed `bank_card` (the `zh` pack's own
pattern wins that overlap). Callers keying off the entity type see no change.
See `tests/core/test_card_language_coverage.py`.

> **Upgrade note (fixed in v0.7.19).** Up to and including v0.7.18, the card patterns were
> *not* language-neutral: the only ones that existed lived in `en` (`credit_card`) and `zh`
> (`bank_card`), and neither cross-loaded. Six of the eight packs — `ja`, `ko`, `de`, `uk`,
> `in`, `br` — shipped no card pattern of their own, so a Luhn-valid card number sitting in
> text of those languages passed through `mode="fast"` **verbatim**. If you are pinned below
> v0.7.19 and redact non-en/zh text, upgrade.

### Benchmark status

**Only `zh` and `en` have committed recall benchmarks** (see
[benchmark-report.md](benchmark-report.md)). The other six packs —
`de`, `uk`, `br`, `in`, `ja`, `ko` — ship L1 patterns and (where noted) NER
adapters, but have **no measured recall**, so they are **best-effort**: usable,
but unbenchmarked. Two practical consequences:

- Reach them with an **explicit** `lang="de"` (or a list like `lang=["de", "en"]`).
- Do **not** rely on them under `lang="auto"`: script-only detection resolves all
  Latin-script text to `en`, so `de`/`uk`/`br`/`in` are never auto-selected, and
  `ja`/`ko` are only added when Hiragana/Katakana/Hangul is present.

For per-language pattern details, validation rules, and test cases:
- **Patterns (SSOT):** `crates/argus-redact-core/data/<code>.ron` — `src/argus_redact/lang/<code>/patterns.py` is only a `core_patterns(code)` reader
- **Test fixtures:** `tests/fixtures/<code>_*.json` (executable examples with descriptions)
- **Run tests:** `pytest tests/detection/lang/test_<code>.py -v`

---

## Creating a Language Pack

Since v0.7.1 the Layer-1 pattern data is Rust-side **SSOT**: one RON file per
pack under `crates/argus-redact-core/data/<code>.ron`, compiled into `_core`.
`src/argus_redact/lang/<code>/patterns.py` is a thin `core_patterns("<code>")`
reader — do not put pattern data there. The real reference packs to copy are
`de`, `uk`, `in` and `br` (see `data/br.ron` for the smallest complete file).

A pack touches these places:

```
crates/argus-redact-core/data/<code>.ron     # Layer-1 pattern data (SSOT)
crates/argus-redact-core/src/data.rs          # add to the lang_ron! table
src/argus_redact/lang/<code>/__init__.py      # LANG_CODE, LANG_NAME
src/argus_redact/lang/<code>/patterns.py      # PATTERNS = core_patterns("<code>")
src/argus_redact/lang/<code>/ner_adapter.py   # Layer-2 NER adapter (optional)
src/argus_redact/lang/<code>/hints.py         # kinship/command hints (optional)
src/argus_redact/specs/<code>.py (or intl.py) # PIITypeDef registration
tests/fixtures/<code>_patterns.json           # executable pattern examples
tests/detection/lang/test_<code>.py           # per-pack test module
```

### Step 1: data/<code>.ron (Layer 1)

Each entry is a `PatternData` struct (`crates/argus-redact-core/src/data.rs`):

```ron
PatternData(
    type_: r"my_number",
    label: r"[マイナンバー]",
    pattern: r"\d{4}\s?\d{4}\s?\d{4}",
    validator: Some(r"my_number"),   // name in Rust validators.rs, optional
    check_context: false,
    language_neutral: false,
    description: r"Japanese My Number",
)
```

**Pattern fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `type_` | Yes | Entity type identifier |
| `label` | Yes | Default replacement label for the `remove`/`category` strategy |
| `pattern` | Yes | Rust regex (`fancy-regex`) source |
| `validator` | No | Name of a Rust validator in `validators.rs` (checksums; built-in validators are Rust-only since v0.7.7) |
| `group` | No | Named capture group to extract (keyword-triggered patterns) |
| `check_context` | No | `bool` — enable arithmetic/context false-positive filter |
| `language_neutral` | No | `bool` — cross-load into every pack (e.g. Luhn-valid cards, CPF/CNPJ) |
| `description` | No | Human-readable description |

Register the file in the `lang_ron!` table in `crates/argus-redact-core/src/data.rs`
and rebuild the extension (`maturin develop`) so `_core.builtin_patterns("<code>")`
returns it.

### Step 2: ner_adapter.py (Layer 2)

Implement the `NERAdapter` interface:

```python
from argus_redact._types import NEREntity
from argus_redact.impure.ner import NERAdapter

_TYPE_MAP = {"PERSON": "person", "GPE": "location", "ORG": "organization"}

class JapaneseNERAdapter(NERAdapter):
    def load(self) -> None:
        import spacy
        self._nlp = spacy.load("ja_core_news_sm")

    def detect(self, text: str) -> list[NEREntity]:
        doc = self._nlp(text)
        return [
            NEREntity(text=ent.text, type=_TYPE_MAP[ent.label_],
                      start=ent.start_char, end=ent.end_char, confidence=0.80)
            for ent in doc.ents if ent.label_ in _TYPE_MAP
        ]

def create_adapter() -> JapaneseNERAdapter:
    return JapaneseNERAdapter()
```

### Step 3: Register

- `src/argus_redact/glue/redact.py`: add the code to `_LANG_PATTERNS`,
  `_LANG_DISPLAY_NAMES`, and (if you ship an adapter) `_LANG_NER_ADAPTERS`.
- `pyproject.toml`: add an optional-dependencies extra:
  ```toml
  [project.optional-dependencies]
  ja = ["spacy>=3.0"]
  ```
- `src/argus_redact/specs/<code>.py` (or `specs/intl.py`): register `PIITypeDef`s,
  then run `make catalog` and `make compliance-mappings`.
- Hints: add `lang/<code>/hints.py`, append it to
  `pure/hints.py:_LANG_HINT_MODULES`, mirror the pools into
  `crates/argus-redact-core/data/hints.ron`, and re-freeze
  `tests/architecture/test_hints_data_parity.py`.

### Step 4: Test fixtures

Create `tests/fixtures/ja_*.json` with test cases:

```json
[
  {"id": "phone_mobile", "input": "電話090-1234-5678", "should_match": true,
   "type": "phone", "expected_text": "090-1234-5678", "description": "Mobile number"},
  {"id": "plain_text", "input": "今日はいい天気", "should_match": false,
   "type": "phone", "description": "No PII"}
]
```

Test fixtures are the specification. If the test passes, the pattern works. **No real PII in test data.**

---

## Contributing

1. Fork the repository
2. Add `crates/argus-redact-core/data/<code>.ron` (and its `lang_ron!` entry) plus
   the `lang/<code>/` metadata package (`__init__.py`, `patterns.py`, optional `hints.py`)
3. Register the code in `glue/redact.py` + `pyproject.toml`, add `PIITypeDef`s and
   run `make catalog` / `make compliance-mappings`
4. Add test fixtures in `tests/fixtures/<code>_patterns.json`
5. Add `tests/detection/lang/test_<code>.py` and run the parity guards listed in
   `CONTRIBUTING.md` ("Add a Language Pack")
6. Submit PR

Partial packs are welcome — regex-only is useful. NER and semantic can be added later.
