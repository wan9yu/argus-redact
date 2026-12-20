# Architecture

> **Two layer taxonomies coexist in this codebase.** Don't be surprised:
>
> | Where | Taxonomy | Meaning |
> |---|---|---|
> | this doc Purity Architecture | Pure / Impure / Glue | **internal mechanics** — which subdirectories under `src/argus_redact/` may do I/O |
> | [`docs/architecture-layers.md`](architecture-layers.md) | Primitive / Compose / Downstream | **public stability contract** for the API surface |
> | `src/argus_redact/layers.py` `LAYER_REGEX/NER/SEMANTIC` | L1 / L1b / L2 / L3 | **detection pipeline stages** — orthogonal to the other two |
>
> Mapping: Pure ≈ Layer 1 primitive minus the `redact/restore/assess_risk` entry points. Impure = where I/O is allowed. Glue = orchestrators that combine Pure + Impure.

---

## Layer naming SSOT

This document and the rest of the project — including downstream consumers
(Argus Gateway, Whitepaper, Landing) — use the layer names exposed by
`argus_redact.layers`. Import them rather than coining your own:

```python
from argus_redact.layers import (
    LAYER_REGEX,            # 1  — L1: regex pattern matching
    LAYER_REGEX_EVIDENCE,   # "1b" — L1b: evidence scoring on candidates
    LAYER_NER,              # 2  — L2: NER models
    LAYER_SEMANTIC,         # 3  — L3: semantic LLM
    LAYER_NAMES,            # full mapping with descriptions
)
```

`PatternMatch.layer` is an integer; L1b candidates flow through with
`layer=1` (L1b is a sub-stage of L1, not a separate layer index). The
`"1b"` sentinel is for naming and documentation only.

## Overview

argus-redact is two functions and a processing pipeline between them:

```
redact(text)                   → (redacted_text, key)
restore(text, key, anchor=...) → original text   (guarded by default since v0.8.0)
```

Internally, `redact()` runs a three-layer detection pipeline where each layer passes **hints** to the next, enabling collaborative detection. `restore()` is a longest-first substitution scan over the key, wrapped since v0.8.0 in a deterministic provenance + scope guard that fails closed without a valid anchor (`guard=False` opts out).

```
                          redact()
                            │
                            ▼
                     ┌─────────────┐
                     │ Layer 1a     │  Regex patterns (<1ms)
                     │ Structural   │  phone, ID, bank card, email, self_reference, ...
                     └──────┬──────┘
                            │
                     produce_hints()
                            │
                     ┌──────┴──────┐
                     │   Hints:     │  self_reference_tier, text_intent, pii_density
                     └──┬───┬───┬──┘
                        │   │   │
                        ▼   │   │
                 ┌──────────┐   │
                 │ Layer 1b  │   │  Person name detection (zh + en, evidence-gated)
                 │ Names     │   │  ← consumes text_intent (threshold adjustment)
                 └─────┬────┘   │
                       │        │
                       │        ▼
                       │  ┌───────────┐
                       │  │ Layer 2    │  NER models (10-100ms)
                       │  │ NER        │  ← consumes text_intent (skip/run)
                       │  │            │  ← consumes pii_density (confidence tuning)
                       │  └─────┬─────┘
                       │        │
                       │        ▼
                       │  ┌───────────┐
                       │  │ Layer 3    │  Local LLM (~20s, optional)
                       │  │ Semantic   │
                       │  └─────┬─────┘
                       │        │
                       └───┬────┘
                           ▼
                    ┌──────────────┐
                    │ Entity Merger │  dedup + priority splitting
                    └──────┬───────┘
                           ▼
                    ┌──────────────┐
                    │ Cross-Layer   │  L1+L2 agreement → confidence boost
                    │ Validation    │
                    └──────┬───────┘
                           ▼
                    ┌──────────────┐
                    │ Tier Filter   │  ← consumes self_reference_tier
                    └──────┬───────┘
                           ▼
                    ┌──────────────┐
                    │ Replacer      │  pseudonyms / masks / category labels
                    └──────┬───────┘
                           ▼
                    (redacted_text, key)
```

---

## Normalize (pre-processing)

Before any detection, `normalize_text()` prepares the text for matching while maintaining an offset map for reversible replacement.

```
Step 1  Strip invisible chars    ZWJ, ZWSP, soft hyphen, BOM, direction controls (16 types)
Step 2  Confusables              Cyrillic/Greek → Latin (~45 pairs, C-level str.translate)
Step 3  NFKC                     Fullwidth → halfwidth, superscript → normal
Step 4  Chinese digit sequences  7+ consecutive digit-equivalent chars → ASCII digits
```

Step 4 is contextual: `一三八零零一三八零零零` (11 Chinese digits) → `13800138000`, but `三月` (1 digit) is left unchanged.

All steps produce an `offset_map` so detected spans map back to original text positions. Replacement and key storage use original text — restore is lossless.

ASCII text skips all steps (`text.isascii()` fast-path).

---

## Layer 1: Pattern (Regex)

**Input:** normalized text (str)
**Output:** list of `(start, end, type, matched_text)`

Runs a set of regex patterns against the full text. Each pattern belongs to a language pack (see [Language Packs](language-packs.md)).

```
text = "张三的手机号是13812345678，身份证号是110101199003071234"
       │                │                      │
       ├─ person (1b)   ├─ match: phone         ├─ match: id_number
       │  score=0.8+     │  start=8, end=19      │  start=25, end=43
       │  (PII proximity)│                      │
```

Layer 1 has two sub-phases:
- **1a: Structural PII** — regex patterns for phone, ID, bank card, email, self-reference pronouns, medical, etc.
- **1b: Person names (zh + en)** — evidence-gated scoring: zh candidates (surname + CJK chars, filtered by negative dictionary) and en candidates (given-name/surname pools) both require at least one structural evidence signal (context prefix, honorific suffix, PII proximity) — bare names without evidence are left to Layer 2 NER.

#### L1b evidence scoring (zh)

L1b combines two independent distance mechanisms — they are not the same number despite occasionally being conflated:

**(a) Prefix/suffix keyword window — ±20 chars**

`crates/argus-redact-core/src/person_zh.rs:const CONTEXT_WINDOW: usize = 20`. Within 20 chars before/after the candidate, the scorer scans for:

- Context prefix → +0.6 (`客户` / `我是` / `姓名` / `主治医生` …)
- Honorific suffix → +0.5 (`先生` / `女士` / `老师` / `教授` …)
- PII suffix → +0.5 (`的手机号` / `的身份证` / `，电话` …)
- Parenthesized phone → +0.5 (`(13812345678)` immediately after the name)

**(b) PII proximity tiers — 50 / 150 char two-tier**

The candidate's distance to the nearest already-detected PII entity (phone, id_number, etc.):

- ≤ 50 chars → +0.5 (strong signal)
- ≤ 150 chars → +0.3 (weak signal)
- &gt; 150 chars → 0

**Combined into a final score**

Base = name length (2 char → 0.3, 3 char → 0.4, ≥ 4 char → 0.5) + the evidence signals above, capped at 1.0.

Threshold = 0.8 → confirmed person entity. The threshold is hint-driven: instruction text raises it to 1.2, which is above the 1.0 confidence cap, so it suppresses L1b person output entirely — such text is cleaned up only if an NER layer (L2) runs.

**Configurability**: 20 / 50 / 150 / 0.8 are module-private constants. There is no kwarg or env var to tune them. If your use case needs different values, file feedback — `score_config` is a future-release candidate (no committed timeline).

After 1a runs, `produce_hints()` generates **cross-layer hints** that downstream layers consume:

| Hint | Producer | Consumers | Effect |
|------|----------|-----------|--------|
| `self_reference_tier` | L1a | Tier Filter | Tier 1 (replace), 2 (skip), 3 (ignore) |
| `text_intent` | L1a | L1b, L2 | instruction → raise threshold / skip NER |
| `pii_density` | L1a | L2 | high → lower NER confidence threshold |

Kinship vocabulary and command-mode triggers used by the hint producer are configured per language: all eight packs (`zh`, `en`, `ja`, `ko`, `de`, `uk`, `in`, `br`) keep a `lang/<code>/hints.py` module exposing `KINSHIP` / `KINSHIP_PREFIXES` / `COMMAND_PREFIXES` / `COMMAND_SUFFIXES` / `COMMAND_PATTERN(S)` constants. Production hints are produced in Rust (`_core.produce_hints_l1`) from `crates/argus-redact-core/data/hints.ron`; `pure/hints.py` aggregates the Python tables only as a parity-test oracle, and `tests/architecture/test_hints_data_parity.py` locks RON == Python == frozen fingerprints. Adding a language means adding `hints.py` and folding its pools into `hints.ron`, then re-freezing those fingerprints.

Layer 1 has a private partial-detection helper module `glue/_detect_partial.py` (since v0.5.7) used by `StreamingRedactor` for cross-chunk entity boundaries (`_last_boundary_index` / `_context_cut`). It accumulates input until a sentence boundary, then runs the full L1 pipeline on the completed prefix and carries the residual into the next call. See `docs/design-streaming-incremental.md`.

**Characteristics:**
- 1a runs on the full text in one pass (compiled regex union), always confidence = 1.0
- 1b generates candidates, scores them against evidence signals, confirms above threshold (0.8). Threshold is hint-adjusted: instruction text → 1.2, above the 1.0 confidence cap, so L1b person output is suppressed entirely (not merely reduced)
- Optional `validate` function per pattern reduces false positives (e.g., Luhn checksum for cards, MOD 11-2 for Chinese ID)
- Language-independent patterns (email, URL) are shared across all packs
- O(n) time complexity, < 1ms for typical texts

**No model loading, no dependencies.** This layer works with `pip install argus-redact` (no extras).

---

## Layer 2: Entity (NER)

**Input:** raw text (str) + Layer 1 results (to avoid re-detecting)
**Output:** list of `(start, end, type, matched_text, confidence)`

Runs a Named Entity Recognition model to detect person names, locations, and organizations.

```
text = "他的同事在星巴克开会"
       │         │
       │         ├─ NER: "星巴克" → ORG, confidence=0.90
       │
       (no structural PII — Layer 1b person scoring has no signals)
```

**Processing steps:**

1. **Sentence splitting** — text is split into sentences (period, newline, etc.)
2. **Chunking** — sentences are grouped into chunks of ≤ 512 tokens
3. **NER inference** — each chunk is processed by the NER model
4. **Span mapping** — entity offsets are mapped back to original text positions
5. **Conflict resolution** — if NER detects an entity that overlaps a Layer 1 match, the two are resolved by the merger's span rule: the **longer span wins**, regardless of which layer produced it (see [Entity Merger](#entity-merger))

**Backend selection:**

| Language | Default backend | Model | Install |
|----------|----------------|-------|---------|
| `zh` | HanLP 2.x | MSRA_NER_ELECTRA | `argus-redact[zh]` |
| `en` | spaCy | en_core_web_sm | `argus-redact[en]` |

**Mixed language:** When `lang=["zh", "en"]`, both NER backends run on the same text. Results are merged by span position. If the two backends produce overlapping spans of different lengths, the longer span wins; only for spans of **equal length** does the higher-confidence result win.

**First-call overhead:** Model loads into memory on first use (2-5s). Cached for subsequent calls within the same process.

---

## Layer 3: Semantic (LLM)

**Input:** raw text (str) + Layer 1+2 results (already-detected entities)
**Output:** list of `(start, end, type, matched_text, confidence, reason)`

Runs a local small LLM (3B–32B parameters, quantized) served by Ollama (CPU, no GPU required) to detect PII that regex and NER miss.

```
text = "老王说他上周在那个地方见了老李，聊了聊那件事"
                        │                      │
       (Layer 1: nothing)                      │
       (Layer 2: 老王→PERSON, 老李→PERSON)       │
       (Layer 3: "那个地方"→implicit location,   │
                 "那件事"→sensitive topic reference)
```

**What Layer 3 catches that Layer 1+2 cannot:**

| Pattern | Example | Why NER misses it |
|---------|---------|-------------------|
| Indirect references | "那个地方", "那件事" | Not named entities |
| Nicknames | "老王", "小李" | Some NER catches these, some don't |
| Identifying descriptions | "住在 XX 小区的那个医生" | Not a name, but identifies someone |
| Context-dependent PII | "他的病" (in medical context = sensitive) | Requires context understanding |
| Compound identifiers | "三里屯的星巴克" (location + brand = precise) | NER sees them separately |

**Processing:**

1. Text is chunked (with overlap for cross-sentence context)
2. Each chunk is sent to the local LLM with a language-specific prompt
3. The LLM returns JSON: `[{"text": "...", "type": "...", "reason": "..."}]`
4. Results are validated against the text (must match actual spans)
5. Merged with Layer 1+2 results

**Model selection:**

| Model | Size | RAM | Quality | Speed |
|-------|------|-----|---------|-------|
| **qwen3:8b** (default) | ~5GB | 8GB | Better | ~2-3s |
| qwen2.5:3b | ~2GB | 4GB | Good | ~700ms |
| qwen2.5:7b | ~4GB | 8GB | Better | ~2s |
| qwen2.5:32b | ~20GB | 24GB | Best | ~10-20s |

Inference via Ollama (CPU, no GPU required). The default is `qwen3:8b` (the `OLLAMA_MODEL` fallback in `impure/ollama_adapter.py`); override with the `OLLAMA_MODEL` environment variable.

**This layer is optional.** Requires Ollama running locally. Without it, Layers 1+2 handle most PII.

---

## Entity Merger

After all layers run, results are merged:

```
Layer 1: [(8, 19, "phone", "13812345678", 1.0)]
Layer 2: [(0, 2, "person", "张三", 0.95)]
Layer 3: []
           │
           ▼
Merged:  [(0, 2, "person", "张三", 0.95, layer=2),
          (8, 19, "phone", "13812345678", 1.0, layer=1)]
```

**Rules:**

1. **Priority types (self_reference):** Always win overlaps. When self_reference overlaps with a longer entity (e.g., `"我"` inside `"我在协和医院"`), the merger **splits** the longer entity instead of swallowing the priority type. (One exception: a self_reference starting *inside* another entity — after its start — is treated as part of that entity's name, and the container is kept whole.)
2. **Any other overlap — length first:** Of two overlapping entities, the **longer span wins** and the shorter one is discarded entirely. This covers partial overlap and containment alike (e.g., "三里屯的星巴克" beats the contained "星巴克").
3. **Equal length — confidence as tiebreak:** Only when two overlapping spans have the *same* length does confidence decide. If confidence is also equal, the entity that sorted first is kept.
4. **Dedup:** Same span from multiple layers → one entity survives, by the rules above.

**The detection layer mostly plays no part in resolving an overlap** — `layer` is carried on the entity for reporting, and length (then confidence) decides regardless of which layer found a span. The one exception, since v0.8.4: when two overlapping spans are both `person`-type detections from different layers, the higher layer wins outright, with whatever tail of the loser survives past the winner's end trimmed and kept rather than dropped (`person_cross_layer_winner` in `crates/argus-redact-core/src/merger.rs`). Outside that person-both-sides-different-layer case, an L2 NER span that is longer than an overlapping L1 regex span wins on length alone, and vice versa — the implementation is `pick_winner` / `merge_entities` in the same file.

**Known consequence (open, outside the person exception above).** Because length decides and type does not, a greedy L1 span that runs one character longer than a correct L2 NER span discards the NER span outright — the NER entity's extra characters are then never redacted. That is a real leak path, not a cosmetic ordering quirk.

The obvious general fix — "when spans cross, prefer the higher detection layer" — was implemented and benchmarked for v0.7.20, and **rejected** unscoped. It did fix what it targeted (person false positives went to zero), but it cost roughly 7 percentage points of overall recall on the Chinese benchmark suite: NER routinely lays a coarse `location` span across an L1 `address` match, so under a layer-first rule the coarse span wins, the entity type flips from `address` to `location`, and the address value no longer matches — address detection collapsed to nothing. "Trust the higher layer" is true for names and false in general. See the *Not shipped* note under v0.7.20 in [CHANGELOG.md](../CHANGELOG.md).

The defect is therefore **still open for non-person types**: no general fix is shipped, and the length-first rule above is what runs today outside person-vs-person overlaps. The narrower, person-scoped variant that was the surviving hypothesis is the v0.8.4 exception described above — it deliberately does not extend to other types.

**Cross-layer agreement:** After merging, if the same span (or compatible types like address/location) was detected by both L1 and L2, confidence is boosted by 0.1. This rewards entities that multiple independent detectors agree on.

**Output:** sorted list of non-overlapping entities, ordered by position in text.

---

## Cross-Layer Hints

The three detection layers are not independent — earlier layers pass **hints** to later layers via `produce_hints()`. This enables collaborative detection without coupling the layers.

```
L1a (regex) → produce_hints() → hints
                                  │
                    ┌─────────────┼─────────────┐
                    ▼             ▼              ▼
              L1b (person)    L2 (NER)     Tier Filter
              threshold↑      skip/conf↓    keep/drop
```

**Hint types:**

| Hint | Data | Effect |
|------|------|--------|
| `self_reference_tier` | `{tier: 1\|2\|3}` | Tier 1: replace `"我"` with PII. Tier 2: skip (no PII). Tier 3: ignore (command text) |
| `text_intent` | `{intent: instruction\|narrative\|casual\|neutral}` | instruction → suppress person name detection, skip NER |
| `pii_density` | `{level: none\|medium\|high, count: N}` | high → lower NER confidence threshold (find more names near PII) |

**Design principle:** hints are **suggestions, not commands**. Each consumer decides how to use them. A new hint type can be added without modifying existing consumers.

See [design-self-reference.md](design-self-reference.md) for the self-reference three-tier model and future roadmap.

---

## Key Generator

Takes merged entities and produces the key (replacement mapping).

```
Entities: [("张三", person), ("13812345678", phone), ("星巴克", location)]
           │
           ▼ apply strategies from config
Key:     {"P-037": "张三", "138****5678": "13812345678", "LOCA-59624": "星巴克"}
```

(The default strategies produce a pseudonym code, a mask, and a per-type code; the
bracketed label forms in the strategy table below — `[咖啡店①]`, `[身份证号①]` — come
from `category` / `remove`.)

**Strategy dispatch:**

| Strategy | Input | Output | Unique? |
|----------|-------|--------|---------|
| `pseudonym` | "张三" | "P-83811" | Yes (random code) |
| `category` | "朝阳区" | "[LOCATION]" | Yes (numbered on collision) |
| `mask` | "13812345678" | "138****5678" | Yes (visible digits differ) |
| `remove` | "110101199003074610" | "ID-03292" | Yes (per-type code; a literal `replacement` gets numbered on collision) |

**Uniqueness guarantee:** Every replacement in the key must be unique — it's a dict key. `pseudonym` and `mask` produce unique outputs naturally. `category` and `remove` append a circled number (①②③...) when a collision occurs. First occurrence has no suffix, second gets ①, third gets ②, etc.

**Pseudonym generation:**
- Code = prefix + random integer from `code_range` (default 1-99999, rendered 5-digit: `P-83811`)
- Codes are **not sequential** — `P-83811` doesn't imply 83,811 entities
- Within one `redact()` call, same entity always gets same code
- Across calls (without reusing key), same entity gets different code

**Key reuse (`key=existing_key`):**
- Lookup entity in existing key: if found, reuse the pseudonym
- If not found, generate new random code (checking for collision with existing codes)
- Return the merged key (old + new entries)

---

## Replacer

Takes the original text, merged entities (sorted by position), and key. Produces the redacted text.

```
text:     "张三的手机号是13812345678"
entities: [(0,2,"张三"), (8,19,"13812345678")]
key:      {"P-037":"张三", "138****5678":"13812345678"}
           │
           ▼ replace right-to-left (preserves offsets)
output:   "P-037的手机号是138****5678"
```

**Right-to-left replacement:** Entities are replaced from end of text to start, so earlier offsets remain valid. This avoids the need to recalculate positions after each replacement.

**Edge cases:**

| Case | Behavior |
|------|----------|
| No entities detected | Returns original text unchanged, empty key |
| Entity at start/end of text | Normal replacement |
| Adjacent entities "张三李四" | Both replaced: "P-037P-012" |
| Entity spans punctuation | Replaced as one unit |
| Unicode (emoji, CJK) | Character offsets, not byte offsets |

---

## restore()

A longest-first substitution scan — no layers, no models. Since v0.8.0 it is wrapped in a deterministic provenance + scope guard (default `guard=True`) that fails closed without a valid anchor; `guard=False` runs the bare substitution.

```
text:    "P-037 should talk to P-012 about [某公司]"
key:     {"P-037": "王五", "P-012": "张三", "[某公司]": "阿里"}
          │
          ▼ replace longest-first
output:  "王五 should talk to 张三 about 阿里"
```

**Longest-first replacement:** Keys are sorted by length (descending) before replacement. This prevents `[某公司]` from being partially matched if a shorter key `[某]` existed.

**No false matches:** Pseudonym codes (P-037) are unlikely to appear in natural text. Category labels ([咖啡店]) use brackets for the same reason.

**Performance:** O(n × k) where n = text length, k = key size. For typical use (< 100 entities), this is < 1ms.

---

## Data Flow Summary

```
User code                    argus-redact internals
─────────                    ──────────────────────

text ──────────────────────→ Layer 1a (regex)
                                    │
                             produce_hints() → [tier, intent, density]
                                    │
                             Layer 1b (person names) ← hint: text_intent
                             Layer 2 (NER)           ← hint: intent + density
                             Layer 3 (semantic LLM)  ← optional
                                    │
                             Entity Merger (priority splitting)
                                    │
                             Cross-Layer Agreement (L1∩L2 → boost)
                                    │
                             Tier Filter ← hint: self_reference_tier
                                    │
                             Replacer + Grammar Normalization (en)
                                    │
(redacted_text, key) ←──────────────┘

     │
     ├──→ cloud LLM (only redacted_text leaves device)
     │
     ▼

llm_output ─────────────────→ restore(text, key)
                                    │
                              String replacement
                              + Grammar Restoration (en)
                                    │
restored_text ←─────────────────────┘
```

**Key invariant:** The key never leaves the user's device. In `fast` and `ner` modes — and in `auto` mode with a loopback Ollama host — the original text never leaves the device either; only the redacted text crosses the network boundary. The one exception is `auto` mode (Layer 3) pointed at a non-loopback `OLLAMA_HOST`: that sends the original pre-redaction text to the remote host for semantic detection, and is default-denied — it requires the explicit `ARGUS_ALLOW_REMOTE_OLLAMA=1` opt-in and emits a `SecurityWarning`.

---

## Purity Architecture

Not all parts of argus-redact are equal. The codebase is structured into three layers by purity — this drives the testing strategy and the future Rust rewrite boundary.

"Pure" means no filesystem, network, subprocess, or higher-layer (glue/impure/integrations) access, and output depending only on arguments — not the absence of all effects; two effects are explicitly permitted because they are the primitive's documented advisory contract and mutate no external state: (1) diagnostic emission via `warnings.warn` and the `logging` module (PII-free, reason-codes only); (2) syscall-free stdlib introspection to attribute those diagnostics — `os.path` string helpers (`dirname`/`normpath`/`sep`, which never touch the filesystem) and `sys._getframe`. Filesystem-touching os calls (`realpath`/`abspath`/`stat`/`getcwd`/`open`/`listdir`/…), `os.environ`/`os.getenv`, pathlib filesystem methods, `io`/`socket`/`subprocess`, and all network clients remain forbidden.

```
┌─────────────────────────────────────────────────────────────┐
│  Pure Functions (deterministic, in-memory transforms;       │
│  no filesystem / network / subprocess / higher-layer I/O)   │
│  → Unit testable, exact assertions, sub-ms                  │
│  → Rust rewrite candidates                                  │
│                                                             │
│  match_patterns(text, patterns) → [(start, end, type)]      │
│  produce_hints(entities, text) → [Hint, ...]                │
│  filter_self_reference(entities, hints) → entities          │
│  boost_cross_layer(merged, pre_merge) → entities            │
│  replace(text, entities, strategy, salt) → (redacted, key)  │
│  restore(text, key, anchor) → text  (guard=True default)    │
│  merge_entities(layer_results) → deduplicated_entities      │
│  normalize_grammar_en / restore_grammar_en                  │
│  PseudonymGenerator(prefix, range, salt).get(entity) → code │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│  Impure Functions (side effects, non-determinism)           │
│  → Integration testable, mock or real models, seconds       │
│                                                             │
│  detect_ner(text, lang) → entities       ← model loading   │
│  detect_semantic(text, prompt) → entities ← LLM inference   │
│  safe_read_text(path) → str              ← file I/O        │
│  safe_write_key(path, key) / safe_write_text ← file I/O    │
│  secrets.token_bytes(32) → bytes         ← entropy source   │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│  Glue (composes pure + impure)                              │
│  → End-to-end testable, property-based                      │
│                                                             │
│  redact(text, *, key, lang, mode, salt, ...)                │
│    1. salt = salt or generate_random_seed()    [impure]     │
│    2. entities = match_patterns(text)          [pure]       │
│    3. hints = produce_hints(entities, text)    [pure]       │
│    4. entities += detect_person_names(hints)   [pure]       │
│    5. entities += detect_ner(text, hints)      [impure]     │
│    6. entities += detect_semantic(text)        [impure]     │
│    7. entities = merge_entities(entities)      [pure]       │
│    8. entities = boost_cross_layer(entities)   [pure]       │
│    9. entities = filter_self_reference(hints)  [pure]       │
│    10. redacted, key = replace(text, ..., salt)  [pure]      │
│    11. safe_write_key(path, key) if needed       [impure]    │
│    12. return (redacted, key)                                │
└─────────────────────────────────────────────────────────────┘
```

### Testing strategy per layer

| Layer | Test type | Speed | Deterministic? | Example |
|-------|-----------|-------|---------------|---------|
| Pure | Unit test | < 1ms | Yes (with salt) | `assert replace("张三", [...], salt=42) == ("P-037", {...})` |
| Impure | Integration | 1-5s | Model-dependent | `assert len(detect_ner("张三在北京", "zh")) >= 1` |
| Glue | End-to-end | 1-5s | With salt + mode="fast" | `assert "张三" not in redact("张三 138...", salt=42)[0]` |

### Why this matters for Rust

The Pure layer has zero Python dependencies — it's string manipulation, regex, and deterministic RNG. This is the natural Rust boundary:

```
Python process
  │
  ├── Impure layer (Python) — model loading, file I/O
  │     │
  │     ▼
  ├── Pure layer (Rust via PyO3) — regex, replace, key generation, restore
  │     │
  │     ▼
  └── Glue (Python) — composes the above
```

The Pure layer handles all hot paths (regex matching, string replacement, key management). Moving it to Rust gives:
- **Performance:** 10-100x faster regex and string ops for bulk workloads
- **Memory safety:** Key data (sensitive PII mappings) managed by Rust — no GC residue, deterministic destruction
- **Portable CLI:** Standalone Rust binary, no Python runtime needed

The Impure layer stays in Python because the model integrations (HanLP, spaCy, the Ollama client) are already Python-native, and Python startup overhead doesn't matter when model inference takes 10-2000ms.

### salt parameter flow

```
redact(text, salt=42)
  │
  ├── salt=42 passed to PseudonymGenerator
  │   └── RNG initialized with salt=42 → deterministic codes
  │
  ├── salt=42 does NOT affect:
  │   ├── Pattern matching (already deterministic)
  │   ├── NER detection (model-deterministic)
  │   └── File I/O (orthogonal)
  │
  └── Result: same text + same salt = same output
      (assuming same model version and same installed layers)
```

When `salt=None` (default, production):
- Pseudonym codes use `secrets.randbelow()` — cryptographically random
- Each `redact()` call is unique and unpredictable
- This is what makes per-message keys unlinkable

---

## PII Type Registry (`specs/`)

All PII types are defined in a central registry (`specs/`). Each `PIITypeDef` is the **single source of truth** for a PII type — structure, validation, context, replacement strategy, and evidence.

```
PIITypeDef (specs/zh.py)
    │
    ├── to_patterns()   → regex patterns for match_patterns()
    ├── to_fixtures()   → test case entries from examples/counterexamples
    ├── faker_reserved  → custom realistic-strategy faker (CUSTOM types only);
    │                     invoked mid-loop via the Rust PyFakerFactory callback
    │                     (receives a _core.ShakeRng); built-in types are
    │                     Rust-resolved via the (type, lang) → faker_name SSOT
    │                     (FakerResolution: Builtin | Custom | None), pools in RON
    │
    ├── structure       — format, length, charset, segment descriptions
    ├── validation      — checksum algorithm + validator function
    ├── context         — prefix/suffix words, allowed separators
    ├── action          — replacement strategy, label, mask rules
    └── evidence        — examples, counterexamples, authoritative source
```

### Why this matters

Before the registry, knowledge about each PII type was scattered across patterns, generators, fixtures, and replacer config. Changing one required manually updating the others. Now:

- **Change a separator** → `to_patterns()` reflects it, Rust faker logic generates it, fixtures test it
- **Add a context word** → the person name pattern picks it up
- **Add a new PII type** → one `register()` call, everything derives from it

### Consistency guarantees

The test suite verifies that specs stay in sync with the runtime:

| Test | What it checks |
|------|---------------|
| `test_every_pattern_type_should_have_a_spec` | No pattern type without a spec |
| `test_spec_label_should_match_a_pattern_label` | Spec and pattern labels agree |
| `test_typedef_strategy_should_be_runtime_ssot` | Spec and replacer strategies agree |
| `test_examples_should_match_patterns` | Spec examples are detected by patterns |
| `test_counterexamples_should_not_match` | Spec counterexamples are rejected |
| `test_every_faker_output_should_match_scanner_pattern` | Faker output is detected by patterns |
| `test_build_patterns_should_replace_hand_written` | `build_patterns()` is identical to hand-written `PATTERNS` |
