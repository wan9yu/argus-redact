# argus-redact Benchmarks

Evaluate argus-redact against public PII datasets. Measure precision, recall, F1 per entity type.

## Why this matters

Most PII tools only benchmark against English regex patterns. This framework evaluates across **three dimensions**:

1. **Multi-layer detection** — regex alone misses names, addresses, and context-dependent PII. The harness measures how each layer (regex → NER → semantic) adds recall without sacrificing precision.
2. **Multilingual coverage** — 8 languages, each with locale-specific PII formats. WikiANN covers all of them; most other tools only benchmark English.
3. **Reversibility** — unique to argus-redact. Other tools delete PII permanently. The harness measures whether every detected entity can be perfectly restored from the key, which no other benchmark considers.

## Datasets

| Dataset | Samples | Languages | PII types | Focus |
|---------|---------|-----------|-----------|-------|
| **ai4privacy** | 400K+ | en, de, fr, es, it, nl | email, phone, SSN, ID, passport, credit card | General PII, largest open dataset |
| **nemotron** | 100K | en | 55+ types (names, SSN, medical, financial) | Highest quality, broadest type coverage |
| **wikiann** | 282 langs | zh, en, ja, ko, de, uk + more | PER, ORG, LOC | Multilingual NER, covers all supported languages |
| **gretel_finance** | 56K | en, de, fr, es, it, nl, sv | names, addresses, financial IDs | Realistic financial documents |
| **conll2003** | 20K | en | PER, ORG, LOC, MISC | Classic NER baseline |
| **kaggle_piilo** | 7K | en | names, email, phone, address, ID, URL | Real student essays (not synthetic) |
| **n2c2_2014** | 1.3K | en | 25 PHI subtypes (names, dates, IDs, locations) | Clinical de-identification gold standard |
| **pii_bench_zh** | 5K | zh | phone, ID, bank card, plate, address, passport, email, person | First open Chinese PII benchmark (ours) |
| **pii_bench_zh_chat** | 3K | zh | same as above + noisy formatting | Chinese chat/IM noise stress test (ours) |

## Quick start

```bash
pip install datasets  # one-time dependency

# List available datasets
python -m tests.benchmark list

# Run a single dataset
python -m tests.benchmark ai4privacy --lang en --mode fast --limit 500

# Compare regex vs NER
python -m tests.benchmark ai4privacy --mode fast,ner --limit 200

# Run all datasets
python -m tests.benchmark all --mode fast --limit 1000

# Save results as JSON snapshot to a path
python -m tests.benchmark nemotron --mode fast --limit 1000 --save tests/benchmark/results/nemotron_fast.json

# Via build.sh
./build.sh bench en 500
```

## LLM-backed benchmarks: provider & model configuration

PRvL's multi-model runner (`tests/benchmark/prvl_multi_eval.py`) uses a shared
provider/model layer (`tests/benchmark/llm_providers.py`). API keys are read
only from environment variables (or explicit Python arguments) — never from
dotfiles or auth files — and are never written to snapshots.

Built-in presets:

| Provider | Base URL | Key env | Default models |
|---|---|---|---|
| `openrouter` (default) | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | GPT-5, Claude-Opus-4.5, Gemini-2.5-Pro, GLM-4.5 |
| `poe` | `https://api.poe.com/v1` | `POE_API_KEY` | GPT-5, Claude-Opus-4.5, Gemini-2.5-Pro, GLM-4.6 |
| `opencode-go` | `https://opencode.ai/inference/go/openai/v1` | `OPENCODE_GO_API_KEY` | Beam-Contributor, Iceman-Contributor-Free, SubQ-Savant-1.4-Free (zero-cost in the provider catalog on 2026-12-19; SubQ uses `/responses`; the required `x-opencode-session` header is generated per run) |

Discover and inspect the resolved configuration without making requests:

```bash
python -m tests.benchmark.prvl_multi_eval --list-providers
python -m tests.benchmark.prvl_multi_eval --provider opencode-go --dry-run
python -m tests.benchmark.prvl_multi_eval --provider opencode-go --models Beam-Contributor
```

`--models` accepts preset labels, raw model ids, or `Label=model-id` pairs.

Any OpenAI-compatible endpoint (chat completions or Responses API):

```bash
export MY_LLM_KEY=...
python -m tests.benchmark.prvl_multi_eval \
  --provider custom \
  --base-url https://example.test/v1 \
  --api-key-env MY_LLM_KEY \
  --models "My-Model=model-a,My-Reasoner=model-b"
```

Per-model API style (`openai-chat` / `openai-responses`), extra headers, a
session header, default models, or a judge model go in a JSON config passed with
`--config bench.json` (schema in the `llm_providers.py` module docstring;
precedence: CLI > config > `ARGUS_BENCH_*` env conveniences > built-in preset).
`--provider opencode-go` uses the free-model preset shown above; `opencode-go`
has no default judge, so `--judge` requires `--judge-model` (fail-fast before
any API call).

Failure handling: a missing API key exits 2; per-call HTTP failures are recorded
as explicit error rows (`privacy` / `reversibility` / `utility` = `null`,
`completion="error"`) and excluded from every aggregate denominator
(`aggregate[group].n` = valid rows, `.errors` = excluded rows; top-level
`api_errors`). The CLI exits 1 when `api_errors > 0` unless
`--allow-api-errors` is passed. `python -m tests.benchmark.recompute_prvl_tables
<snapshot> [--write]` recomputes aggregates with that rule (used to correct the
0.7.16 snapshot).

The older `reid_eval.py` / `reid_*` benchmarks keep their own legacy provider
table and are not wired to `llm_providers.py` yet.

## Architecture

```
tests/benchmark/
├── README.md
├── __main__.py              # CLI: python -m tests.benchmark
├── model.py                 # Sample, Entity, Result, TypeMetrics
├── evaluator.py             # Unified evaluation engine
├── report.py                # Terminal table + JSON snapshots
├── adapters/
│   ├── base.py              # DatasetAdapter ABC
│   ├── ai4privacy.py        # ai4privacy/pii-masking-400k
│   ├── nemotron.py          # nvidia/Nemotron-PII
│   ├── wikiann.py           # unimelb-nlp/wikiann (PAN-X)
│   ├── gretel_finance.py    # gretelai/synthetic_pii_finance_multilingual
│   └── conll2003.py         # eriktks/conll2003
├── data/                    # Cached downloads (.gitignore'd)
├── results/                 # JSON result snapshots (git-tracked)
├── test_benchmark.py        # Hand-labeled zh/en precision/recall
├── test_ai4privacy.py       # Regex-only ai4privacy evaluation
├── test_ai4privacy_full.py  # Three-layer comparison
├── test_prvl.py             # PRvL three-axis benchmark
├── test_performance.py      # Latency and throughput
└── test_concurrency.py      # Thread-safe concurrent redaction
```

### Adding a new dataset

Write one file in `adapters/`, implement `load()` → `Iterator[Sample]`, add `@register`:

```python
from . import register
from .base import DatasetAdapter


@register
class MyAdapter(DatasetAdapter):
    name = "my_dataset"
    url = "https://huggingface.co/datasets/org/my_dataset"
    languages = ["en", "zh"]

    def load(self, *, lang=None, limit=1000):
        from datasets import load_dataset

        ds = load_dataset("org/my_dataset", split="test", streaming=True)
        for ex in ds:
            # normalize to Sample(text, lang, entities=[Entity(text, type)])
            yield sample
```

Then import it in `adapters/__init__.py`. Done — CLI, evaluator, and reports all work automatically.

## Matching strategies

- **value** (default) — compare `(entity_text, entity_type)` sets. Good for regex evaluation.
- **span** — compare `(start, end, type)` with character tolerance. Better for NER evaluation where boundaries may differ slightly.

```bash
python -m tests.benchmark wikiann --match span --lang zh --limit 500
```

## Approach: three-layer evaluation

Unlike tools that only report overall F1, results are broken down by **layer contribution**:

```
Layer 1 (regex):    phone ✓  email ✓  SSN ✓  ID ✓  — high precision, limited scope
Layer 2 (NER):      person ✓  location ✓  org ✓   — adds name coverage
Layer 3 (semantic): context-dependent PII            — catches what patterns miss
```

Running `--mode fast` measures Layer 1 only. Running `--mode ner` measures Layers 1+2. The delta between them shows exactly what NER adds. This per-layer breakdown focuses improvement efforts where they matter most.

## Existing benchmark tests

Besides the dataset framework above, `tests/benchmark/` contains targeted benchmark tests:

| Test file | What it measures |
|-----------|-----------------|
| `test_benchmark.py` | Precision/recall against hand-labeled zh/en fixtures |
| `test_ai4privacy.py` | Regex-only evaluation on ai4privacy (streaming, 1K samples) |
| `test_ai4privacy_full.py` | Three-layer comparison (fast vs ner vs auto) on ai4privacy |
| `test_prvl.py` | PRvL three-axis score: Privacy, Reversibility, Language preservation |
| `test_performance.py` | Latency and throughput (short/medium/long text, batch, multi-lang) |
| `test_concurrency.py` | Thread-safe concurrent redaction |

Run all: `pytest tests/benchmark/ -v -s -p no:recording`

## Results

Results from `python -m tests.benchmark ... --save` are stored as JSON in `tests/benchmark/results/`. Each snapshot records dataset, mode, language, sample count, per-type metrics, and timestamp for regression tracking.
