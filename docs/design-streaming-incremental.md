# Streaming incremental detection — design notes

This document explains the sentence-bounded buffering algorithm
`StreamingRedactor` uses to handle entities that span chunk boundaries.

**History**: introduced as opt-in `incremental=True` in v0.5.7, made default in
v0.5.8 (with `incremental=False` deprecated), and made the only mode in v0.6.0
(the kwarg was removed).

## Problem

`StreamingRedactor.feed()` in v0.5.6 required each chunk to be a complete
logical unit (sentence / paragraph / turn). When upstream code feeds raw LLM
tokens or arbitrary byte chunks, an entity that straddles a chunk boundary
goes undetected:

```python
r = StreamingRedactor(salt=b"...")
r.feed("Call 1391")           # no entity detected
r.feed("2345678 today.")      # no entity detected
# Phone "13912345678" was split — both halves slip through unredacted.
```

This breaks the privacy contract whenever the producer's chunk size is not
under the consumer's control (most streaming LLM clients).

## Algorithm

We commit to detect on **complete sentence prefixes**, identified by a fixed
boundary set:

```
\n   。   .   ！   !   ？   ?   ；   ;
```

Each `feed(chunk)` call:

1. Concatenate `combined = self._inc_buffer + chunk`.
2. Find the rightmost boundary character in `combined`.
3. If found at position `b`: emit `combined[:b]`, keep `combined[b:]` as the
   new buffer.
4. If no boundary and `len(combined)` reaches the force-flush ceiling: forced
   flush. The base ceiling is `max_buffer` (4096). An in-flight opener raises
   that ceiling, so the flush is not unconditional at 4096 while a PEM
   private-key BEGIN or a JWT opener is in flight. Past that ceiling an
   in-flight or oversized JWT can leave an unredacted head whose carried
   suffix no longer matches (see `docs/known-issues.md`). This bounds growth
   on input without sentence punctuation (raw token streams, JSON, code
   blocks).
5. Otherwise: hold the buffer, return an empty `PseudonymLLMResult`.

`flush()` runs the forced-flush branch on whatever is left in the buffer at
end-of-stream.

The emitted prefix is run through the standard pipeline: `_detect()` →
`_replace_and_emit()` (realistic + audit) → `PseudonymLLMResult`. The
`existing_key` mechanism (already used for cross-chunk consistency) ensures
the same original value reuses the same fake even when first seen mid-stream.

## Why sentence boundaries (not byte-level partial regex)

A "true" byte-level partial regex state machine would track every pattern's
intermediate match state and emit entities the moment they're complete. It
would have lower latency on token streams without punctuation.

We rejected it for v0.5.7 because:

- **Implementation cost**: Python's `re` module doesn't support partial
  matching natively. A full state-machine approach requires either the
  third-party `regex` library (new runtime dependency) or hand-rolled
  per-pattern automata (large surface area, hard to keep correct as patterns
  evolve).
- **Recall scope**: typical LLM output contains sentence punctuation
  within a few hundred characters; sentence boundaries are sufficient for
  the dominant chat / summarization / writing use cases. Token streams
  without punctuation (raw JSON, code) are the documented edge case.
- **NER + L3 LLM compatibility**: Layer 2 NER and Layer 3 semantic detection
  operate on complete sentences anyway. A byte-level partial scheme would
  need per-layer adaptation; sentence boundaries are uniform.

The forced flush is the safety valve for the 2% case. The base is
`max_buffer` (4096); an in-flight opener raises that ceiling, so the flush is
not unconditional at 4096 while the opener is in flight.

## Public API

`StreamingRedactor.__init__(salt=..., lang=..., mode=..., ...)`. Sentence-bounded
buffering is the only mode in v0.6.0+.

- `feed(chunk)` may return an empty `PseudonymLLMResult` (caller must check
  before using).
- `flush()` should be called once at end-of-stream to drain a no-boundary
  tail.

`existing_key` and `aggregate_key()` build up the unified key dict as
entities are emitted. `export_state()` / `from_state()` round-trip the
incremental buffer (`_inc_buffer`) and context length, so a session that
pauses mid-sentence and resumes via `from_state()` keeps the incomplete tail:
a PII value straddling the checkpoint is redacted after resume, not leaked
(covered by the checkpoint-mid-PII straddle tests).

## Private internals

One private module in `glue/`:

- `src/argus_redact/glue/_detect_partial.py` — internal (side-effect-free) helpers
  used by `StreamingRedactor`'s incremental branch: `_last_boundary_index(text)`
  finds the last sentence boundary, and `_context_cut(text, ..., force_flush=)`
  decides how much buffered prefix is safe to emit (with a `force_flush=True`
  path for end-of-stream cases).

## Limitations & roadmap

- **NER cost**: every emit-segment runs the full L1+L2+L3 pipeline. For long
  streams with frequent sentence breaks this is N detections instead of 1.
  Mitigations on the table for v0.5.8+: (a) lazy NER (only if L1 found
  high-density PII), (b) explicit `min_emit_chunk` threshold to amortize.
- **Mid-stream state schema**: `export_state()` round-trips `_inc_buffer` and
  the context length, so a long-running session that pauses mid-sentence and
  resumes via `from_state()` keeps the incomplete tail (a PII value straddling
  the checkpoint stays whole and is redacted after resume — tested).
- **Byte-level partial detection** (a true state machine across regex
  patterns) is a future candidate when token-stream latency demands it.
