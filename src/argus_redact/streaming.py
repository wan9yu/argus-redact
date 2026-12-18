"""Streaming pseudonym-llm redaction and restoration.

Two complementary classes:
- ``StreamingRestorer`` — buffer streaming LLM output and restore at sentence boundaries.
- ``StreamingRedactor`` — chunked input redaction with cross-chunk key continuity
  (same original value across chunks maps to same realistic fake). Detects ONCE over
  a buffer carrying ±W (``_EVIDENCE_CONTEXT_WINDOW``) of context and redacts the emit
  range with that detection — so streaming evidence-gated detection equals batch.
  Call ``flush()`` at end-of-stream to drain the held-back tail.

True byte-level streaming with realistic mode requires complete entity boundaries
and is roadmapped for a later release.
"""

from __future__ import annotations

import bisect
import dataclasses
import threading
import warnings

from argus_redact._core_loader import _core
from argus_redact._types import PatternMatch, PseudonymLLMResult
from argus_redact.exceptions import SecurityWarning
from argus_redact.glue._detect_partial import (
    _EVIDENCE_CONTEXT_WINDOW,
    DEFAULT_MAX_BUFFER,
    _context_cut,
)
from argus_redact.glue.redact_pseudonym_llm import (
    _check_input_pollution,
    _put_key_checked,
    _salt_to_bytes,
    redact_pseudonym_llm,
)
from argus_redact.pure.replacer import warn_alias_collisions, warn_coverage_restored
from argus_redact.pure.restore import _normalize_aliases, make_structured_restorer


def _empty_result() -> PseudonymLLMResult:
    # Fresh instance per call: backing storage is a mutable dict — sharing a
    # singleton would let one caller's mutation leak into another caller's
    # "empty" result.
    return PseudonymLLMResult(
        audit_text="", downstream_text="", display_text="", key={}, aliases={}
    )


# Integer schema version stamped into export_state() output. Decoupled from
# the package version on purpose — bumped only when the state shape itself
# changes, so most package releases leave it untouched.
_STATE_SCHEMA_VERSION = 1


def _resolve_state_salt(state: dict, salt: bytes | None) -> bytes:
    """Resolve the effective salt for ``StreamingRedactor.from_state``.

    Caller-supplied ``salt`` wins; legacy v0.6.0/v0.6.1 dumps with embedded
    ``state["salt"]`` still load (with DeprecationWarning); raise if neither.
    """
    if salt is not None:
        return salt
    embedded = state.get("salt")
    if embedded is None:
        raise ValueError(
            "from_state requires salt= kwarg (state does not contain an "
            "embedded salt). Pass the salt held out-of-band: "
            "StreamingRedactor.from_state(state, salt=<bytes>)."
        )
    warnings.warn(
        "Loading state with embedded salt is deprecated; pass salt= kwarg "
        "explicitly. Embedded-salt state will be rejected in a future release.",
        DeprecationWarning,
        stacklevel=3,
    )
    return bytes.fromhex(embedded)


class StreamingRestorer:
    """Buffer streaming LLM output and restore PII at boundaries.

    Strategies:
        "sentence" (default) — flush at sentence boundaries (。.！!？?；;\\n)
        "none" — flush on every chunk, with no sentence buffering

    Neither strategy ever cuts through a pseudonym: both route their flush
    through ``_force_flush_split``, which holds back the tail that could still
    be (or could still grow into) a key fake or alias. "none" therefore emits
    per chunk minus that bounded tail — it does NOT restore each chunk in
    isolation, which would leave every boundary-straddling pseudonym
    unrestored. Held-back text is drained by ``flush()``.

    ``max_buffer`` (default ``DEFAULT_MAX_BUFFER``, mirrors ``StreamingRedactor``)
    bounds the "sentence" strategy's buffer: a reply that never emits a
    terminator is force-flushed instead of accumulating without limit. The
    held-back tail adds a fixed headroom of at most the longest fake/alias on
    top — plus, only when the key or aliases contain an all-digit fake, a
    further digit-run hold-back (capped at ``max_buffer // 2``) so a numeric
    splice can't land across a force-flush boundary (see
    ``_force_flush_split``).

    ``aliases`` (optional) mirrors batch ``restore(text, key, aliases=...)`` —
    the alternate transliterations ``redact_pseudonym_llm`` returns in its
    ``aliases`` field. Without it an LLM that rewrites 张伟 as "Cai Yun" leaves
    the mention unrestored on the streaming path but restored on the batch one.

    Every restore here runs through an unguarded session (no per-call anchor is
    possible mid-stream); the first time a ``feed()``/``flush()`` call actually
    reinserts a pseudonym, the instance emits a one-time ``SecurityWarning``
    naming that risk.

    Thread safety: construct one ``StreamingRestorer`` per thread / per
    session; do NOT share a single instance across threads. Internally it
    holds a `_core.StructuredRestorer` session, and ``feed()``/``flush()``
    borrow that session's Rust-side state on every call — a concurrent call
    on a SHARED instance from another thread (or a concurrent
    ``wipe()``/``close()`` on the underlying session) hits the runtime borrow
    check and raises ``Already borrowed``. Mirrors the single-session
    contract ``StreamingRedactor`` documents above (construct one per logical
    session and discard it when done).

    Usage:
        restorer = StreamingRestorer(key)
        for chunk in llm_stream:
            restored_chunk = restorer.feed(chunk)
            if restored_chunk:
                yield restored_chunk
        final = restorer.flush()
        if final:
            yield final
    """

    BOUNDARIES = ("\n", "。", ".", "！", "!", "？", "?", "；", ";")

    def __init__(
        self,
        key: dict,
        strategy: str = "sentence",
        max_buffer: int = DEFAULT_MAX_BUFFER,
        *,
        aliases: dict[str, tuple[str, ...]] | None = None,
    ):
        # FIRST statement: `_normalize_aliases` both validates AND coerces —
        # the historical `{k: tuple(v) for k, v in (aliases or {}).items()}`
        # here blindly mangled a bare string into a per-character tuple
        # (`"abc"` -> `('a', 'b', 'c')`) instead of rejecting it.
        self._aliases = _normalize_aliases(aliases)
        # dict(key): the session copies the key anyway, so aliasing the
        # caller's dict here would let a post-construction mutation change
        # _force_flush_split's hold decisions while the restorable set stayed
        # frozen — the two halves of the class disagreeing about the key.
        self._key = dict(key)
        # Precompiles the key/alias merge + regex once, up front, instead of
        # re-merging/re-compiling on every feed()/flush() call — mirrors
        # StreamingRedactor's one-time setup cost. self._key is kept
        # alongside (not replaced) because _force_flush_split's straddle scan
        # over key fakes still needs the plain dict.
        self._session = make_structured_restorer(self._key, aliases=self._aliases or None)
        # An alias claimed by two originals means the restored value for that
        # alias may be the WRONG IDENTITY — the same condition batch `restore`
        # warns about, single-sourced through `warn_alias_collisions`. The
        # collisions are resolved once when the session merges the key, so this
        # fires at construction rather than once per feed().
        warn_alias_collisions(list(self._session.alias_collisions))
        # Every string the session can substitute — fakes AND aliases. The
        # straddle scan must cover both: an alias cut in half is just as
        # unrestorable as a fake cut in half.
        restorable = tuple(
            s for s in (*self._key, *(a for v in self._aliases.values() for a in v)) if s
        )
        # Fixed headroom the hold-back may consume on top of max_buffer (see
        # _force_flush_split). 0 for an empty key.
        self._longest = max((len(s) for s in restorable), default=0)
        # True iff at least one restorable string (a key fake or an alias) is
        # all-digits. The digit-run hold-back in `_force_flush_split` guards a
        # hazard that only exists when a numeric fake could be sitting at the
        # cut boundary — the core's restore matcher only digit-bounds ALL-DIGIT
        # keys (see `escaped_alternation_digit_bounded` in reserved_range.rs),
        # so with no numeric restorable there is nothing for the hold-back to
        # protect, and holding back anyway is a pure latency regression (up to
        # `max_buffer // 2`) on every other key.
        self._has_numeric_restorable = any(s.isdigit() for s in restorable)
        # Sorted once so `_force_flush_split` can answer its single question —
        # "is this buffer suffix a PREFIX of something restorable?" — with a
        # bisect instead of a scan over every fake. Lexicographic order puts all
        # strings sharing a prefix in one contiguous block that starts exactly
        # at `bisect_left(prefix)`, so one probe decides it. That makes the hold
        # scan O(longest x log(key)) per call instead of O(key x longest^2) —
        # on the "none" strategy it runs on EVERY chunk, so the per-chunk cost
        # must not track the key size. Memory is the same order as the key
        # itself (a prefix SET would be the key size times the fake length).
        self._sorted_restorable = sorted(restorable)
        self._buffer = ""
        # Serialises the buffer read-modify-write in feed()/flush(). Without it
        # two threads sharing one instance interleave `self._buffer += chunk` /
        # split / `self._buffer = residual` at an interpreter switch point and
        # splice each other's tokens into the buffer. The lock makes that RMW
        # atomic; the underlying Rust session's `restore_cell` (`&mut self`)
        # runs OUTSIDE it, so a genuinely concurrent restore still trips the
        # runtime borrow check and raises `Already borrowed` rather than
        # corrupting output — one instance per session remains the contract.
        self._lock = threading.Lock()
        if strategy not in ("sentence", "none"):
            raise ValueError(f"Unknown strategy '{strategy}'. Use 'sentence' or 'none'.")
        self._strategy = strategy
        # H7: mirrors StreamingRedactor's max_buffer — an LLM reply that never
        # emits a sentence terminator would otherwise buffer forever and get
        # re-scanned (by ``_core.streaming_restorer_split``) in full on every
        # ``feed()`` call, an O(N^2) CPU/memory pressure path on untrusted
        # model output. See ``_force_flush_split`` for the bounded-drain path.
        self._max_buffer = max_buffer
        # H6: one-time signal that this instance actually reinserted a
        # pseudonym via the unguarded session below (see the rationale in
        # feed()/flush(): the session snapshots the key at construction — a
        # stored key, no per-call anchor) — fires at most once per instance,
        # the first time a substitution really happens (not on every feed()).
        self._warned = False

    def _warn_if_substituted(self, before: str, after: str) -> None:
        """Emit the one-time H6 SecurityWarning on the first real substitution.

        ``after != before`` is the only reliable witness that ``restore``
        actually replaced a pseudonym with its original — comparing the
        emitted segment (not the whole buffer) so the warning fires exactly
        when a real reinsertion happens, not on every feed()/flush() call.
        """
        if self._warned or after == before:
            return
        warnings.warn(
            "streaming restore is unguarded — a pseudonym from untrusted "
            "output was reinserted without provenance/scope checks",
            SecurityWarning,
            stacklevel=3,
        )
        self._warned = True

    def _hold_back(self, text: str) -> int:
        """Number of trailing chars of ``text`` that are unsafe to cut after,
        because a later chunk could still change what they mean.

        This is the shared straddle-safety step. BOTH flush paths route through
        it: the ``"none"`` strategy (and the sentence strategy's max_buffer
        force-flush) apply it to the whole buffer via ``_force_flush_split``, and
        the sentence strategy applies it to the ``complete`` half of its boundary
        split (see ``feed``) — a sentence boundary can fall INSIDE a restorable
        that contains ``". "`` (the built-in en fake ``John Q. Public``, every
        ``Mr./Dr. <Surname>`` honorific alias), and without this hold-back the
        split would cut the restorable in two and leave the pseudonym
        unrestored.

        The held tail is the longest ``text`` suffix that is a prefix of some
        restorable string (a key ``fake`` or one of its ``aliases``), INCLUDING
        the whole string. Two distinct hazards, one scan:

        - a STRICT prefix (``n < len(s)``) — a subsequent chunk could complete it
          into a real substitution target, and ``restore``'s exact-substring
          match would otherwise fail on BOTH halves of a token split mid-flush,
          silently corrupting the round-trip rather than raising;
        - a COMPLETE match (``n == len(s)``) — the next char can turn a valid
          match into a NON-token. The core deliberately refuses to restore a
          numeric fake embedded in a longer digit run (see
          ``restore_numeric_key_respects_digit_boundary`` in ``restore.rs``:
          "otherwise restore splices a real original into an unrelated number").
          Cutting immediately after a whole fake makes each half digit-bounded
          on its own and performs exactly the splice the core refuses. So a
          trailing complete fake is held too, until the following char is known.

        Mirrors ``StreamingRedactor``'s straddle-snap safety (see
        ``bounded_drain_cut`` in ``crates/argus-redact-core/src/streaming.rs``),
        adapted to restore's exact-string keys instead of detected entity spans.

        Forward progress and the memory bound both follow from the returned hold
        being ``<= max(max_buffer, longest)``: once the buffer exceeds that fixed
        headroom the cut is necessarily >= 1, so the buffer is bounded and no
        token is ever split to satisfy the bound.
        """
        hold = 0
        # `self._longest` (not `- 1`): a trailing COMPLETE match is held too.
        # Longest first, so the first hit is the answer.
        for n in range(min(self._longest, len(text)), 0, -1):
            suffix = text[-n:]
            i = bisect.bisect_left(self._sorted_restorable, suffix)
            if i < len(self._sorted_restorable) and self._sorted_restorable[i].startswith(suffix):
                hold = n
                break
        # The cut ENDS a string, so it manufactures a token boundary that the
        # full text did not have. `restore`'s matcher is digit-bounded — a
        # numeric fake may not match inside a longer run of digits — so a cut
        # landing at the head of a digit run drops the blocking digit into the
        # emitted half and leaves the fake at position 0 of the residual, where
        # it now matches. The original it stands for is then spliced into the
        # middle of an unrelated number, a splice one-shot restore refuses.
        # Holding the whole trailing digit run keeps the run intact across the
        # cut so both halves see the same neighbours the full text had.
        #
        # The scan above does NOT subsume this: it holds a trailing complete
        # fake, which puts the cut exactly at the fake's head — precisely where
        # a preceding digit gets stranded on the wrong side.
        #
        # Capped at half the buffer budget so a pathological all-digit blob
        # (longer than the budget, no boundary anywhere) still drains at least
        # max_buffer // 2 characters per force-flush instead of stalling — the
        # same token-integrity-for-a-memory-bound trade the `hold` cap below
        # already makes for an over-long fake. (When applied to the sentence
        # split's ``complete``, the tail char is always a boundary char, never a
        # digit, so this run is empty there — the scan above is what recovers
        # ``John Q. Public``.)
        #
        # Only when the key/aliases actually contain an all-digit fake: with
        # none, no cut can produce the digit-boundary splice this guards
        # against (see `_has_numeric_restorable`), so holding back a trailing
        # digit run unconditionally was a latency regression with no matching
        # hazard.
        digit_run = 0
        if self._has_numeric_restorable:
            digit_cap = min(len(text), max(1, self._max_buffer // 2))
            while digit_run < digit_cap and text[-1 - digit_run].isdigit():
                digit_run += 1
        hold = max(hold, digit_run)
        # Bound the hold by the fixed headroom rather than by max_buffer. The
        # scan already guarantees hold <= self._longest; the explicit cap keeps
        # the invariant local and readable. Capping at max_buffer instead (the
        # pre-fix behaviour) split any fake longer than max_buffer mid-token,
        # leaving the pseudonym unrestored in the user-visible output — a bound
        # far stricter than forward progress requires.
        return min(hold, max(self._max_buffer, self._longest))

    def _force_flush_split(self) -> tuple[str, str]:
        """Bounded-drain split: flush the buffer up to the last position that is
        safe to cut, holding back (via ``_hold_back``) the tail that a later
        chunk could still change the meaning of.
        """
        buffer = self._buffer
        cut = len(buffer) - self._hold_back(buffer)
        return buffer[:cut], buffer[cut:]

    def feed(self, chunk: str) -> str:
        """Feed a chunk. Returns restored text based on strategy.

        The boundary split delegates to ``_core.streaming_restorer_split`` (the
        SSOT), which shares the redactor's ``_last_boundary_index`` rule: ``\\n``
        and the CJK ``。！？；`` always count; the ASCII ``.!?;`` count ONLY when
        the next buffer char is whitespace, and NEVER at the buffer end. A bare
        trailing ASCII ``.`` is ambiguous — it can be a realistic fake's internal
        dot (``user16068@example.net``, an IPv4 octet) sitting at the rightmost
        position of this ``feed``. Flushing on it would emit a half-token
        (``…@example.``) and restore the fragment, leaving the pseudonym
        unrestored; so the split holds the dot until the next chunk disambiguates.
        Returns ``(complete, residual)`` (``("", buffer)`` when no real boundary
        is present).
        """
        # Unguarded throughout: a streaming restore has no per-call anchor to
        # verify against — the provenance nonce only arrives at the end of a
        # stream, so per-chunk guarding is structurally impossible. self._session
        # is the explicit unguarded opt-out (a stored key, no per-call anchor),
        # not the fail-closed default.
        #
        # The buffer read-modify-write is under self._lock so it is atomic
        # against a concurrent feed()/flush() (see __init__). `restore_cell`
        # runs OUTSIDE the lock: it is the Rust session's exclusive-borrow
        # backstop, so a genuinely concurrent restore raises `Already borrowed`
        # instead of silently corrupting output.
        with self._lock:
            self._buffer += chunk

            if self._strategy == "none":
                # No sentence buffering — emit as much as the straddle scan
                # allows, every chunk. Restoring the bare `chunk` instead (the
                # pre-fix behaviour) restored each chunk in isolation, so ANY
                # pseudonym straddling a chunk boundary was never restored at
                # all: fed one char at a time, nothing was restored. The
                # held-back tail is bounded by the longest fake/alias, so
                # per-chunk latency is kept.
                complete, self._buffer = self._force_flush_split()
            else:
                complete, residual = _core.streaming_restorer_split(self._buffer)
                if complete:
                    # The sentence split can cut THROUGH a restorable that
                    # contains ". ": ``streaming_restorer_split`` treats an ASCII
                    # `.` before whitespace as a sentence end, so `John Q. Public`
                    # (the built-in en fake) and every `Mr./Dr. <Surname>` alias
                    # split at their interior dot — `complete` ends `…John Q.`,
                    # `residual` starts `Public…`, neither half matches the key,
                    # and the pseudonym is emitted verbatim, never restored. Hold
                    # a `complete`-tail that is a prefix of some restorable back
                    # into `residual` (the SAME straddle scan `_force_flush_split`
                    # applies to the whole buffer), so the restorable reassembles
                    # and restores once the rest of it arrives. Bounded by the
                    # longest restorable, so a genuine boundary NOT inside a
                    # restorable still cuts there (hold == 0).
                    hold = self._hold_back(complete)
                    if hold:
                        residual = complete[len(complete) - hold :] + residual
                        complete = complete[: len(complete) - hold]
                # H7: no sentence boundary anywhere in the buffer yet (or the
                # hold-back pulled the whole `complete` back). Left unchecked this
                # buffers the entire stream and re-scans it in full on every
                # feed() — bound it via force-flush once it grows past
                # max_buffer, instead of accumulating without limit.
                if not complete and len(self._buffer) > self._max_buffer:
                    complete, residual = self._force_flush_split()
                if complete:
                    self._buffer = residual

        if not complete:
            return ""
        result = self._session.restore_cell(complete)
        self._warn_if_substituted(complete, result)
        return result

    def flush(self) -> str:
        """Flush remaining buffer."""
        # Same split as feed(): drain the buffer under the lock (atomic RMW),
        # then restore OUTSIDE it so the session's exclusive borrow still backs
        # a concurrent call (see feed() and __init__).
        with self._lock:
            if not self._buffer:
                return ""
            buffer = self._buffer
            self._buffer = ""
        result = self._session.restore_cell(buffer)  # see feed(): no per-call anchor
        self._warn_if_substituted(buffer, result)
        return result


class StreamingRedactor:
    """Sentence-bounded incremental redaction with cross-chunk key continuity.

    Each ``.feed(chunk)`` accumulates input into a buffer that always carries
    ±W (``_EVIDENCE_CONTEXT_WINDOW`` = 128 chars) of context, then emits the
    range up to the last sentence boundary that still leaves ≥ W chars of
    forward context — redacted using a single full-buffer detection pass (not a
    re-detect of the bare slice). This makes streaming evidence-gated detection
    equal to batch: a candidate's ±W cue / proximate-PII window is always in
    scope. Call ``flush()`` at end-of-stream to drain the held-back tail with
    the same guarantee as batch's view of the end. Same original value across
    chunks maps to the same fake (via shared salt + accumulated key dict).

    Key retention: ``_accumulated_key`` grows monotonically over the session.
    Construct one ``StreamingRedactor`` per logical session and discard it when
    the session ends; long-running services that share one redactor across
    unrelated conversations will accumulate unbounded entries.

    Usage:
        redactor = StreamingRedactor(salt=b"my-secret-salt", lang="zh")
        for chunk in input_stream:
            result = redactor.feed(chunk)
            if result.downstream_text:
                send_to_llm(result.downstream_text)
        final = redactor.flush()
        if final.downstream_text:
            send_to_llm(final.downstream_text)
        # Aggregate key for cross-chunk restore
        full_key = redactor.aggregate_key()
    """

    def __init__(
        self,
        *,
        salt: int | bytes,
        display_marker: str | None = None,
        lang: str | list[str] = "zh",
        mode: str = "fast",
        names: list[str] | None = None,
        types: list[str] | None = None,
        types_exclude: list[str] | None = None,
        strict_input: bool = True,
        reserved_names: dict[str, tuple[str, ...]] | None = None,
    ):
        if not isinstance(salt, (int, bytes, bytearray)):
            raise TypeError(f"salt must be int or bytes, got {type(salt).__name__}")
        self._salt = _salt_to_bytes(salt)
        self._display_marker = display_marker
        self._lang = lang
        self._mode = mode
        self._names = names
        self._types = types
        self._types_exclude = types_exclude
        self._strict_input = strict_input
        self._reserved_names = reserved_names
        self._inc_buffer: str = ""
        # Length (CHARS) of the already-emitted left-context prefix retained at
        # the front of ``_inc_buffer`` for detection only (never re-emitted).
        # 0 initially; ``min(prev_cut, _EVIDENCE_CONTEXT_WINDOW)`` after each emit.
        self._ctx_len: int = 0
        self._accumulated_key: dict[str, str] = {}
        # Realistic-fake-only subset of `_accumulated_key` (excludes audit-space
        # placeholders). Fed back as `existing_key=` to the realistic pass ONLY
        # (see `_redact_and_merge`) so its reverse_index can never resolve a
        # recurring original to an audit placeholder.
        self._accumulated_realistic_key: dict[str, str] = {}
        self._accumulated_types: dict[str, str] = {}

    def _cut(self, force_flush: bool) -> tuple[int, bool, list[PatternMatch]]:
        """Run one ``_context_cut`` detection over the retained buffer and emit
        the coverage-restored warning. ``force_flush`` is the ONLY thing that
        differs between the mid-stream ``feed()`` cut (hold back ≥ W chars of
        forward context) and the end-of-stream ``flush()`` drain (drain to len
        with batch's view of the tail). Returns the raw ``_context_cut`` result
        ``(cut, redetect, entities)``; ``flush()`` ignores ``redetect`` since
        force_flush never sets it.
        """
        _restored_types: list[str] = []
        cut, redetect, entities = _context_cut(
            self._inc_buffer,
            self._ctx_len,
            lang=self._lang,
            mode=self._mode,
            names=self._names,
            types=self._types,
            types_exclude=self._types_exclude,
            max_buffer=DEFAULT_MAX_BUFFER,
            force_flush=force_flush,
            restored_types=_restored_types,
        )
        # Warn regardless of the emit-or-hold branch in the caller: the
        # restoration already happened inside this round's _detect call (over the
        # full buffer), even on a round that ends up holding everything back.
        warn_coverage_restored(_restored_types)
        return cut, redetect, entities

    def feed(self, chunk: str) -> PseudonymLLMResult:
        """Accumulate ``chunk`` and emit up to the context-cut boundary, redacted.

        Returns an empty ``PseudonymLLMResult`` when the buffer hasn't reached a
        safe cut yet (less than ``_EVIDENCE_CONTEXT_WINDOW`` chars of forward
        context available). Call ``flush()`` at end-of-stream to drain the tail.
        Cross-chunk consistency is preserved via the shared accumulated key.
        """
        # Eager pollution check: run on the incoming chunk before buffering so
        # re-injected reserved-range values are caught even if the buffer hasn't
        # reached a cut yet (the check inside redact_pseudonym_llm only fires at
        # emit time, which may be deferred).
        if self._strict_input:
            _check_input_pollution(chunk, reserved_names=self._reserved_names)

        self._inc_buffer += chunk
        cut, redetect, entities = self._cut(force_flush=False)
        if cut <= self._ctx_len:
            return _empty_result()

        ctx = self._ctx_len  # snapshot before mutation
        emit = self._inc_buffer[ctx:cut]
        # On the forced bounded-drain split (``redetect``), the full-buffer
        # straddler would be dropped by ``_shift_entities`` and its head leaked
        # raw; re-detect the emit slice instead (``shifted=None`` →
        # ``redact_pseudonym_llm`` detects internally). A boundary-less
        # mega-buffer carries no cross-sentence evidence, so re-detecting the
        # bare slice is correct here (pre-rework drain safety).
        shifted = None if redetect else self._shift_entities(entities, ctx, cut)
        # Carry the last W chars (already emitted, for left-context) plus pending.
        lo = max(0, cut - _EVIDENCE_CONTEXT_WINDOW)
        self._inc_buffer = self._inc_buffer[lo:]
        self._ctx_len = cut - lo
        return self._redact_and_merge(emit, shifted)

    def flush(self) -> PseudonymLLMResult:
        """End-of-stream flush — drain pending buffer with no hold-back.

        Detects once on the full retained buffer (left-context ++ pending) with
        ``force_flush=True`` so the emit range sees end-of-stream context (≡
        batch's view of the tail). Returns an empty ``PseudonymLLMResult`` if
        the buffer is empty (no pending text beyond the left-context). Resets
        state.
        """
        if len(self._inc_buffer) <= self._ctx_len:
            self._inc_buffer = ""
            self._ctx_len = 0
            return _empty_result()
        cut, _redetect, entities = self._cut(force_flush=True)
        # force_flush never sets redetect (it drains to len with full-buffer
        # context ≡ batch's view of the tail), so always range-shift.
        ctx = self._ctx_len  # snapshot before reset
        emit = self._inc_buffer[ctx:cut]
        shifted = self._shift_entities(entities, ctx, cut)
        self._inc_buffer = ""
        self._ctx_len = 0
        return self._redact_and_merge(emit, shifted)

    @staticmethod
    def _shift_entities(entities: list[PatternMatch], lo: int, hi: int) -> list[PatternMatch]:
        """Re-base the final entity set onto the emit slice ``[lo, hi)``.

        Exact mirror of the core SSOT ``shift_spans`` (see
        ``crates/argus-redact-core/src/streaming.rs``): keep every entity that
        ENDS within the range (``lo < end ≤ hi``) and subtract ``lo`` from its
        offsets. The context-cut straddle snap guarantees no entity has
        ``end > hi``, so the forward edge never splits one. An entity whose head
        reaches back into the already-emitted left-context (``start < lo``) is
        CLAMPED (``start → lo`` via ``max(0, …)``): its head is committed
        plaintext we cannot rewrite, but its in-range tail is still redacted —
        the direct-PII pattern that only completed once the retained
        left-context joined it.

        For a clamped straddler the ``text`` is also TRUNCATED to its in-range
        tail (drop the ``lo − start`` head chars), so the fake maps to exactly
        the chars the emit range covers. Without this the key would map
        ``fake → full original`` while only the tail is spliced, and restore
        would expand the fake back over the already-emitted head — a round-trip
        corruption. Entities are non-overlapping (merged), so at most one
        straddles ``lo`` and the clamp can never overlap a neighbour.
        """
        result = []
        for e in entities:
            if lo < e.end <= hi:
                drop = max(0, lo - e.start)  # head chars in the left-context
                text = e.text[drop:] if drop else e.text
                result.append(
                    dataclasses.replace(e, start=max(0, e.start - lo), end=e.end - lo, text=text)
                )
        return result

    def _redact_and_merge(
        self, text: str, entities: list[PatternMatch] | None
    ) -> PseudonymLLMResult:
        result = redact_pseudonym_llm(
            text,
            salt=self._salt,
            display_marker=self._display_marker,
            lang=self._lang,
            mode=self._mode,
            names=self._names,
            types=self._types,
            types_exclude=self._types_exclude,
            strict_input=self._strict_input,
            reserved_names=self._reserved_names,
            # Realistic-only (never the unified key): `redact_pseudonym_llm`
            # threads `existing_key` into the REALISTIC pass alone (the audit
            # pass always starts fresh). Feeding the unified key here would let
            # the realistic pass's reverse_index — built by inverting
            # existing_key, a Rust HashMap with randomized iteration order —
            # resolve a recurring original to an audit placeholder (P-NNNNN /
            # [TYPE-NNNNN]) instead of its realistic fake, nondeterministically
            # leaking an audit-space token into downstream_text.
            existing_key=self._accumulated_realistic_key,
            # ``None`` on the forced bounded-drain split → redact_pseudonym_llm
            # re-detects the bare emit slice internally (pre-rework drain safety);
            # otherwise the range-shifted full-buffer detection.
            _pre_detected=entities,
            # DO NOT opt out of the emit-time pollution scan. The eager
            # _check_input_pollution in feed() is a WHOLE-TOKEN regex, so it is
            # only a cheap fast path: a reserved-range value split across
            # feed-chunk boundaries (real streaming deltas are token-sized)
            # matches neither half. This emit-time scan runs over the REASSEMBLED
            # emit slice ``text`` (= buffer[ctx:cut]), where a reserved value
            # split across FEED chunks but landing within one emit slice is whole
            # again — the guard for the common streaming case. ``text`` excludes
            # the retained left-context, so the scan sees only new input and never
            # double-fires on already-emitted text; and the buffer only ever holds
            # INPUT (never argus's own fakes), so the scan cannot spuriously raise
            # on a fake this redactor produced. It fires exactly when
            # ``strict_input=True`` (opt-out preserved for ``strict_input=False``
            # via redact_pseudonym_llm's own guard).
            # RESIDUAL (not a complete guard): a reserved value straddling an
            # EMIT cut — head already emitted into the left-context, tail in this
            # slice — is seen only in fragments by each scan and is not caught.
            # Reaching it needs a reserved value the context-cut did not snap
            # around, then a boundary-less run; closing it would need a
            # left-context-aware, overlap-only scan (to avoid re-firing on
            # already-emitted text), deferred as disproportionate to that case.
        )
        # `result.downstream_key` (v0.8.2+) is the EXACT realistic-only key
        # `redact_pseudonym_llm` computed internally, before it was unioned
        # into `result.key` (the unified realistic+audit key). Using this
        # exact source — rather than a `fake in result.downstream_text`
        # substring heuristic — avoids both false positives (an audit
        # placeholder that happens to be a substring of some unrelated
        # downstream text) and false negatives.
        #
        # The realistic (LLM-facing) codes carry the identity-splice guarantee:
        # the realistic pass threads `_accumulated_realistic_key` as its
        # existing_key, so a recurring original reuses its code and a new original
        # gets a fresh one. A realistic code mapping to two different originals is
        # therefore an integrity failure, not a normal event — `_put_key_checked`
        # fails loud rather than silently dropping one (the pre-fix `setdefault`).
        for fake, original in result.downstream_key.items():
            _put_key_checked(self._accumulated_realistic_key, fake, original)
        # Public unified aggregate. Realistic codes carry the same guard; the
        # bracketed [PREFIX-NNNNN] audit placeholders are minted fresh per emit
        # (the audit pass runs with existing_key=None), so the SAME placeholder may
        # legitimately label different originals across emits — those accumulate
        # first-seen, matching the pre-existing tolerant behaviour. They never
        # appear in downstream text, so aggregate-key restore of the LLM reply is
        # unaffected, and after the audit face moved to a bracketed namespace an
        # audit placeholder can never equal a realistic code.
        for fake, original in result.key.items():
            if fake in result.downstream_key:
                _put_key_checked(self._accumulated_key, fake, original)
            else:
                self._accumulated_key.setdefault(fake, original)
        for fake, t in result.types.items():
            self._accumulated_types.setdefault(fake, t)
        return result

    def aggregate_key(self) -> dict[str, str]:
        """Return a copy of the unified key across all fed chunks."""
        return dict(self._accumulated_key)

    def aggregate_types(self) -> dict[str, str]:
        """Return a copy of the fake → SSOT PII type map across all fed chunks."""
        return dict(self._accumulated_types)

    def export_state(self, *, include_salt: bool = False) -> dict:
        """Serialize this redactor's state to a JSON-friendly dict.

        ⚠️ The salt is the cryptographic root of trust — by default v0.6.2+
        excludes it from the output. ``accumulated_key`` still carries
        plaintext originals; encrypt the dict at rest if persisted.

        Pass ``include_salt=True`` for v0.6.0/v0.6.1-shaped exports (deprecated;
        will be removed in a future release). Prefer storing the salt out-of-band
        and passing it to ``from_state(state, salt=...)`` on resume.
        """
        state = {
            "version": _STATE_SCHEMA_VERSION,
            "accumulated_key": dict(self._accumulated_key),
            # Realistic-fake-only subset of accumulated_key (see the
            # existing_key derivation in _redact_and_merge). Additive field
            # with a {} default in from_state
            # — older (pre-fix) dumps load cleanly but resume with an empty
            # realistic-only key, so an original already carried in
            # accumulated_key from before the resume may mint a second,
            # distinct realistic fake post-resume; no version bump needed
            # since this only affects cross-version resume, not correctness
            # within a single schema version.
            "accumulated_realistic_key": dict(self._accumulated_realistic_key),
            # fake → SSOT PII type accumulated across chunks (backs aggregate_types).
            # Additive field with a {} default in from_state — older dumps load
            # cleanly, so no schema bump (same contract as inc_buffer/ctx_len).
            "accumulated_types": dict(self._accumulated_types),
            # In-flight tail accumulated past the last sentence boundary. Must be
            # carried across a checkpoint or end-of-stream text is silently lost
            # on resume. Additive field — older (field-less) dumps load fine via
            # the .get("inc_buffer", "") default in from_state, so no version bump.
            "inc_buffer": self._inc_buffer,
            # Length of the already-emitted left-context prefix retained at the
            # front of inc_buffer. Additive field with default 0 — older dumps
            # load cleanly via .get("ctx_len", 0), no version bump.
            "ctx_len": self._ctx_len,
            "lang": self._lang,
            "mode": self._mode,
            "display_marker": self._display_marker,
            "names": list(self._names) if self._names is not None else None,
            "types": list(self._types) if self._types is not None else None,
            "types_exclude": (
                list(self._types_exclude) if self._types_exclude is not None else None
            ),
            "strict_input": self._strict_input,
            "reserved_names": (
                {k: list(v) for k, v in self._reserved_names.items()}
                if self._reserved_names is not None
                else None
            ),
        }
        if include_salt:
            warnings.warn(
                "export_state(include_salt=True) is deprecated and will be "
                "removed in a future release; pass salt to from_state(state, salt=...) "
                "instead. Embedding the salt in the serialized dict makes the "
                "cryptographic root of trust trivially recoverable from any "
                "leaked dump.",
                DeprecationWarning,
                stacklevel=2,
            )
            if self._salt is None:
                raise RuntimeError("salt is required for export_state(include_salt=True)")
            state["salt"] = self._salt.hex()
        return state

    @classmethod
    def from_state(cls, state: dict, *, salt: bytes | None = None) -> "StreamingRedactor":
        """Rebuild a StreamingRedactor from a previously exported state dict.

        ``salt`` is required — pass the value held out-of-band when the state
        was exported. v0.6.0/v0.6.1 dumps that embed ``state["salt"]`` still
        load (with DeprecationWarning) for back-compat; explicit ``salt=``
        kwarg always wins if both are present.
        """
        version = state.get("version")
        if version != _STATE_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported state schema version {version!r}; this release "
                f"reads schema {_STATE_SCHEMA_VERSION} only."
            )
        salt = _resolve_state_salt(state, salt)
        reserved = state.get("reserved_names")
        instance = cls(
            salt=salt,
            display_marker=state.get("display_marker"),
            lang=state.get("lang", "zh"),
            mode=state.get("mode", "fast"),
            names=state.get("names"),
            types=state.get("types"),
            types_exclude=state.get("types_exclude"),
            strict_input=state.get("strict_input", True),
            reserved_names=(
                {k: tuple(v) for k, v in reserved.items()} if reserved is not None else None
            ),
        )
        instance._accumulated_key = dict(state.get("accumulated_key", {}))
        instance._accumulated_realistic_key = dict(state.get("accumulated_realistic_key", {}))
        instance._accumulated_types = dict(state.get("accumulated_types", {}))
        instance._inc_buffer = state.get("inc_buffer", "")
        instance._ctx_len = state.get("ctx_len", 0)
        return instance
