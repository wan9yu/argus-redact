//! Parity tests for the streaming carry-window state machine — the v0.7.10
//! boundary-split oracle, ported from the Python streaming tests
//! (`tests/safety/test_streaming_straddle.py`, `tests/core/test_detect_partial.py`,
//! `tests/core/test_streaming.py`).
//!
//! The state machine here is generic over a `detect` / `redact` closure; the tests
//! wire those to the SAME core fast-mode path the wasm one-shot uses
//! (`detect_l1` → `build_type_info` → `redact_l1`), so the carry-window behavior is
//! exercised end-to-end against real detection — exactly as the Python tests run
//! through the public `StreamingRedactor` surface. The leaks A2 caught are real;
//! these reproduce them.

use std::collections::{HashMap, HashSet};

use super::*;
use crate::mt19937::MtRandomSource;
use crate::redact_l1::{RedactL1Args, detect_l1, redact_l1};
use crate::restore::restore_full;
use crate::seed::Salt;
use crate::typeinfo::build_type_info;
use crate::{PseudoFactory, SELF_REF_PRONOUNS, TypeInfo, kinship_exact};

const SALT: i64 = 42;

/// A `PseudoFactory` minting a fresh CPython-exact MT19937 per seed — the same
/// SSOT source the wasm one-shot uses (so `P-NNNNN` codes are deterministic).
struct TestPseudoFactory;
impl PseudoFactory for TestPseudoFactory {
    type Source = MtRandomSource;
    fn make(&self, seed: Option<u64>) -> MtRandomSource {
        MtRandomSource::for_seed(seed.unwrap_or(0))
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// The keep-strategy whitelist (`SELF_REF_PRONOUNS | zh pronouns | kinship`),
/// mirroring the wasm one-shot.
fn keep_whitelist() -> HashSet<String> {
    let mut wl: HashSet<String> = SELF_REF_PRONOUNS.iter().map(|s| s.to_string()).collect();
    for p in ["我", "我的", "我们", "我们的"] {
        wl.insert(p.to_string());
    }
    for k in kinship_exact() {
        wl.insert(k.clone());
    }
    wl
}

/// A detect closure returning the RAW `(layer1 ++ person, hints)` over `text` —
/// the carry-window's entity-snap input (same detection params as the redact
/// closure). The snap normalizes these internally (merge → self-reference filter
/// → coverage restore, mirroring `_detect` fast), so callers may thread the RAW
/// overlapping set and still get the merged-cut behavior.
fn make_detect(lang: Vec<String>) -> impl Fn(&str) -> DetectSpans {
    move |text: &str| {
        let r = detect_l1(text, &lang, &[]).expect("detect_l1");
        // Mirror production (wasm `redact_segment` / streaming closure + Python
        // `_detect`): the snap must see the evidence-gated L1 detectors too, or a
        // region/occupation/condition/hobby candidate could be cut from its
        // corroborating evidence and leak.
        let mut entities = r.layer1.clone();
        entities.extend(r.person.clone());
        entities.extend(r.regions.clone());
        entities.extend(r.job_titles.clone());
        entities.extend(r.framework.clone());
        DetectSpans {
            entities,
            hints: r.hints,
        }
    }
}

/// A redact closure for the detection-context-window engine: redact the GIVEN
/// FINAL entities over `text` — NO detect, NO merge, NO filter (the engine already
/// detected once over the full ±W buffer, merged + self-ref-filtered, and shifted
/// the spans into range). This is the `replace` + en-grammar tail of `redact_l1`,
/// fed the pre-detected entities (the Rust mirror of Python's
/// `redact_pseudonym_llm(_pre_detected=...)`). The `realistic` strategy is wired
/// via the pseudonym-llm-ish config so the straddle tests assert raw PII is absent.
fn make_redact(lang: Vec<String>) -> impl Fn(&str, &DetectSpans) -> Result<RedactSegment, String> {
    let wl = keep_whitelist();
    move |text: &str, spans: &DetectSpans| {
        // Realistic-strategy config for the PII types under test (phone / email /
        // ip_address / organization / person), so downstream gets reserved-range
        // fakes — the same shapes the Python downstream_text carries.
        let config = realistic_config();
        let info_pairs = build_type_info(&spans.entities, Some(&config), &lang, None);
        let info_map: HashMap<String, TypeInfo> = info_pairs.into_iter().collect();
        let result = crate::replace::replace(
            crate::replace::ReplaceArgs {
                text,
                entities: &spans.entities,
                salt: Some(&Salt::Int(SALT)),
                key: None,
                type_info: &info_map,
                person_prefix: "P",
                org_prefix: "O",
                unified_prefix: None,
                keep_whitelist: &wl,
            },
            &TestPseudoFactory,
            None,
        )?;
        let effective_lang: &str = lang.first().map(String::as_str).unwrap_or("zh");
        let downstream = if effective_lang == "en" {
            let originals: Vec<String> = result.key.values().cloned().collect();
            crate::grammar::normalize_grammar_en(&result.redacted, &originals)
        } else {
            result.redacted
        };
        Ok(RedactSegment {
            downstream_text: downstream,
            key: result.key,
            aliases: result.aliases,
        })
    }
}

/// The batch reference for the fuzz oracle: detect + redact the WHOLE `text` in one
/// pass via production `redact_l1` (the same realistic config + factory the stream
/// path uses). `stream(chunk_chars(text, n))` must equal this for every chunking.
fn one_shot_redact(text: &str, lang: &[&str]) -> String {
    let lang_v = s(lang);
    let detected = detect_l1(text, &lang_v, &[]).expect("detect_l1");
    let mut entities = detected.layer1;
    entities.extend(detected.person);
    entities.extend(detected.regions);
    entities.extend(detected.job_titles);
    entities.extend(detected.framework);
    let config = realistic_config();
    let info_map: HashMap<String, TypeInfo> =
        build_type_info(&entities, Some(&config), &lang_v, None)
            .into_iter()
            .collect();
    let result = redact_l1(
        RedactL1Args {
            text,
            lang: &lang_v,
            names: &[],
            type_info: &info_map,
            salt: Some(&Salt::Int(SALT)),
            key: None,
            person_prefix: "P",
            org_prefix: "O",
            unified_prefix: None,
            keep_whitelist: &keep_whitelist(),
            types: None,
            types_exclude: None,
        },
        &TestPseudoFactory,
        None,
    )
    .expect("redact_l1");
    result.redacted
}

/// Split `text` into CHAR chunks of at most `size` (the fuzz oracle's chunkings).
fn chunk_chars(text: &str, size: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars.chunks(size).map(|c| c.iter().collect()).collect()
}

/// A pseudonym-llm-ish realistic config for the PII types the straddle tests use.
fn realistic_config() -> crate::typeinfo::Config {
    use crate::typeinfo::EntityConfig;
    let mut c: crate::typeinfo::Config = HashMap::new();
    for t in [
        "phone",
        "email",
        "ip_address",
        "ipv4",
        "organization",
        "person",
        "id_number",
    ] {
        c.insert(
            t.to_string(),
            EntityConfig {
                strategy: Some("realistic".to_string()),
                prefix: None,
                replacement: None,
                label: None,
                visible_prefix: None,
                visible_suffix: None,
            },
        );
    }
    c
}

/// Feed chunks through a fresh redactor and return concatenated downstream text +
/// the redactor (for aggregate_key). Mirrors the Python `_stream` helper.
fn stream(chunks: &[&str], lang: &[&str]) -> (String, HashMap<String, String>) {
    let lang_v = s(lang);
    let mut r = StreamingRedactor::new(make_detect(lang_v.clone()), make_redact(lang_v));
    let mut out = String::new();
    for c in chunks {
        out.push_str(&r.feed(c).expect("feed").segment.downstream_text);
    }
    out.push_str(&r.flush().expect("flush").segment.downstream_text);
    (out, r.aggregate_key())
}

// ── last_boundary_index parity (test_detect_partial.py::TestLastBoundaryIndex) ──

#[test]
fn last_boundary_no_boundary_returns_minus_one() {
    assert_eq!(last_boundary_index("hello world"), -1);
}

#[test]
fn last_boundary_returns_index_after_boundary() {
    assert_eq!(last_boundary_index("hi. "), 3); // '.' followed by space → real end
    assert_eq!(last_boundary_index("hi.\n"), 4); // '\n' always counts
    assert_eq!(last_boundary_index("你好。"), 3); // CJK 。 always counts
}

#[test]
fn last_boundary_ascii_at_buffer_end_is_ambiguous() {
    assert_eq!(last_boundary_index("hi."), -1);
    assert_eq!(last_boundary_index("a@bcd."), -1); // intra-entity dot, not a boundary
    assert_eq!(last_boundary_index("a@bcd.com listening"), -1); // '.' before 'c'
}

#[test]
fn last_boundary_cjk_and_newline_always_count() {
    assert_eq!(last_boundary_index("你好。世界"), 3);
    assert_eq!(last_boundary_index("done\n"), 5);
    assert_eq!(last_boundary_index("结束！"), 3);
}

#[test]
fn last_boundary_normal_en_sentence_splits_at_dot_space() {
    assert_eq!(last_boundary_index("Hello. World"), 6); // after ". "
}

#[test]
fn last_boundary_picks_rightmost() {
    assert_eq!(last_boundary_index("a. b. c"), 5); // after second '. '
}

#[test]
fn last_boundary_empty_string() {
    assert_eq!(last_boundary_index(""), -1);
}

// ── snap_cut / context_cut unit rules ──────────────────────────────────────────

#[test]
fn snap_cut_is_straddle_only() {
    // A closed entity straddling the cut snaps to its start; a NON-straddling span
    // no longer widens (the evidence-gated widening is gone — the context window
    // handles cross-cut evidence).
    let spans = vec![
        (10usize, 20usize, "phone".to_string()),
        (61usize, 64usize, "location".to_string()),
    ];
    assert_eq!(snap_cut(&spans, 15), 10); // phone straddles 15 → 10
    assert_eq!(snap_cut(&spans, 30), 30); // location far from 30, NOT widened → 30
}

#[test]
fn context_cut_holds_back_w_and_respects_ctx() {
    // No entity; W=4; buffer "abcd。efghij" (len 11), boundary after 。 at idx 5.
    // safe_end = 11-4 = 7; last boundary ≤ 7 is 5 → cut 5 (≥ ctx_len 0).
    let chars: Vec<char> = "abcd。efghij".chars().collect();
    let cut = context_cut(&[], &chars, 0, DEFAULT_MAX_BUFFER, 4, false);
    assert_eq!(cut.cut, 5);
    // Tail shorter than W → nothing emittable (cut == ctx_len).
    let short: Vec<char> = "abc".chars().collect();
    let cut2 = context_cut(&[], &short, 0, DEFAULT_MAX_BUFFER, 4, false);
    assert_eq!(cut2.cut, 0);
    // force_flush drains everything past ctx_len.
    let cut3 = context_cut(&[], &chars, 2, DEFAULT_MAX_BUFFER, 4, true);
    assert_eq!(cut3.cut, 11);
}

#[test]
fn context_cut_no_boundary_under_max_buffer_holds() {
    // Boundary-less buffer below max_buffer: hold everything (cut == ctx_len), never
    // emit a half-token.
    let chars: Vec<char> = "abcdefghij".chars().collect();
    let cut = context_cut(&[], &chars, 0, DEFAULT_MAX_BUFFER, 4, false);
    assert_eq!(cut.cut, 0);
}

#[test]
fn context_cut_bounded_drain_at_max_buffer() {
    // Boundary-less buffer AT max_buffer with no straddling span → bounded drain to
    // len - CARRY_WINDOW (so the buffer can never grow without bound).
    let chars: Vec<char> = "x".repeat(DEFAULT_MAX_BUFFER).chars().collect();
    let cut = context_cut(
        &[],
        &chars,
        0,
        DEFAULT_MAX_BUFFER,
        EVIDENCE_CONTEXT_WINDOW,
        false,
    );
    assert_eq!(cut.cut, DEFAULT_MAX_BUFFER - CARRY_WINDOW);
}

// ── emit_possible gate parity (the detect-on-emit perf gate) ───────────────────

#[test]
fn emit_possible_is_a_superset_of_context_cut_emit() {
    // CORRECTNESS INVARIANT for the perf gate: `emit_possible` must be TRUE whenever
    // `context_cut` would EMIT (cut > ctx_len). `feed` skips the expensive
    // detect + `context_cut` when `emit_possible` is false, so an over-aggressive
    // gate (false on a real emit) is an under-redaction LEAK. Sweep a spread of
    // buffer shapes × ctx_len × max_buffer and, for the EXACT spans + params `feed`
    // passes to `context_cut`, assert the superset relation holds.
    let w = EVIDENCE_CONTEXT_WINDOW;
    let filler200 = "y".repeat(200);
    let pem_short = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n".to_string();
    let pem_long = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}",
        "b3BlbnNz\n".repeat(40)
    );
    // (label, buffer, ctx_len, max_buffer)
    let cases: Vec<(&str, String, usize, usize)> = vec![
        (
            "no boundary, below max → hold",
            "q".repeat(60),
            0,
            DEFAULT_MAX_BUFFER,
        ),
        (
            "boundary inside [ctx_len, len-w] → emit",
            format!("first part. {filler200}"),
            0,
            DEFAULT_MAX_BUFFER,
        ),
        (
            "boundary only in the last w → hold",
            format!("{} end. ", "z".repeat(200)),
            0,
            DEFAULT_MAX_BUFFER,
        ),
        (
            "len just below max, boundaryless → hold",
            "q".repeat(63),
            0,
            64,
        ),
        (
            "len == max > carry, boundaryless → drain emit",
            "q".repeat(300),
            0,
            300,
        ),
        (
            "len == max < carry, boundaryless → drain holds (gate conservative-true)",
            "q".repeat(64),
            0,
            64,
        ),
        (
            "len > max, boundaryless → drain emit",
            "q".repeat(400),
            0,
            300,
        ),
        (
            "PEM in-flight, short (< w) → hold",
            pem_short,
            0,
            DEFAULT_MAX_BUFFER,
        ),
        (
            "PEM in-flight, long (> w, has \\n boundaries) → snap-to-BEGIN holds (gate conservative-true)",
            pem_long,
            0,
            DEFAULT_MAX_BUFFER,
        ),
        (
            "boundary at/under ctx_len → hold",
            format!("abcdefgh. {filler200}"),
            50,
            DEFAULT_MAX_BUFFER,
        ),
        (
            "boundary past ctx_len > 0 → emit",
            format!("{}. {}", "y".repeat(60), "z".repeat(200)),
            30,
            DEFAULT_MAX_BUFFER,
        ),
    ];

    let mut emit_seen = 0usize;
    for (label, buffer, ctx_len, max_buffer) in cases {
        let lang_v = s(&["en"]);
        let mut r = StreamingRedactor::with_max_buffer(
            make_detect(lang_v.clone()),
            make_redact(lang_v),
            max_buffer,
        );
        // `snap_spans` reads `self.buffer`, so mirror `feed`'s state.
        r.buffer = buffer.clone();
        let chars: Vec<char> = buffer.chars().collect();
        // Reproduce `feed` EXACTLY: same final spans, same opener ceiling, same W.
        let final_entities = r.detect_final(&buffer);
        let spans = r.snap_spans(&final_entities, chars.len());
        let max = effective_max_buffer(&buffer, max_buffer);
        let cc = context_cut(&spans, &chars, ctx_len, max, w, false);
        let ep = emit_possible(&chars, ctx_len, max, w, false);
        if cc.cut > ctx_len {
            emit_seen += 1;
            assert!(
                ep,
                "LEAK: context_cut emits (cut={} > ctx_len={}) but emit_possible=false — case [{}]",
                cc.cut, ctx_len, label
            );
        }
    }
    // Guard against a vacuous pass: the spread must actually exercise real emits
    // (boundary cut + bounded drain + ctx_len>0), not only hold cases.
    assert!(
        emit_seen >= 3,
        "spread must exercise real emits; saw only {emit_seen}"
    );
}

#[test]
fn feed_holds_without_emit_unchanged() {
    // The gate is behavior-preserving on a HOLD: a boundary-less, sub-max_buffer feed
    // has no possible emit, so `feed` takes the cheap gate path and returns an empty
    // result, leaving `buffer`/`ctx_len` exactly as the pre-gate detect+context_cut
    // hold path did.
    let lang_v = s(&["en"]);
    let mut r = StreamingRedactor::new(make_detect(lang_v.clone()), make_redact(lang_v));
    let filler = "no boundary here just filler text";
    let res = r.feed(filler).expect("feed");
    assert_eq!(
        res.segment.downstream_text, "",
        "boundary-less sub-max feed must hold"
    );
    assert!(res.segment.key.is_empty(), "a held feed mints no key");
    assert_eq!(r.buffer(), filler, "held buffer is exactly the input");
    assert_eq!(r.ctx_len, 0, "ctx_len unchanged on a hold");

    // A follow-up feed adds a real boundary AND enough tail to push it past the W
    // forward hold-back, so the engine now emits the committed prefix correctly.
    let tail = format!(". {}", "x".repeat(200));
    let res2 = r.feed(&tail).expect("feed");
    assert!(
        !res2.segment.downstream_text.is_empty(),
        "a boundary past the hold-back must emit"
    );
    assert!(
        res2.segment.downstream_text.starts_with("no boundary here"),
        "emits the committed prefix: {:?}",
        res2.segment.downstream_text
    );
}

// ── A2 straddle / leak oracle (test_streaming_straddle.py) ─────────────────────

#[test]
fn phone_straddling_max_buffer_redacts() {
    // 4091 boundary-less filler + "电话138" → chunk1 hits exactly 4096 chars with
    // no sentence boundary, forcing a flush. The phone 13800138000 straddles it.
    let pad = "啊".repeat(DEFAULT_MAX_BUFFER - 5);
    let c1 = format!("{pad}电话138");
    let (out, _) = stream(&[&c1, "00138000，结束。"], &["zh"]);
    assert!(
        !out.contains("13800138000"),
        "raw phone leaked across the force-flush cut"
    );
}

#[test]
fn email_straddling_max_buffer_redacts() {
    // English filler keeps the buffer boundary-less; chunk1 hits exactly 4096
    // chars so the force-flush fires with a@bcd.com straddling the cut.
    let head = "a@bc";
    let pad = "x".repeat(DEFAULT_MAX_BUFFER - head.chars().count());
    let c1 = format!("{pad}{head}");
    assert_eq!(c1.chars().count(), DEFAULT_MAX_BUFFER); // chunk1 forces a flush
    let (out, _) = stream(&[&c1, "d.com stop."], &["en"]);
    assert!(
        !out.contains("a@bcd.com"),
        "raw email leaked across the force-flush cut"
    );
}

#[test]
fn cjk_org_straddling_max_buffer_redacts() {
    // A CJK org name straddles the force-flush cut. chunk1 hits exactly 4096 chars;
    // the distinctive head of the company name (just before the cut) must not leak.
    let org = "北京字节跳动科技有限公司";
    let prefix = "公司是";
    let org_chars: Vec<char> = org.chars().collect();
    let head: String = org_chars[..4].iter().collect(); // "北京字节" straddles the cut
    let tail: String = org_chars[4..].iter().collect();
    let pad = "啊".repeat(DEFAULT_MAX_BUFFER - prefix.chars().count() - head.chars().count());
    let c1 = format!("{pad}{prefix}{head}");
    assert_eq!(c1.chars().count(), DEFAULT_MAX_BUFFER); // chunk1 forces a flush
    let c2 = format!("{tail}。结束。");
    let (out, _) = stream(&[&c1, &c2], &["zh"]);
    assert!(
        !out.contains(&head),
        "raw org head leaked across the force-flush cut"
    );
}

#[test]
fn ipv4_split_at_internal_dot_after_force_flush_no_leak() {
    // An IPv4 (8.8.8.8) straddles the force-flush cut, split at an internal dot.
    // That dot is an ASCII boundary char; the carry-window refinement (ASCII
    // boundary counts only when followed by whitespace) keeps the entity whole.
    let pii = "8.8.8.8";
    let full = format!("server ip {pii} listening");
    let p = full.find(pii).unwrap();
    let p_chars = full[..p].chars().count();
    let full_chars: Vec<char> = full.chars().collect();
    let head: String = full_chars[..p_chars + 2].iter().collect(); // "...8."
    let tail: String = full_chars[p_chars + 2..].iter().collect();
    let pad = "x".repeat(DEFAULT_MAX_BUFFER - head.chars().count());
    let c1 = format!("{pad}{head}");
    assert_eq!(c1.chars().count(), DEFAULT_MAX_BUFFER);
    let c2 = format!("{tail}.");
    let (out, _) = stream(&[&c1, &c2], &["en"]);
    assert!(
        !out.contains(pii),
        "raw IPv4 leaked across the internal-dot cut"
    );
}

#[test]
fn email_split_after_dot_after_force_flush_no_leak() {
    // An email a@bcd.com split right after its dot ("a@bcd." | "com"). The dot is
    // an ASCII boundary char inside the entity; the carry-window must not split it.
    let pii = "a@bcd.com";
    let full = format!("mail {pii} stop");
    let p = full.find(pii).unwrap();
    let p_chars = full[..p].chars().count();
    let full_chars: Vec<char> = full.chars().collect();
    let head: String = full_chars[..p_chars + 6].iter().collect(); // "...a@bcd."
    let tail: String = full_chars[p_chars + 6..].iter().collect();
    let pad = "x".repeat(DEFAULT_MAX_BUFFER - head.chars().count());
    let c1 = format!("{pad}{head}");
    assert_eq!(c1.chars().count(), DEFAULT_MAX_BUFFER);
    let c2 = format!("{tail}.");
    let (out, _) = stream(&[&c1, &c2], &["en"]);
    assert!(
        !out.contains(pii),
        "raw email leaked across the internal-dot cut"
    );
}

#[test]
fn email_split_at_dot_no_force_flush_no_leak() {
    // No force-flush at all — small chunks split exactly at the email's dot. The
    // trailing dot of chunk1 is at the BUFFER END → ambiguous, must NOT count.
    let (out, _) = stream(&["contact me at a@bcd.", "com please."], &["en"]);
    assert!(
        !out.contains("a@bcd.com"),
        "raw email leaked across the dot split"
    );
}

#[test]
fn dotted_username_email_split_after_dot_no_partial_leak() {
    // jane.doe@company.com split after the username dot ("jane." | rest). The dot
    // in the username is intra-entity; "jane." must not be emitted raw as a head.
    let (out, _) = stream(&["please email jane.", "doe@company.com today."], &["en"]);
    assert!(!out.contains("jane.doe@company.com"), "full email leaked");
    assert!(
        !out.contains("jane."),
        "dotted-username head leaked across the dot"
    );
}

#[test]
fn cjk_full_width_boundary_still_splits() {
    // CJK full-width 。 always counts as a boundary. A stream split at 。 must still
    // flush + redact normally and round-trip via aggregate_key.
    let chunks = ["手机13912345678。", "另一个号13987654321。"];
    let (out, agg) = stream(&chunks, &["zh"]);
    assert!(!out.contains("13912345678"));
    assert!(!out.contains("13987654321"));
    let joined: String = chunks.concat();
    let (restored, _) = restore_full(&out, &agg, None, None).unwrap();
    assert_eq!(restored, joined);
}

#[test]
fn straddling_entity_round_trips_via_aggregate_key() {
    // An entity straddling the carry boundary must still restore cleanly.
    let pad = "啊".repeat(DEFAULT_MAX_BUFFER - 5);
    let c1 = format!("{pad}电话138");
    let chunks = [c1.as_str(), "00138000，结束。"];
    let (out, agg) = stream(&chunks, &["zh"]);
    let joined: String = chunks.concat();
    let (restored, _) = restore_full(&out, &agg, None, None).unwrap();
    assert_eq!(restored, joined);
}

#[test]
fn entity_before_carry_window_emitted_exactly_once() {
    // An entity wholly before the len-W cut is emitted once — not duplicated by the
    // carried residual being re-detected next round.
    let phone = "13800138000";
    let c1 = format!("电话{phone}，{}", "啊".repeat(DEFAULT_MAX_BUFFER));
    let lang_v = s(&["zh"]);
    let mut r = StreamingRedactor::new(make_detect(lang_v.clone()), make_redact(lang_v));
    let mut out = String::new();
    out.push_str(&r.feed(&c1).unwrap().segment.downstream_text);
    out.push_str(&r.flush().unwrap().segment.downstream_text);
    assert!(!out.contains(phone), "phone leaked");
    let agg = r.aggregate_key();
    let fake = agg
        .iter()
        .find(|(k, v)| v.as_str() == phone && k.starts_with("19999"))
        .map(|(k, _)| k.clone())
        .expect("realistic phone fake present");
    let count = out.matches(&fake).count();
    assert_eq!(
        count, 1,
        "the fake must appear exactly once (no double-emit)"
    );
}

#[test]
fn region_evidence_before_cut_not_orphaned() {
    // Evidence-gated leak: a bare zh region (西湖区) fires ONLY via proximity to a
    // phone. Detection-context window: the whole buffer (phone + region, within ±W)
    // is detected as a unit and the region redacted with that detection — no
    // re-detect of a bare slice, so the region can't be emitted below threshold.
    let (out, _) = stream(&["我的电话13800138000。西湖区"], &["zh"]);
    assert!(
        !out.contains("西湖区"),
        "bare region leaked across the evidence cut: {out:?}"
    );
    assert!(!out.contains("13800138000"), "phone leaked: {out:?}");
}

#[test]
fn region_evidence_after_cut_not_orphaned() {
    // Mirror direction: region in the prefix, its proximate phone in the residual —
    // both within ±W, so detect-on-full fires the region and the window redacts it.
    let (out, _) = stream(&["西湖区。我的电话13800138000"], &["zh"]);
    assert!(
        !out.contains("西湖区"),
        "bare region leaked across the evidence cut: {out:?}"
    );
}

#[test]
fn hobby_cue_across_cut_not_orphaned() {
    // The cue-window variant: a hobby (攀岩) fires only because the cue 喜欢 is in
    // its window. A cue is NOT a detected entity, but the context window keeps cue +
    // term in one detect-on-full, so the hobby is detected and redacted as a unit.
    let (out, _) = stream(&["我喜欢。攀岩"], &["zh"]);
    assert!(
        !out.contains("攀岩"),
        "bare hobby leaked across the cue cut: {out:?}"
    );
}

#[test]
fn region_evidence_at_exact_prox_boundary_not_orphaned() {
    // The region fires on a phone at EXACTLY distance 50 (the inclusive
    // REGION_PROX_NEAR boundary). W (= 128) covers dist-50, so detect-on-full sees
    // the corroborating phone and the region is redacted. (Was the old margin
    // off-by-one guard; with the widening gone the window subsumes it.)
    let filler = "啊".repeat(50);
    let input = format!("13812345678{filler}西湖区。");
    let (out, _) = stream(&[&input], &["zh"]);
    assert!(
        !out.contains("西湖区"),
        "region at exact prox distance 50 leaked: {out:?}"
    );
    assert!(!out.contains("13812345678"), "phone leaked: {out:?}");
}

// ── Cross-sentence evidence (context window) + fuzz oracle ──────────────────────

#[test]
fn cross_sentence_forward_region_redacted() {
    // Forward: candidate (花生, a medical condition allergen) in segment 1, its cue
    // (过敏) in segment 2. The forward hold-back keeps 花生 buffered until 过敏
    // arrives, so detect-on-full fires it. Must redact ≡ batch (no bare term).
    let (out, _) = stream(&["我对花生", "过敏很严重。"], &["zh"]);
    assert!(
        !out.contains("花生"),
        "forward cross-sentence leak: {out:?}"
    );
}

#[test]
fn cross_sentence_backward_hobby_redacted() {
    // Backward: cue (喜欢) emitted-region in segment 1, candidate (攀岩) in segment
    // 2. The retained left-context keeps 喜欢 in scope when 攀岩 arrives.
    let (out, _) = stream(&["我很喜欢。", "攀岩这项运动。"], &["zh"]);
    assert!(
        !out.contains("攀岩"),
        "backward cross-sentence leak: {out:?}"
    );
}

#[test]
fn fuzz_stream_equals_batch_zh_gated() {
    // The zero-debt proof: for several zh texts mixing a gated candidate with its
    // evidence, every chunking of the stream must equal the batch redaction
    // byte-for-byte. This is the safety net for removing the Bug-2 widening.
    let long = "我的电话是13800138000，请尽快联系。".repeat(15); // > W → real mid-stream cuts
    let texts = [
        "我对花生过敏，电话13800138000。",
        "他住在西湖区，喜欢攀岩。",
        "我很喜欢。攀岩这项运动。",
        "电话13812345678。西湖区那边。",
        long.as_str(),
    ];
    for t in texts {
        let batch = one_shot_redact(t, &["zh"]);
        for size in [1usize, 2, 3, 5, 7] {
            let chunks = chunk_chars(t, size);
            let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
            let (streamed, _) = stream(&refs, &["zh"]);
            assert_eq!(streamed, batch, "stream≠batch on {t:?} size {size}");
        }
    }
}

#[test]
fn documented_edge_evidence_beyond_w_not_retained() {
    // Spec §3 residual edge — a BOUNDED-MEMORY limit, NOT a leak we intend to fix.
    // The detection-context window retains only the last W (EVIDENCE_CONTEXT_WINDOW)
    // chars of already-emitted text as left-context, so evidence committed MORE than
    // W chars before a cut is gone from the buffer and can no longer corroborate a
    // later candidate. This is precisely the input class `stream ≡ batch` provably
    // cannot hold for with a bounded buffer (a candidate whose sole evidence is a
    // >W-distant entity — e.g. a >W-char corroborator straddling the lookahead). Pin
    // it so the window can neither silently WIDEN (retain more than W → unbounded
    // memory) nor silently REGRESS (retain less).
    let lang_v = s(&["zh"]);
    let mut r = StreamingRedactor::new(make_detect(lang_v.clone()), make_redact(lang_v));
    // A unique ASCII evidence marker (no entity in zh mode), then > W filler, a
    // sentence boundary, then a tail long enough that the boundary sits past the
    // forward hold-back and is emitted (forcing a real cut + carry).
    let marker = "EVIDENCE-MARK";
    let input = format!("{marker}{}。{}", "啊".repeat(200), "哦".repeat(200));
    r.feed(&input).expect("feed");

    let boundary = last_boundary_index(&input);
    assert!(
        boundary > EVIDENCE_CONTEXT_WINDOW as isize,
        "precondition: the cut must land past W so the marker falls outside the window"
    );
    // The carry retains exactly the last W chars before the cut plus everything after
    // it — never more (that would be unbounded growth), never the >W-distant marker.
    let expected_retained = input.chars().count() - (boundary as usize - EVIDENCE_CONTEXT_WINDOW);
    assert_eq!(
        r.buffer().chars().count(),
        expected_retained,
        "left-context must be capped at exactly W"
    );
    assert!(
        !r.buffer().contains(marker),
        "evidence committed >W before the cut must NOT be retained (the §3 bound): {:?}",
        r.buffer()
    );
}

fn pem_key(body_lines: usize) -> String {
    let line = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAA";
    let body: Vec<&str> = (0..body_lines).map(|_| line).collect();
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----",
        body.join("\n")
    )
}

#[test]
fn ssh_private_key_streamed_line_by_line_not_leaked() {
    // A multi-line PEM key fed line-by-line: each `\n` is an always-boundary that
    // would commit the BEGIN line + body lines BEFORE END arrives (neither half
    // matches ssh_private_key alone) → plaintext leak. The opener pending span must
    // hold the cut before BEGIN so the whole key is carried + redacted on END.
    let key = pem_key(3);
    let text = format!("my key:\n{key}\ndone.");
    let chunks: Vec<String> = text.split('\n').map(|l| format!("{l}\n")).collect();
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (out, _) = stream(&refs, &["en"]);
    assert!(
        !out.contains("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "BEGIN line leaked: {out:?}"
    );
    assert!(!out.contains("b3BlbnNzaC1"), "key body leaked: {out:?}");
}

#[test]
fn ssh_private_key_larger_than_buffer_not_leaked() {
    // A COMPLETE key (END present) whose total length exceeds DEFAULT_MAX_BUFFER but
    // stays within the 10000 body bound (so batch redacts it) must NOT be
    // force-flush-split. The dangerous shape is END with NO trailing boundary after
    // it: the last boundary is the '\n' INSIDE the key, so the snap lands at cut==0
    // and — once END closes the opener — the bounded drain would split the key head
    // unless the ceiling stays raised while ANY BEGIN is present. Fed line-by-line
    // (END is the final chunk, no trailing newline) AND as a single feed.
    let key = pem_key(90); // ~5400 chars > DEFAULT_MAX_BUFFER, body < 10000
    assert!(key.chars().count() > DEFAULT_MAX_BUFFER);
    let lines: Vec<String> = key.split('\n').map(String::from).collect();
    let chunks: Vec<String> = lines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if i + 1 < lines.len() {
                format!("{l}\n")
            } else {
                l.clone()
            }
        })
        .collect();
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (out, _) = stream(&refs, &["en"]);
    assert!(
        !out.contains("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "BEGIN leaked (line-by-line, no trailing boundary)"
    );
    assert!(
        !out.contains("b3BlbnNzaC1"),
        "body leaked (line-by-line, no trailing boundary)"
    );

    // Single feed of the whole key, then flush — same guarantee.
    let (out2, _) = stream(&[&key], &["en"]);
    assert!(
        !out2.contains("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "BEGIN leaked (single feed)"
    );
    assert!(!out2.contains("b3BlbnNzaC1"), "body leaked (single feed)");
}

#[test]
fn dense_boundaryless_forceflush_does_not_split_region() {
    // Bounded-drain split guard: a dense, boundary-less stream of region+phone
    // repeats hits the max_buffer force-flush. The evidence-widening chains the snap
    // all the way to 0, so the engine must drain — and the drain must be snapped
    // CLOSED-ONLY so it never splits a region straddling the drain point (a split
    // would recombine downstream into a verbatim leak). The region must not appear.
    let region = "上海浦东新区";
    let chunk = format!("我住在{region}，电话13800138000，");
    let big: String = chunk.repeat(500); // dense, no sentence boundary
    let (out, _) = stream(&[&big], &["zh"]);
    assert!(
        !out.contains(region),
        "region split/leaked across the bounded drain: present in output"
    );
}

#[test]
fn open_ended_entity_does_not_grow_buffer_unbounded() {
    // REGRESSION (A2): an open-ended detected span whose span keeps growing as more
    // boundary-less chars arrive used to drive carry_cut_index to cut<=0 on EVERY
    // feed, so the buffer never drained — it grew monotonically. The carry must
    // stay bounded.
    //
    // C1 no-leak strengthening: the open email "a@b.co.co…" spans the buffer from
    // index 0; the forced bounded-drain must RE-DETECT its emit slice so the head
    // "a@b" is REDACTED, not dropped+leaked raw. Accumulate the output and assert
    // the head never appears (the single assertion that surfaces C1).
    let lang_v = s(&["en"]);
    let mut r = StreamingRedactor::new(make_detect(lang_v.clone()), make_redact(lang_v));
    let mut out = String::new();
    out.push_str(&r.feed("a@b").unwrap().segment.downstream_text);
    let seg = ".co".repeat(5000); // 15000 boundary-less chars/feed
    let mut emitted_any = false;
    for _ in 0..30 {
        let res = r.feed(&seg).expect("feed must not error");
        if !res.segment.downstream_text.is_empty() {
            emitted_any = true;
        }
        out.push_str(&res.segment.downstream_text);
        assert!(
            r.buffer().chars().count() < 3 * DEFAULT_MAX_BUFFER,
            "buffer grew unbounded: {} chars",
            r.buffer().chars().count()
        );
    }
    out.push_str(&r.flush().unwrap().segment.downstream_text);
    assert!(
        emitted_any,
        "no downstream text ever emitted — buffer never drained"
    );
    assert!(
        !out.contains("a@b"),
        "open-ended email head leaked raw across the forced bounded drain (C1)"
    );
}

/// A boundary-less typed token whose length far exceeds `DEFAULT_MAX_BUFFER` and
/// whose PREFIX still matches the same pattern: a GitHub token `ghp_` + `n` chars.
/// No validator, no sentence boundary, so the force-flush bounded drain must split
/// it — and the split head must be re-detected + redacted, not leaked raw.
fn mega_github_token(n: usize) -> String {
    format!("ghp_{}", "A".repeat(n))
}

#[test]
fn forceflush_megabuffer_typed_entity_head_not_leaked() {
    // C1 (CRITICAL leak regression): a >max_buffer boundary-less github_token is fed
    // in small chunks. The buffer hits DEFAULT_MAX_BUFFER with the token spanning
    // [0, len); the bounded drain MUST split it. Before the fix the range-shifted
    // straddler was DROPPED (end > cut) and the ~3840-char head emitted RAW; the fix
    // re-detects the emit slice so the head (still a valid github_token prefix) is
    // redacted. Pin: the distinctive head must be ABSENT, and restore round-trips.
    let token = mega_github_token(5000); // 5004 chars > DEFAULT_MAX_BUFFER + CARRY_WINDOW
    assert!(token.chars().count() > DEFAULT_MAX_BUFFER + CARRY_WINDOW);
    let chunks: Vec<String> = chunk_chars(&token, 137); // small chunks, no boundary
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (out, agg) = stream(&refs, &["en"]);

    let head = format!("ghp_{}", "A".repeat(200));
    assert!(
        !out.contains(&head),
        "github_token head leaked RAW across the forced bounded drain (C1)"
    );
    // Restore round-trips: the redacted head expands back and the documented-edge
    // raw tail is untouched, so the original is reconstructed exactly.
    let (restored, _) = restore_full(&out, &agg, None, None).unwrap();
    assert_eq!(
        restored, token,
        "restore must reconstruct the original token"
    );
}

#[test]
fn shift_spans_clamps_left_straddler_to_in_range_tail() {
    // The clamp restore-safety fix (C1 face 3): an entity whose head reaches back
    // into the already-emitted left-context (start < lo) is clamped to start=0 AND
    // its text TRUNCATED to the in-range tail, so the minted fake maps to exactly
    // the chars the emit range covers. Without truncation key[fake] = the FULL
    // original while only the tail is spliced → restore expands the fake over the
    // already-emitted head → a round-trip corruption (duplicated head).
    let e = PatternMatch {
        text: "abcdefgh".to_string(), // buffer [2, 10)
        type_: "phone".to_string(),
        start: 2,
        end: 10,
        confidence: 1.0,
        layer: 1,
    };
    // lo=5: the head "abc" ([2,5)) is already-emitted left-context; emit range ends past end.
    let out = shift_spans(&[e], 5, 12);
    assert_eq!(out.entities.len(), 1);
    let se = &out.entities[0];
    assert_eq!(se.start, 0, "clamped to the range start");
    assert_eq!(se.end, 5, "end rebased (10 - lo 5)");
    assert_eq!(
        se.text, "defgh",
        "text truncated to the in-range tail (dropped lo-start=3 head chars)"
    );
}

#[test]
fn fuzz_megabuffer_typed_entity_no_leak_en() {
    // Fuzz oracle extension: a >max_buffer typed entity (EN — the corpus above is
    // zh-only) fed under several chunkings. For EVERY chunking the FULL token
    // original (which batch redacts as one unit) must be ABSENT from the streamed
    // output — before the C1 fix the dropped straddler emitted the head raw and the
    // tail raw CONTIGUOUSLY, re-forming the whole token. Restore must round-trip too.
    let token = mega_github_token(6000); // 6004 chars
    for size in [89usize, 512, 1777] {
        let chunks = chunk_chars(&token, size);
        let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
        let (out, agg) = stream(&refs, &["en"]);
        assert!(
            !out.contains(&token),
            "full token re-formed (leaked) in stream output at chunk size {size}"
        );
        assert_eq!(
            restore_full(&out, &agg, None, None).unwrap().0,
            token,
            "restore round-trip failed at chunk size {size}"
        );
    }
}

// ── normal stream (no force-flush) parity ──────────────────────────────────────

#[test]
fn normal_sentence_boundary_stream_unchanged() {
    // A normal stream that flushes at sentence boundaries must redact entities,
    // keep raw PII absent, and round-trip via aggregate_key.
    let chunks = [
        "请拨打 13912345678 联系老王。",
        "或拨 13987654321 找老陈。",
        "邮箱 user@company.com 已记录。",
    ];
    let (out, agg) = stream(&chunks, &["zh"]);
    assert!(!out.contains("13912345678"));
    assert!(!out.contains("13987654321"));
    assert!(!out.contains("user@company.com"));
    let joined: String = chunks.concat();
    let (restored, _) = restore_full(&out, &agg, None, None).unwrap();
    assert_eq!(restored, joined);
}

#[test]
fn cross_chunk_phone_zh() {
    // Phone split across two chunks. With the forward hold-back (W), a short
    // sentence is held until flush; the whole-stream output must still redact the
    // phone with no bare leak.
    let lang_v = s(&["zh"]);
    let mut r = StreamingRedactor::new(make_detect(lang_v.clone()), make_redact(lang_v));
    let out1 = r.feed("电话1391").unwrap(); // no complete entity → buffered
    assert_eq!(out1.segment.downstream_text, "");
    let mut out = out1.segment.downstream_text;
    out.push_str(&r.feed("2345678。").unwrap().segment.downstream_text);
    out.push_str(&r.flush().unwrap().segment.downstream_text);
    assert!(
        !out.contains("13912345678"),
        "phone should be redacted across chunks"
    );
}

#[test]
fn aggregate_key_same_fake_across_chunks() {
    // Same original repeated across the stream maps to exactly ONE realistic fake
    // (accumulated-key continuity). Each chunk carries enough boundary-less filler
    // (> W) that its sentence is pushed out of the forward hold-back window and
    // genuinely emitted in a separate redact round, so this exercises cross-round
    // reuse (deterministic per (salt, value)), not just within-call dedup.
    let filler = "啊".repeat(200);
    let chunks = [
        format!("第一次13912345678。{filler}"),
        format!("第二次13912345678。{filler}"),
    ];
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (_, agg) = stream(&refs, &["zh"]);
    let fakes: HashSet<&String> = agg
        .iter()
        .filter(|(k, v)| v.as_str() == "13912345678" && k.starts_with("199"))
        .map(|(k, _)| k)
        .collect();
    assert_eq!(
        fakes.len(),
        1,
        "the repeated phone must map to exactly one fake: {fakes:?}"
    );
}

#[test]
fn flush_idempotent_on_empty() {
    let lang_v = s(&["zh"]);
    let mut r = StreamingRedactor::new(make_detect(lang_v.clone()), make_redact(lang_v));
    r.feed("电话13912345678。").unwrap(); // short sentence held by the forward hold-back
    let drained = r.flush().unwrap(); // end-of-stream drains it (phone redacted)
    assert!(
        !drained.segment.downstream_text.contains("13912345678"),
        "phone redacted at flush"
    );
    let result = r.flush().unwrap(); // nothing left → empty, idempotent
    assert_eq!(result.segment.downstream_text, "");
    assert!(result.segment.key.is_empty());
}

#[test]
fn multi_chunk_redact_restore_roundtrip() {
    // A multi-chunk redact → restore roundtrip via aggregate_key (the integration
    // oracle: the downstream stream restores to the exact concatenated input).
    let chunks = [
        "请拨打 13912345678 联系老王。",
        "或拨 13987654321 找老陈。",
        "邮箱 user@company.com 已记录。",
    ];
    let (out, agg) = stream(&chunks, &["zh"]);
    let joined: String = chunks.concat();
    assert_eq!(restore_full(&out, &agg, None, None).unwrap().0, joined);
}

// ── Oversize input fails closed ─────────────────────────────────────────────
//
// The wasm `StreamingRedactor` used to emit a chunk larger than `MAX_INPUT_SIZE`
// as UNREDACTED plaintext: `detect_l1` fails closed on oversize input, but the
// wasm detect closure mapped that Err to an EMPTY `DetectSpans`, so the
// carry-window made a non-entity-aware cut and the redact tail echoed the whole
// oversize chunk in cleartext with an empty key (reading as "nothing to redact").
// The Python `StreamingRedactor` instead RAISES on the same input — its `_detect`
// PROPAGATES the `detect_l1` oversize `ValueError` (`glue/redact.py::_detect` →
// `_core.detect_l1`; the cap itself is `glue/redact.py:386`). `feed` now rejects
// oversize input BEFORE buffering, restoring that cross-face fail-closed parity.
//
// Normal-size streaming is unchanged — the guard fires ONLY above the cap; see
// `normal_sentence_boundary_stream_unchanged` and `multi_chunk_redact_restore_roundtrip`.

#[test]
fn feed_rejects_oversize_chunk_failing_closed() {
    // A chunk that would push the buffer past `MAX_INPUT_SIZE` must be REJECTED by
    // `feed` (fail closed), not emitted verbatim over an empty span set. The detect
    // closure mirrors the wasm one (a detect failure yields no spans) and the redact
    // closure is identity, so the ONLY thing that can make `feed` return Err is the
    // core feed size guard itself — isolating the PRIMARY fix.
    let lang = s(&["en"]);
    let detect = move |text: &str| -> DetectSpans {
        match detect_l1(text, &lang, &[]) {
            Ok(r) => {
                let mut entities = r.layer1.clone();
                entities.extend(r.person.clone());
                DetectSpans {
                    entities,
                    hints: r.hints,
                }
            }
            // Mirror the wasm production closure: a detect failure yields no spans.
            Err(_) => DetectSpans::default(),
        }
    };
    let redact = |text: &str, _spans: &DetectSpans| -> Result<RedactSegment, String> {
        // Identity emit — models a redact path that would echo the slice verbatim
        // over an empty span set. `feed` must NEVER reach here for oversize input.
        Ok(RedactSegment {
            downstream_text: text.to_string(),
            ..Default::default()
        })
    };
    let mut r = StreamingRedactor::new(detect, redact);

    let big = "a".repeat(crate::MAX_INPUT_SIZE + 1);
    assert!(big.len() > crate::MAX_INPUT_SIZE);
    let err = r
        .feed(&big)
        .expect_err("feed must reject an oversize chunk (fail closed)");
    assert!(
        err.contains("input too large") && err.contains(&crate::MAX_INPUT_SIZE.to_string()),
        "error must name the cap: {err}"
    );
    // Rejecting BEFORE the push keeps the buffer uncorrupted: a rejected feed must
    // not leave the oversize content for a later flush to drain.
    assert!(
        r.buffer().is_empty(),
        "a rejected feed must not buffer the oversize chunk"
    );
    assert!(
        r.aggregate_key().is_empty(),
        "nothing was emitted, so no key accrues"
    );
    // The flush path is unreachable with an oversize buffer (feed rejected first),
    // so the following flush drains an empty buffer cleanly.
    let flushed = r
        .flush()
        .expect("flush after a rejected feed drains an empty buffer");
    assert_eq!(flushed.segment.downstream_text, "");
}

#[test]
fn feed_at_exactly_max_input_size_is_accepted() {
    // The cap boundary is strict `>`: a buffer of EXACTLY `MAX_INPUT_SIZE` bytes
    // must NOT be rejected (a mutant using `>=` would wrongly reject it), mirroring
    // `detect_l1` / `redact_l1` at the cap. Identity closures keep this fast and
    // pin the guard boundary alone.
    let detect = |_text: &str| -> DetectSpans { DetectSpans::default() };
    let redact = |text: &str, _spans: &DetectSpans| -> Result<RedactSegment, String> {
        Ok(RedactSegment {
            downstream_text: text.to_string(),
            ..Default::default()
        })
    };
    let mut r = StreamingRedactor::new(detect, redact);
    let at_cap = "a".repeat(crate::MAX_INPUT_SIZE);
    assert_eq!(at_cap.len(), crate::MAX_INPUT_SIZE);
    assert!(
        r.feed(&at_cap).is_ok(),
        "exactly-MAX_INPUT_SIZE input must not be rejected"
    );
}

// ── StreamingRestorer parity (test_streaming.py::TestStreamingRestorer) ─────────

#[test]
fn restorer_restores_at_sentence_boundary() {
    let mut key = HashMap::new();
    key.insert("P-1".to_string(), "13812345678".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    let result = restorer.feed("结果是P-1。下一句").unwrap();
    assert!(result.contains("13812345678"));
}

#[test]
fn restorer_buffers_incomplete_sentence() {
    let mut key = HashMap::new();
    key.insert("P-1".to_string(), "13812345678".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    let result = restorer.feed("结果是P-1").unwrap();
    assert_eq!(result, ""); // no boundary, buffered
}

#[test]
fn restorer_flush_remaining() {
    let mut key = HashMap::new();
    key.insert("P-1".to_string(), "13812345678".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    restorer.feed("结果是P-1").unwrap();
    let result = restorer.flush().unwrap();
    assert!(result.contains("13812345678"));
}

#[test]
fn restorer_chunk_by_chunk() {
    let mut key = HashMap::new();
    key.insert("P-1".to_string(), "13812345678".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    let full: Vec<char> = "第一句话P-1。第二句话。".chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < full.len() {
        let end = (i + 5).min(full.len());
        let chunk: String = full[i..end].iter().collect();
        out.push_str(&restorer.feed(&chunk).unwrap());
        i = end;
    }
    out.push_str(&restorer.flush().unwrap());
    assert!(out.contains("13812345678"));
}

#[test]
fn restorer_empty_key() {
    let mut restorer = StreamingRestorer::new(HashMap::new(), RestoreStrategy::Sentence);
    let result = restorer.feed("hello world。").unwrap();
    assert_eq!(result, "hello world。");
}

#[test]
fn restorer_none_strategy_holds_trailing_restorable_until_flush() {
    // "none" does no SENTENCE buffering, but a trailing restorable-prefix is
    // held so a pseudonym split across chunks reassembles (mirrors Python
    // "none"). Feeding "结果是P-1" emits the non-restorable prefix and holds
    // "P-1" (which could still grow, e.g. "P-10") until flush().
    let mut key = HashMap::new();
    key.insert("P-1".to_string(), "13812345678".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::None);
    let mut out = restorer.feed("结果是P-1").unwrap();
    out.push_str(&restorer.flush().unwrap());
    assert_eq!(out, "结果是13812345678");
}

#[test]
fn restorer_none_strategy_restores_pseudonym_split_across_chunks() {
    // REGRESSION (v0.8.14): the None branch used to restore each BARE chunk, so
    // "P" then "-1" never matched the "P-1" key and the pseudonym was emitted
    // unrestored — diverging from the Python "none" strategy and the batch
    // restore. It now holds the straddling prefix and restores on flush.
    let mut key = HashMap::new();
    key.insert("P-1".to_string(), "13812345678".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::None);
    let mut out = String::new();
    out.push_str(&restorer.feed("P").unwrap());
    out.push_str(&restorer.feed("-1").unwrap());
    out.push_str(&restorer.flush().unwrap());
    assert_eq!(out, "13812345678");
}

#[test]
fn restorer_none_strategy_emits_non_restorable_chunk_whole() {
    // No latency for ordinary text: the hold-back retains only a suffix that
    // could grow into a fake, so a chunk with no such tail emits in full.
    let mut key = HashMap::new();
    key.insert("P-1".to_string(), "13812345678".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::None);
    assert_eq!(restorer.feed("just text ").unwrap(), "just text ");
}

#[test]
fn restorer_value_split_across_chunks() {
    // A long realistic value split mid-fake must aggregate (sentence buffering)
    // before restore — the restorer's whole-code matching across chunk boundaries.
    let mut key = HashMap::new();
    key.insert("19999892122".to_string(), "13912345678".to_string());
    let downstream = "电话 19999892122 联系。";
    let fake = "19999892122";
    let ds_chars: Vec<char> = downstream.chars().collect();
    let fake_start = downstream.find(fake).unwrap();
    let fake_start_chars = downstream[..fake_start].chars().count();
    let split = fake_start_chars + fake.chars().count() / 2;
    let chunk1: String = ds_chars[..split].iter().collect();
    let chunk2: String = ds_chars[split..].iter().collect();
    // chunk1 must NOT contain a REAL sentence boundary (it would otherwise flush).
    assert_eq!(restorer_split(&chunk1), ("".to_string(), chunk1.clone()));
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    let out1 = restorer.feed(&chunk1).unwrap();
    assert_eq!(
        out1, "",
        "chunk1 alone should buffer (no sentence boundary)"
    );
    let mut out = out1;
    out.push_str(&restorer.feed(&chunk2).unwrap());
    out.push_str(&restorer.flush().unwrap());
    assert_eq!(out, "电话 13912345678 联系。");
}

// ── Restorer must NOT split a realistic fake at its internal dot ────────────────

#[test]
fn restorer_split_internal_dot_at_buffer_end_holds() {
    // REGRESSION: an ASCII `.` that is the rightmost buffer char (or not
    // followed by whitespace) is ambiguous — it could be a fake's internal dot
    // (email/IPv4). The restorer must mirror the redactor: ASCII boundary counts
    // ONLY before whitespace; never at the buffer end. So a dotted fake's internal
    // dot does not flush a half-token.
    assert_eq!(
        restorer_split("mail user16068@example."),
        ("".to_string(), "mail user16068@example.".to_string()),
        "internal dot at buffer end must NOT split"
    );
    assert_eq!(
        restorer_split("ip 192.168."),
        ("".to_string(), "ip 192.168.".to_string()),
        "IPv4 octet dot at buffer end must NOT split"
    );
    // ASCII `.` BEFORE whitespace is a real sentence end → splits right after the
    // dot (index AFTER the boundary char, mirroring last_boundary_index).
    assert_eq!(
        restorer_split("done. rest"),
        ("done.".to_string(), " rest".to_string()),
        "ASCII dot before whitespace is a real boundary"
    );
    // CJK 。 and \n always split, even at the buffer end.
    assert_eq!(
        restorer_split("结束。"),
        ("结束。".to_string(), "".to_string()),
        "CJK boundary always splits"
    );
    assert_eq!(
        restorer_split("line\n"),
        ("line\n".to_string(), "".to_string()),
        "newline always splits"
    );
}

#[test]
fn restorer_dotted_fake_email_round_trips_char_by_char() {
    // The documented round-trip: a realistic dotted fake (email) fed char-by-char
    // through the restorer must fully restore, not flush a half-token at the
    // internal dot.
    let mut key = HashMap::new();
    key.insert(
        "user16068@example.net".to_string(),
        "user@test.org".to_string(),
    );
    let ds = "mail user16068@example.net ok.";
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    let mut out = String::new();
    for c in ds.chars() {
        out.push_str(&restorer.feed(&c.to_string()).unwrap());
    }
    out.push_str(&restorer.flush().unwrap());
    assert_eq!(out, "mail user@test.org ok.");
}

#[test]
fn restorer_dotted_fake_ipv4_round_trips_char_by_char() {
    // Same for an IPv4 fake whose octet dots are internal.
    let mut key = HashMap::new();
    key.insert("192.0.2.50".to_string(), "10.1.2.3".to_string());
    let ds = "server 192.0.2.50 up.";
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    let mut out = String::new();
    for c in ds.chars() {
        out.push_str(&restorer.feed(&c.to_string()).unwrap());
    }
    out.push_str(&restorer.flush().unwrap());
    assert_eq!(out, "server 10.1.2.3 up.");
}

#[test]
fn restorer_fake_with_internal_dot_space_round_trips() {
    // REGRESSION: a fake containing ". " (the built-in en realistic fake
    // `John Q. Public`; every `Mr./Dr. <Surname>` honorific alias) — the
    // sentence split treats the interior `. ` as a boundary, so without the
    // restorable-straddle hold-back it cut the fake in two (`…John Q.` |
    // `Public…`), neither half matched the key, and the pseudonym was emitted
    // verbatim, never restored. Both char-by-char AND small-chunk streaming
    // must now round-trip, byte-identical to a one-shot restore.
    let mut key = HashMap::new();
    key.insert("John Q. Public".to_string(), "Susan Miller".to_string());
    let ds = "Signed by John Q. Public";
    let one_shot = restore_full(ds, &key, None, None).unwrap().0;
    assert_eq!(one_shot, "Signed by Susan Miller");

    // char-by-char
    let mut restorer = StreamingRestorer::new(key.clone(), RestoreStrategy::Sentence);
    let mut out = String::new();
    for c in ds.chars() {
        out.push_str(&restorer.feed(&c.to_string()).unwrap());
    }
    out.push_str(&restorer.flush().unwrap());
    assert_eq!(out, one_shot, "char-by-char must restore the dotted fake");

    // 3-char chunks (a boundary can land mid-fake at a chunk edge)
    let mut restorer = StreamingRestorer::new(key.clone(), RestoreStrategy::Sentence);
    let chars: Vec<char> = ds.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let end = (i + 3).min(chars.len());
        let chunk: String = chars[i..end].iter().collect();
        out.push_str(&restorer.feed(&chunk).unwrap());
        i = end;
    }
    out.push_str(&restorer.flush().unwrap());
    assert_eq!(out, one_shot, "3-char chunks must restore the dotted fake");
}

#[test]
fn restorer_genuine_sentence_boundary_not_inside_a_fake_still_cuts() {
    // Control: the straddle hold-back must NOT delay a real boundary that is not
    // inside a fake — it emits the completed sentence immediately (hold == 0).
    let mut key = HashMap::new();
    key.insert("P-5".to_string(), "Alice Wong".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    // The last real boundary is the ". " after "follows"; `complete` ends at that
    // dot (the trailing space stays in the buffer) and emits immediately.
    let emitted = restorer.feed("First P-5 here. Second follows. ").unwrap();
    assert_eq!(emitted, "First Alice Wong here. Second follows.");
}

// ── StreamingRestorer over a cached session (internal reimpl parity) ───────────

#[test]
fn streaming_restorer_reuses_session_across_many_chunks() {
    // The restorer precompiles its key/alias merge + regex ONCE (in `new`) and
    // replays that cached session across every feed/flush call rather than
    // recompiling per call. Feed the SAME key across MANY small chunks and
    // check the final restored text is byte-identical to a one-shot
    // `restore_full` over the concatenation — the parity a cached session
    // must preserve.
    let mut key = HashMap::new();
    key.insert("P-1".to_string(), "13812345678".to_string());
    key.insert("P-2".to_string(), "张三".to_string());
    key.insert("P-3".to_string(), "user16068@example.net".to_string());
    key.insert("P-4".to_string(), "192.0.2.50".to_string());

    let full = "第一句P-1联系张三P-2。邮箱P-3发送。地址P-4访问。多句重复P-1和P-2再来一次P-3和P-4。"
        .to_string();

    let mut restorer = StreamingRestorer::new(key.clone(), RestoreStrategy::Sentence);
    let chars: Vec<char> = full.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        // 2-char chunks -> many feed() calls over the same cached session.
        let end = (i + 2).min(chars.len());
        let chunk: String = chars[i..end].iter().collect();
        out.push_str(&restorer.feed(&chunk).unwrap());
        i = end;
    }
    out.push_str(&restorer.flush().unwrap());

    let one_shot = restore_full(&full, &key, None, None).unwrap().0;
    assert_eq!(
        out, one_shot,
        "many-chunk streaming restore over a cached session must be byte-identical to one-shot restore_full"
    );
}

#[test]
fn streaming_restorer_empty_string_key_new_does_not_panic_errors_at_feed() {
    // `StreamingRestorer::new` is infallible (returns `Self`, not `Result`),
    // but the cached `RestoreSession` it builds eagerly CAN fail closed on a
    // corrupted empty-string key entry. Construction must not panic; the
    // error surfaces the first time a call actually needs the session.
    let mut key = HashMap::new();
    key.insert(String::new(), "SECRET".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::None);
    let err = restorer.feed("hello").unwrap_err();
    assert!(
        err.0.contains("empty"),
        "unexpected error message: {}",
        err.0
    );
}

#[test]
fn streaming_restorer_empty_string_key_new_does_not_panic_errors_at_flush() {
    // Same corrupted key, but with `Sentence` buffering: a feed with no
    // sentence boundary yet never touches the session (it only buffers), so
    // the error surfaces at `flush` instead of the earlier `feed`.
    let mut key = HashMap::new();
    key.insert(String::new(), "SECRET".to_string());
    let mut restorer = StreamingRestorer::new(key, RestoreStrategy::Sentence);
    let fed = restorer.feed("no boundary yet").unwrap();
    assert_eq!(
        fed, "",
        "no sentence boundary yet — buffered, session untouched"
    );
    let err = restorer.flush().unwrap_err();
    assert!(
        err.0.contains("empty"),
        "unexpected error message: {}",
        err.0
    );
}

/// Header `{"alg":"HS256"}` and payload `{"sub":"123"}` — the golden pair already
/// accepted by `validate_jwt`. The third segment is what the shared.ron pattern
/// requires and what an empty-signature buffer omits.
const JWT_HEADER: &str = "eyJhbGciOiJIUzI1NiJ9";
const JWT_PAYLOAD: &str = "eyJzdWIiOiIxMjMifQ";

fn complete_jwt() -> String {
    format!("{JWT_HEADER}.{JWT_PAYLOAD}.sig")
}

fn incomplete_jwt() -> String {
    format!("{JWT_HEADER}.{JWT_PAYLOAD}")
}

fn empty_third_jwt() -> String {
    format!("{JWT_HEADER}.{JWT_PAYLOAD}.")
}

/// A validating JWT longer than 4096 and shorter than 4096 + 8192.
fn long_closed_jwt() -> String {
    format!("{JWT_HEADER}.{JWT_PAYLOAD}.{}", "a".repeat(4_100))
}

fn char_offset_of(text: &str, byte: usize) -> usize {
    text[..byte].chars().count()
}

#[test]
fn unclosed_jwt_opener_start_classifies_end_of_buffer_runs() {
    // Complete token at end of buffer is closed: None, not the header offset,
    // and not the payload `eyJ` inside the token.
    let complete = complete_jwt();
    assert!(
        crate::validators::validate_jwt(&complete),
        "fixture must be a JWT batch would accept"
    );
    assert_eq!(unclosed_jwt_opener_start(&complete), None);
    let payload_inside = complete.find(".eyJ").expect("payload eyJ") + 1;
    assert_ne!(
        unclosed_jwt_opener_start(&complete),
        Some(char_offset_of(&complete, payload_inside)),
        "begin must not land inside a complete token"
    );
    // Multibyte prefix: a byte offset must not be able to satisfy this.
    let prefixed_complete = format!("前缀 {complete}");
    let header_byte = prefixed_complete.find("eyJ").expect("header");
    let header_chars = char_offset_of(&prefixed_complete, header_byte);
    assert_ne!(header_byte, header_chars, "prefix must be multibyte");
    assert_eq!(unclosed_jwt_opener_start(&prefixed_complete), None);

    // Incomplete header + payload at EOS: the HEADER char offset, not the
    // payload `eyJ`. A rightmost-`eyJ` scan is the wrong answer.
    let incomplete = incomplete_jwt();
    let prefixed = format!("前缀 {incomplete}");
    let header_byte = prefixed.find("eyJ").expect("header");
    let payload_byte = prefixed.rfind("eyJ").expect("payload");
    assert!(payload_byte > header_byte);
    let header_off = char_offset_of(&prefixed, header_byte);
    let payload_off = char_offset_of(&prefixed, payload_byte);
    assert_ne!(header_off, header_byte, "offset is chars, not bytes");
    assert_eq!(unclosed_jwt_opener_start(&prefixed), Some(header_off));
    assert_ne!(unclosed_jwt_opener_start(&prefixed), Some(payload_off));

    // Empty third segment: `validate_jwt` is true, the shared.ron pattern is
    // not. Hold at the header. Coding "unclosed iff validate_jwt is false"
    // would return None here.
    let empty_third = empty_third_jwt();
    assert!(
        crate::validators::validate_jwt(&empty_third),
        "empty signature must still pass validate_jwt"
    );
    let prefixed_empty = format!("note {empty_third}");
    let empty_header = prefixed_empty.find("eyJ").expect("header");
    assert_eq!(
        unclosed_jwt_opener_start(&prefixed_empty),
        Some(char_offset_of(&prefixed_empty, empty_header))
    );

    // Terminated non-JWT `eyJ` blob. The terminator is outside `[A-Za-z0-9_-.]`,
    // so the run does not reach end of buffer.
    assert_eq!(unclosed_jwt_opener_start("eyJnot-a-jwt!"), None);
    assert_eq!(unclosed_jwt_opener_start("see eyJblob then more"), None);

    // Charset-glued `text.eyJ`: the forward run starts at `eyJ` and reaches
    // end of buffer. Hold at that char offset, not the preceding letters.
    assert_eq!(unclosed_jwt_opener_start("text.eyJ"), Some(5));
    let glued = format!("text.{incomplete}");
    let glued_header = glued.find("eyJ").expect("header");
    assert_eq!(
        unclosed_jwt_opener_start(&glued),
        Some(char_offset_of(&glued, glued_header)),
        "glued incomplete token is held from eyJ"
    );
    assert_ne!(
        unclosed_jwt_opener_start(&glued),
        Some(0),
        "begin is not the start of the preceding letters"
    );
}

#[test]
fn unclosed_jwt_opener_start_should_hold_charset_glued_eyj_at_its_char_offset() {
    let incomplete = incomplete_jwt();
    let complete = complete_jwt();
    let empty_third = empty_third_jwt();

    // A letter before eyJ, and text.eyJ, at end of buffer: the eyJ char
    // offset, not the start of the preceding letters, when the forward run
    // is not a full shared.ron match plus validate_jwt.
    assert_eq!(unclosed_jwt_opener_start("text.eyJ"), Some(5));
    assert_ne!(unclosed_jwt_opener_start("text.eyJ"), Some(0));
    let lettered = format!("a{incomplete}");
    let lettered_payload = lettered.rfind("eyJ").expect("payload");
    assert!(lettered_payload > 1);
    assert_eq!(unclosed_jwt_opener_start(&lettered), Some(1));
    assert_ne!(
        unclosed_jwt_opener_start(&lettered),
        Some(char_offset_of(&lettered, lettered_payload)),
        "begin must not be the payload eyJ"
    );

    // Multibyte prefix glued by a letter: char offset, not byte offset.
    let multibyte = format!("前缀x{incomplete}");
    let header_byte = multibyte.find("eyJ").expect("header");
    let header_off = char_offset_of(&multibyte, header_byte);
    assert_ne!(header_byte, header_off, "prefix must be multibyte");
    assert_eq!(unclosed_jwt_opener_start(&multibyte), Some(header_off));
    assert_ne!(unclosed_jwt_opener_start(&multibyte), Some(header_byte));
    assert_ne!(unclosed_jwt_opener_start(&multibyte), Some(0));

    // A complete token at end of buffer is None, including when letters
    // precede the header. begin is not the payload eyJ.
    assert!(crate::validators::validate_jwt(&complete));
    let lettered_complete = format!("abc{complete}");
    let payload_byte = lettered_complete.rfind("eyJ").expect("payload");
    assert_eq!(unclosed_jwt_opener_start(&complete), None);
    assert_eq!(unclosed_jwt_opener_start(&lettered_complete), None);
    assert_ne!(
        unclosed_jwt_opener_start(&lettered_complete),
        Some(char_offset_of(&lettered_complete, payload_byte)),
        "begin must not be the payload eyJ of a complete token"
    );

    // Empty third segment: validate_jwt is true, the pattern is not. Hold at
    // the header even when a letter glues it. A terminator outside the charset
    // before end of buffer is None.
    assert!(
        crate::validators::validate_jwt(&empty_third),
        "empty signature must still pass validate_jwt"
    );
    let glued_empty = format!("n{empty_third}");
    let empty_header = glued_empty.find("eyJ").expect("header");
    assert_eq!(
        unclosed_jwt_opener_start(&glued_empty),
        Some(char_offset_of(&glued_empty, empty_header))
    );
    assert_eq!(unclosed_jwt_opener_start("xeyJnot-a-jwt!"), None);
    assert_eq!(unclosed_jwt_opener_start("see eyJblob then more"), None);
}

#[test]
fn effective_max_buffer_adds_pem_and_jwt_extras() {
    // Ceiling both cut inputs must see. PEM extra stays 11000. JWT extra is
    // 8192, raised for an unclosed-at-EOS opener or a closed validated JWT
    // longer than CARRY_WINDOW. A short completed JWT must not raise.
    // effective(both) == effective(pem) + effective(jwt) - base.
    let base = DEFAULT_MAX_BUFFER;
    let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
    let jwt = incomplete_jwt();
    let both = format!("{pem}{jwt}");

    let pem_ceiling = effective_max_buffer(pem, base);
    let jwt_ceiling = effective_max_buffer(&jwt, base);
    let both_ceiling = effective_max_buffer(&both, base);
    assert!(pem_ceiling > base, "a PEM opener must raise the ceiling");
    assert!(
        jwt_ceiling > base,
        "an unclosed JWT opener must raise the ceiling"
    );
    assert_eq!(
        both_ceiling,
        pem_ceiling + jwt_ceiling - base,
        "extras add: effective(both) == effective(pem) + effective(jwt) - base"
    );
    assert_eq!(
        pem_ceiling,
        base + 11_000,
        "PEM private-key BEGIN still adds 11000"
    );
    assert_eq!(both_ceiling, base + 11_000 + 8_192);

    let short = complete_jwt();
    assert!(
        short.chars().count() <= CARRY_WINDOW,
        "fixture must be a short completed JWT"
    );
    assert!(crate::validators::validate_jwt(&short));
    assert_eq!(
        effective_max_buffer(&short, base),
        base,
        "a short completed JWT must not raise the ceiling"
    );
    assert_eq!(
        effective_max_buffer(&format!("note {short} done"), base),
        base,
        "a short completed JWT inside a buffer must not raise the ceiling"
    );

    // Closed validated run longer than the carry window. The signature pad is
    // base64url, so the anchored pattern and validate_jwt both accept it.
    let long = format!("{JWT_HEADER}.{JWT_PAYLOAD}.{}", "a".repeat(CARRY_WINDOW));
    assert!(long.chars().count() > CARRY_WINDOW);
    assert!(crate::validators::validate_jwt(&long));
    assert_eq!(
        effective_max_buffer(&long, base),
        base + 8_192,
        "a closed validated JWT longer than CARRY_WINDOW must raise the JWT extra"
    );
    assert_eq!(
        effective_max_buffer("see eyJblob then more", base),
        base,
        "a terminated non-JWT eyJ blob must not raise the ceiling"
    );

    // feed must apply that ceiling: an unclosed opener straddling the
    // unbounded drain, with base <= len < base + 8192 and no sentence
    // boundary, holds. A PEM-only ceiling drains and emits the header.
    let feed_base = 400usize;
    let unclosed = format!("{JWT_HEADER}.eyJ{}", "a".repeat(280));
    assert!(unclosed.chars().count() > CARRY_WINDOW);
    // `!` is outside the scan charset and is not a sentence boundary before `e`.
    // An `x` immediately before `eyJ` would glue the opener and is not this case.
    let text = format!("{}!{unclosed}", "x".repeat(149));
    assert!(
        unclosed_jwt_opener_start(&text).is_some(),
        "fixture must be an unclosed opener"
    );
    assert_eq!(
        effective_max_buffer(&text, feed_base),
        feed_base + 8_192,
        "feed fixture must raise the JWT extra"
    );
    let len = text.chars().count();
    assert!(len >= feed_base && len < feed_base + 8_192);
    assert!(len > CARRY_WINDOW);
    assert_eq!(
        last_boundary_index(&text),
        -1,
        "fixture must be boundary-less"
    );
    let header_at = text.find(JWT_HEADER).expect("header");
    let drain = len - CARRY_WINDOW;
    assert!(
        header_at < drain && drain < header_at + unclosed.len(),
        "precondition: the unbounded drain splits the opener"
    );

    let lang_v = s(&["en"]);
    let mut r = StreamingRedactor::with_max_buffer(
        make_detect(lang_v.clone()),
        make_redact(lang_v),
        feed_base,
    );
    let res = r.feed(&text).expect("feed");
    assert!(
        !res.segment.downstream_text.contains(JWT_HEADER),
        "feed emitted the JWT header; the raised ceiling did not reach the cut"
    );
    assert_eq!(
        res.segment.downstream_text, "",
        "in-flight JWT below the raised ceiling must hold, not drain"
    );
    assert_eq!(r.buffer(), text, "a hold must leave the buffer unchanged");

    // Same length, no opener: ceiling stays at base, so the drain still emits.
    let plain = "x".repeat(len);
    let lang_v = s(&["en"]);
    let mut plain_r = StreamingRedactor::with_max_buffer(
        make_detect(lang_v.clone()),
        make_redact(lang_v),
        feed_base,
    );
    let plain_res = plain_r.feed(&plain).expect("feed");
    assert!(
        !plain_res.segment.downstream_text.is_empty(),
        "boundary-less text at base with no opener must still drain"
    );
}

#[test]
fn closed_validated_jwt_exceeds_carry_should_measure_run_from_eyj() {
    // The forward run starts at eyJ, not at the preceding letters or dot.
    // A left boundary is not required. A short completed JWT does not raise.
    // A space-prefixed twin still raises. PEM still adds 11000.
    let base = DEFAULT_MAX_BUFFER;
    let long = long_closed_jwt();
    assert!(
        long.chars().count() > CARRY_WINDOW,
        "fixture must be longer than the carry window"
    );
    assert!(crate::validators::validate_jwt(&long));
    assert_eq!(
        unclosed_jwt_opener_start(&long),
        None,
        "a complete token is not an opener"
    );

    let lettered = format!("abc{long}");
    let dotted = format!(".{long}");
    assert!(!lettered.starts_with("eyJ"));
    assert!(!dotted.starts_with("eyJ"));
    assert!(
        !jwt_run_is_full_match(&lettered),
        "a run that includes the preceding letters is not the JWT"
    );
    assert!(
        !jwt_run_is_full_match(&dotted),
        "a run that includes the preceding dot is not the JWT"
    );
    let letter_eyj = lettered.find("eyJ").expect("header");
    let dot_eyj = dotted.find("eyJ").expect("header");
    assert!(jwt_run_is_full_match(&lettered[letter_eyj..]));
    assert!(jwt_run_is_full_match(&dotted[dot_eyj..]));
    assert!(
        closed_validated_jwt_exceeds_carry(&lettered),
        "a letter-glued closed JWT longer than CARRY_WINDOW must raise"
    );
    assert!(
        closed_validated_jwt_exceeds_carry(&dotted),
        "a dot-glued closed JWT longer than CARRY_WINDOW must raise"
    );
    assert_eq!(effective_max_buffer(&lettered, base), base + 8_192);
    assert_eq!(effective_max_buffer(&dotted, base), base + 8_192);

    // Terminated, so the run does not reach end of buffer. The opener is
    // None; the closed scan still measures from eyJ.
    let lettered_mid = format!("abc{long}!tail");
    let dotted_mid = format!(".{long}!tail");
    assert_eq!(unclosed_jwt_opener_start(&lettered_mid), None);
    assert_eq!(unclosed_jwt_opener_start(&dotted_mid), None);
    assert!(closed_validated_jwt_exceeds_carry(&lettered_mid));
    assert!(closed_validated_jwt_exceeds_carry(&dotted_mid));
    assert_eq!(effective_max_buffer(&lettered_mid, base), base + 8_192);
    assert_eq!(effective_max_buffer(&dotted_mid, base), base + 8_192);

    let short = complete_jwt();
    assert!(
        short.chars().count() <= CARRY_WINDOW,
        "fixture must be a short completed JWT"
    );
    assert!(!closed_validated_jwt_exceeds_carry(&format!("abc{short}")));
    assert!(!closed_validated_jwt_exceeds_carry(&format!(".{short}")));
    assert_eq!(effective_max_buffer(&format!("abc{short}"), base), base);
    assert_eq!(effective_max_buffer(&format!(".{short}"), base), base);
    assert_eq!(
        effective_max_buffer(&format!(" {long}"), base),
        base + 8_192,
        "a space-prefixed twin of the long token must still raise the ceiling"
    );

    let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
    assert_eq!(
        effective_max_buffer(pem, base),
        base + 11_000,
        "PEM still adds 11000"
    );
    assert_eq!(
        effective_max_buffer(&format!("{pem}abc{long}"), base),
        base + 11_000 + 8_192,
        "PEM 11000 and the glued JWT extra both add"
    );
    let glued_blob = format!("abceyJ{}!", "a".repeat(CARRY_WINDOW));
    assert!(!closed_validated_jwt_exceeds_carry(&glued_blob));
    assert_eq!(
        effective_max_buffer(&glued_blob, base),
        base,
        "a terminated non-JWT eyJ blob must not raise the ceiling"
    );
}

#[test]
fn glued_closed_jwt_should_not_drain_header_in_64_character_feeds() {
    // Non-lorem, charset-glued, longer than 4096 and shorter than 4096+8192.
    // prefix[-1] is a letter. 64-character feeds, boundary-less tail. The
    // header must not appear downstream. The leak lock is the token and
    // token[:40] absent, and the token in aggregate_key values.
    let base = DEFAULT_MAX_BUFFER;
    let token = long_closed_jwt();
    let prefix = "n";
    let tail = format!(",{}", "z".repeat(80));
    let text = format!("{prefix}{token}{tail}");
    assert!(
        prefix
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic()),
        "prefix[-1] must be a letter"
    );
    assert!(!prefix.contains("lorem"), "fixture must be non-lorem");
    assert!(token.chars().count() > base && token.chars().count() < base + 8_192);
    assert!(text.chars().count() > base && text.chars().count() < base + 8_192);
    assert_eq!(last_boundary_index(&text), -1, "tail must be boundary-less");
    assert_eq!(
        unclosed_jwt_opener_start(&text),
        None,
        "a complete glued token is not an opener; the closed scan must raise"
    );
    assert!(crate::validators::validate_jwt(&token));
    let header_at = text.find(JWT_HEADER).expect("header");
    assert!(header_at > 0);
    assert!(
        text[..header_at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic()),
        "the byte before eyJ must be a letter"
    );

    let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
    let short = complete_jwt();
    assert!(short.chars().count() <= CARRY_WINDOW);
    assert_eq!(
        effective_max_buffer(&format!(" {token}"), base),
        base + 8_192,
        "a space-prefixed twin of the long token must still raise the ceiling"
    );
    assert_eq!(
        effective_max_buffer(pem, base),
        base + 11_000,
        "PEM still adds 11000"
    );
    assert_eq!(
        effective_max_buffer(&format!("{prefix}{short}"), base),
        base
    );
    assert_eq!(effective_max_buffer(&format!(".{short}"), base), base);

    let spaced = format!(" {token}{tail}");
    let spaced_chunks = chunk_chars(&spaced, 64);
    let spaced_refs: Vec<&str> = spaced_chunks.iter().map(String::as_str).collect();
    let (spaced_out, spaced_agg) = stream(&spaced_refs, &["en"]);
    assert!(!spaced_out.contains(JWT_HEADER));
    assert!(
        spaced_agg.values().any(|v| v == &token),
        "space-prefixed twin must be held and redacted whole"
    );

    assert_eq!(
        effective_max_buffer(&text, base),
        base + 8_192,
        "charset-glued closed JWT must add 8192"
    );
    let chunks = chunk_chars(&text, 64);
    assert!(
        chunks.len() > 1,
        "fixture must be fed in more than one chunk"
    );
    assert!(
        chunks.iter().rev().skip(1).all(|c| c.chars().count() == 64),
        "feeds must be 64 characters"
    );
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (out, agg) = stream(&refs, &["en"]);
    assert!(
        !out.contains(JWT_HEADER),
        "JWT header drained into downstream text"
    );
    assert!(
        !out.contains(&token),
        "raw JWT forwarded in 64-character feeds"
    );
    assert!(
        !out.contains(&token[..40]),
        "JWT head fragment forwarded in 64-character feeds"
    );
    assert!(
        agg.values().any(|v| v == &token),
        "token not in aggregate_key values"
    );
    assert!(
        !agg.contains_key(&token),
        "token must not be an aggregate_key key"
    );
}

#[test]
fn over_cap_empty_third_jwt_drain_excludes_header() {
    // Past the raised JWT ceiling a boundary-less empty-third run that straddles
    // the drain must snap back to the opener. At `base` the raised ceiling holds,
    // so there is no emit — the fixture has to be at least `base + 8192`.
    // Detection does not close an empty third segment (the shared.ron pattern
    // requires a non-empty signature), so the pending span is the only snap.
    let base = DEFAULT_MAX_BUFFER;
    let token = format!("{JWT_HEADER}.eyJ{}.", "a".repeat(CARRY_WINDOW));
    assert!(
        crate::validators::validate_jwt(&token),
        "empty third segment must still pass validate_jwt"
    );
    assert!(
        token.chars().count() > CARRY_WINDOW,
        "the empty-third run must be longer than the carry window"
    );

    let len = base + 8_192;
    let prefix_len = len - token.chars().count();
    assert!(
        prefix_len > EVIDENCE_CONTEXT_WINDOW,
        "begin must sit past W so the residual can start at begin - W"
    );
    // `!` is outside the scan charset and is not a sentence boundary before `e`.
    // An `x` immediately before `eyJ` would glue the opener and is not this case.
    let text = format!("{}!{token}", "x".repeat(prefix_len - 1));
    assert_eq!(
        text.chars().count(),
        len,
        "fixture length must be base + 8192"
    );
    assert!(len >= base + 8_192);
    assert_eq!(
        last_boundary_index(&text),
        -1,
        "fixture must have no sentence boundary"
    );

    let begin = unclosed_jwt_opener_start(&text).expect("empty-third run is unclosed at EOS");
    let drain = len - CARRY_WINDOW;
    assert!(
        begin < drain && drain < len,
        "precondition: the empty-third run straddles the drain (begin={begin}, drain={drain}, len={len})"
    );
    let header_at = text.find(JWT_HEADER).expect("header");
    assert_eq!(
        begin,
        char_offset_of(&text, header_at),
        "opener must be the header, not the payload eyJ"
    );

    let lang_v = s(&["en"]);
    let mut r = StreamingRedactor::with_max_buffer(
        make_detect(lang_v.clone()),
        make_redact(lang_v.clone()),
        base,
    );
    let res = r.feed(&text).expect("feed");
    assert!(
        !res.segment.downstream_text.contains(JWT_HEADER),
        "over-cap drain emitted the JWT header"
    );
    assert!(
        !res.segment.downstream_text.is_empty(),
        "over-cap drain must emit the safe prefix, not hold"
    );

    let pending: String = r.buffer().chars().skip(r.ctx_len).collect();
    assert!(
        pending.starts_with("eyJ"),
        "buffer[ctx_len:] must start at eyJ, got {:?}",
        pending.chars().take(24).collect::<String>()
    );
    let expected_residual: String = text.chars().skip(begin - EVIDENCE_CONTEXT_WINDOW).collect();
    assert_eq!(
        r.buffer(),
        expected_residual,
        "residual buffer must start at begin - W, not at eyJ"
    );
    assert!(
        !r.buffer().starts_with("eyJ"),
        "residual buffer itself must not start at eyJ"
    );

    // snap_spans appends the JWT pending span and still appends the PEM span.
    // A PEM opener in the drain fixture would raise the ceiling by another
    // 11000, so this check is a separate buffer, not the over-cap feed.
    let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
    let both = format!("{pem}{token}");
    let mut snap_r =
        StreamingRedactor::with_max_buffer(make_detect(lang_v.clone()), make_redact(lang_v), base);
    snap_r.buffer = both.clone();
    let both_len = both.chars().count();
    let spans = snap_r.snap_spans(&[], both_len);
    let pem_begin = unclosed_pem_opener_start(&both).expect("pem opener");
    let jwt_begin = unclosed_jwt_opener_start(&both).expect("jwt opener");
    assert_ne!(
        pem_begin, jwt_begin,
        "the two openers must be distinct spans"
    );
    assert!(
        spans
            .iter()
            .any(|(s, e, t)| { *s == pem_begin && *e == both_len + 1 && t == "ssh_private_key" }),
        "snap_spans must still append the PEM pending span: {spans:?}"
    );
    assert!(
        spans
            .iter()
            .any(|(s, e, t)| *s == jwt_begin && *e == both_len + 1 && t == "jwt"),
        "snap_spans must append (begin, len+1, jwt): {spans:?}"
    );
}

#[test]
fn longer_run_should_not_emit_jwt_when_charset_continues_past_the_token() {
    // Non-lorem. A letter precedes eyJ. The charset run continues past the
    // third segment, then a terminator outside that charset. Equal-run and
    // short-token ceilings are controls. An end-of-buffer run holds.
    let base = DEFAULT_MAX_BUFFER;
    let sig_tail = "QzSigTail";
    let token = format!("{JWT_HEADER}.{JWT_PAYLOAD}.{}{sig_tail}", "a".repeat(4_100));
    let prefix = "n";
    let extra = ".xy";
    let terminator = ",";
    let tail = "z".repeat(80);
    let text = format!("{prefix}{token}{extra}{terminator}{tail}");

    assert!(!text.contains("lorem"), "fixture must be non-lorem");
    assert!(
        prefix
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic()),
        "the character before eyJ must be a letter"
    );
    assert!(token.chars().count() > base && token.chars().count() < base + 8_192);
    assert!(
        text.chars().count() < base + 8_192,
        "fed text must stay under the raised span"
    );
    assert!(crate::validators::validate_jwt(&token));
    assert!(extra.contains('.'));
    assert!(
        extra
            .chars()
            .any(|c| c != '.' && (c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    );
    assert!(
        extra.chars().count() < CARRY_WINDOW,
        "the extra run must be shorter than the carry window"
    );
    assert!(
        extra
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')),
        "the extra must stay inside the scan charset"
    );
    assert!(
        !is_jwt_run_byte(terminator.as_bytes()[0]),
        "the terminator must sit outside the scan charset"
    );
    assert!(
        !matches!(
            terminator,
            "\n" | "。" | "！" | "？" | "；" | "." | "!" | "?" | ";"
        ),
        "the terminator must not be a sentence boundary"
    );
    assert!(
        !tail
            .chars()
            .any(|c| matches!(c, '\n' | '。' | '！' | '？' | '；' | '.' | '!' | '?' | ';')),
        "the tail must have no sentence boundary"
    );
    assert_eq!(
        last_boundary_index(&text),
        -1,
        "fixture must be boundary-less"
    );

    let header_at = text.find(JWT_HEADER).expect("header");
    assert_eq!(header_at, prefix.len());
    assert!(
        text[..header_at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphabetic()),
        "the character before eyJ must be a letter"
    );
    let mut run_end = header_at;
    let bytes = text.as_bytes();
    while run_end < bytes.len() && is_jwt_run_byte(bytes[run_end]) {
        run_end += 1;
    }
    assert_eq!(&text[header_at..run_end], format!("{token}{extra}"));
    assert_eq!(&text[run_end..run_end + terminator.len()], terminator);
    let token_end = prefix.chars().count() + token.chars().count();
    assert!(
        run_end > token_end,
        "the charset run must continue past the token"
    );

    let detected = make_detect(s(&["en"]))(&text);
    assert!(
        detected
            .entities
            .iter()
            .any(|e| e.type_ == "jwt" && e.text == token),
        "fixture: detection on the full buffer must find the exact token"
    );
    assert_eq!(
        unclosed_jwt_opener_start(&text),
        None,
        "fixture: a terminated longer run is not an opener"
    );

    let chunks = chunk_chars(&text, 64);
    let term_at = text.find(terminator).expect("terminator");
    let term_chunk = text[..term_at].chars().count() / 64;
    assert!(
        term_chunk + 1 < chunks.len(),
        "fixture: terminator is in the last chunk"
    );
    assert_eq!(
        chunks[term_chunk].chars().count(),
        64,
        "fixture: the closing chunk must be 64 characters"
    );
    assert_eq!(
        chunks[term_chunk + 1].chars().count(),
        64,
        "fixture: the feed after the terminator must be 64 characters"
    );
    assert!(
        chunks.last().is_some_and(|c| !c.contains(terminator)),
        "fixture: terminator is in the last chunk"
    );
    let closing_len: usize = chunks[..=term_chunk]
        .iter()
        .map(|c| c.chars().count())
        .sum();
    assert!(
        closing_len.saturating_sub(CARRY_WINDOW) <= token_end,
        "fixture: closing chunk pushes len-256 past the token end"
    );

    // Equal run: the same token, run exactly equal to it, letter glue,
    // terminator after it. The ceiling is base+8192.
    let equal = format!("{prefix}{token}!");
    let equal_eyj = equal.find("eyJ").expect("header");
    assert_eq!(&equal[equal_eyj..equal_eyj + token.len()], token);
    assert!(equal[equal_eyj + token.len()..].starts_with('!'));
    assert_eq!(effective_max_buffer(&equal, base), base + 8_192);

    // Short token: forward run longer than the carry window, terminator
    // before end of buffer. The ceiling stays at base.
    let short = complete_jwt();
    assert!(
        short.chars().count() <= CARRY_WINDOW,
        "fixture must be a short completed JWT"
    );
    let short_run = format!("{short}.{}", "b".repeat(CARRY_WINDOW));
    assert!(short_run.chars().count() > CARRY_WINDOW);
    let short_text = format!("n{short_run}!zz");
    assert!(
        short_text.ends_with("zz"),
        "terminator must sit before end of buffer"
    );
    assert_eq!(unclosed_jwt_opener_start(&short_text), None);
    assert_eq!(effective_max_buffer(&short_text, base), base);

    // End-of-buffer run: the opener holds. Do not read that hold as a failure.
    let eob = format!("{prefix}{token}{extra}");
    assert!(eob.chars().count() >= base && eob.chars().count() < base + 8_192);
    assert_eq!(last_boundary_index(&eob), -1);
    assert!(
        unclosed_jwt_opener_start(&eob).is_some(),
        "end-of-buffer run must be an opener"
    );
    let lang_v = s(&["en"]);
    let mut eob_r = StreamingRedactor::with_max_buffer(
        make_detect(lang_v.clone()),
        make_redact(lang_v.clone()),
        base,
    );
    let eob_res = eob_r.feed(&eob).expect("end-of-buffer feed");
    assert!(
        eob_res.segment.downstream_text.is_empty(),
        "end-of-buffer opener must hold"
    );
    assert!(!eob_res.segment.downstream_text.contains(JWT_HEADER));

    let mut r =
        StreamingRedactor::with_max_buffer(make_detect(lang_v.clone()), make_redact(lang_v), base);
    let mut out = String::new();
    let mut fed_len = 0usize;
    let mut closed = false;
    let mut followed = false;
    for (i, chunk) in chunks.iter().enumerate() {
        fed_len += chunk.chars().count();
        out.push_str(&r.feed(chunk).expect("feed").segment.downstream_text);
        if i == term_chunk {
            closed = true;
            assert!(
                r.buffer().chars().count() >= base,
                "fixture: buffer dropped below 4096 after the closing chunk"
            );
            assert!(
                fed_len.saturating_sub(CARRY_WINDOW) <= token_end,
                "fixture: closing chunk pushes len-256 past the token end"
            );
        } else if closed && !followed {
            assert_eq!(
                chunk.chars().count(),
                64,
                "fixture: following feed is not 64 characters"
            );
            followed = true;
        }
    }
    assert!(
        closed && followed,
        "fixture: no 64-character feed ran after the terminator"
    );
    out.push_str(&r.flush().expect("flush").segment.downstream_text);
    let agg = r.aggregate_key();

    let header_down = out.contains(JWT_HEADER);
    let token_down = out.contains(&token);
    let head_down = out.contains(&token[..40]);
    let tail_down = out.contains(sig_tail);
    let in_key = agg.values().any(|v| v == &token);
    let emission = header_down || token_down || head_down;
    let hold = !header_down && (!in_key || tail_down);
    let green = in_key && !header_down && !head_down && !tail_down;
    assert!(
        green,
        "feed result emission={emission} hold={hold} header_down={header_down} token_down={token_down} head_down={head_down} tail_down={tail_down} in_key={in_key}"
    );
}
