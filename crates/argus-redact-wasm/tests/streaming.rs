//! Streaming parity for the wasm `StreamingRedactor` (feed/flush) over the core
//! carry-window engine. Runs in Node (`wasm-pack test --node crates/argus-redact-wasm`).
//!
//! Two layers of assertion:
//!
//!   1. SAFETY (straddle / leak cases): an entity split across a force-flush cut
//!      (email/IPv4 at an internal dot, a person name across the 4096−256 window,
//!      an open-ended `cut<=0` token) is NEVER emitted half-redacted, so the raw
//!      PII is ABSENT from the concatenated `feed()`+`flush()` downstream, and the
//!      streamed output restores to the original.
//!
//!   2. CROSS-RUNTIME PARITY (the SSOT proof): for a fixed input + salt + chunking
//!      the wasm streamed downstream + accumulated key are BYTE-IDENTICAL to what
//!      the Python one-shot redact path produces when driven through the SAME
//!      core detection-context-window engine. The expected values were captured by
//!      driving the Python `StreamingRedactor` (`_context_cut` over the core SSOT) +
//!      the one-shot `redact(mode="fast")` per emitted segment, accumulating the key
//!      with first-seen-wins — exactly the loop the wasm `StreamingRedactor` runs. This
//!      pins that the snap-parity fix makes wasm == Python streaming for the
//!      `Mary Jane` straddle and the email/IPv4 cases.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;

use argus_redact_wasm::{StreamingRedactor, restore};

/// Fixed salt shared with the Python oracle so the MT19937 pseudonym codes
/// (`P-NNNNN` / `IP-NNNNN`) are byte-identical across runtimes.
const SALT: i64 = 42;

// ── opts: a typed struct graph so serde-wasm-bindgen emits a PLAIN JS object ──
//
// (A `serde_json::Value` would serialize nested maps as JS `Map`s the wasm opts
// deserializer can't read — same constraint the golden-parity test documents.)

/// Per-type config entry. Only `strategy` is needed by these cases.
#[derive(Serialize, Default, Clone)]
struct EntityCfg {
    #[serde(skip_serializing_if = "Option::is_none")]
    strategy: Option<String>,
}

impl EntityCfg {
    fn strat(s: &str) -> Self {
        EntityCfg {
            strategy: Some(s.to_string()),
        }
    }
}

/// The `StreamingRedactor` constructor opts. Mirrors the one-shot `redact` opts
/// (lang / mode=fast / salt / config / names); fields are omitted when absent so
/// the emitted JS object is exactly what a JS caller passes.
#[derive(Serialize)]
struct Opts {
    lang: String,
    mode: String,
    salt: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<HashMap<String, EntityCfg>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    names: Option<Vec<String>>,
}

impl Opts {
    fn new(lang: &str) -> Self {
        Opts {
            lang: lang.to_string(),
            mode: "fast".to_string(),
            salt: SALT,
            config: None,
            names: None,
        }
    }
    fn with_config(mut self, entries: &[(&str, &str)]) -> Self {
        self.config = Some(
            entries
                .iter()
                .map(|(k, s)| (k.to_string(), EntityCfg::strat(s)))
                .collect(),
        );
        self
    }
    fn with_names(mut self, ns: &[&str]) -> Self {
        self.names = Some(ns.iter().map(|s| s.to_string()).collect());
        self
    }
}

/// The `{ downstreamText, key, aliases }` shape `feed` / `flush` return.
#[derive(Deserialize)]
struct EmitOut {
    #[serde(rename = "downstreamText")]
    downstream_text: String,
    key: HashMap<String, String>,
}

/// Build a `StreamingRedactor`, feed every chunk + flush, and return the
/// concatenated downstream text + the aggregate key (the last emit's `key`, which
/// is the redactor's accumulated snapshot after merging that segment).
fn stream(chunks: &[&str], opts: &Opts) -> (String, HashMap<String, String>) {
    let opts_js = serde_wasm_bindgen::to_value(opts).expect("opts serialize");
    let mut r = StreamingRedactor::new(opts_js).expect("construct StreamingRedactor");

    let mut out = String::new();
    for c in chunks {
        let emit_js = r.feed(c).expect("feed");
        let emit: EmitOut = serde_wasm_bindgen::from_value(emit_js).expect("feed result");
        out.push_str(&emit.downstream_text);
    }
    // `flush` returns the FINAL accumulated-key snapshot (monotonic across emits),
    // so it is the aggregate key for the whole stream regardless of whether the
    // flush itself emitted any downstream text.
    let flush_js = r.flush().expect("flush");
    let flush: EmitOut = serde_wasm_bindgen::from_value(flush_js).expect("flush result");
    out.push_str(&flush.downstream_text);
    (out, flush.key)
}

/// Split `text` into `size`-char chunks (CHAR-space, like the Python oracle).
fn chunk(text: &str, size: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(size)
        .map(|c| c.iter().collect::<String>())
        .collect()
}

fn restore_key(text: &str, key: &HashMap<String, String>) -> String {
    let key_js = serde_wasm_bindgen::to_value(key).expect("key serialize");
    restore(text, key_js, JsValue::UNDEFINED).expect("restore")
}

// ── SAFETY: straddle / leak cases ────────────────────────────────────────────

/// Email straddling an internal dot at the force-flush cut: the raw email must be
/// ABSENT from the concatenated downstream (never emitted as a half-token whose
/// head no longer matches the email pattern), and the streamed output restores to
/// the original.
#[wasm_bindgen_test]
fn email_straddle_no_leak_and_restores() {
    let input = format!(
        "{} contact user@example.com here {}",
        "a".repeat(3830),
        "b".repeat(300)
    );
    let chunks = chunk(&input, 50);
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (ds, key) = stream(&refs, &Opts::new("en"));

    assert!(
        !ds.contains("user@example.com"),
        "raw email leaked into the streamed downstream"
    );
    assert_eq!(
        restore_key(&ds, &key),
        input,
        "streamed email roundtrip must recover the original"
    );
}

/// IPv4 straddling an internal dot at the force-flush cut: same guarantee — the
/// raw IPv4 must not appear, and restore recovers the original.
#[wasm_bindgen_test]
fn ipv4_straddle_no_leak_and_restores() {
    let input = format!(
        "{} from 203.0.113.7 ok {}",
        "a".repeat(3830),
        "b".repeat(300)
    );
    let chunks = chunk(&input, 50);
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (ds, key) = stream(&refs, &Opts::new("en"));

    assert!(
        !ds.contains("203.0.113.7"),
        "raw IPv4 leaked into the streamed downstream"
    );
    assert_eq!(
        restore_key(&ds, &key),
        input,
        "streamed IPv4 roundtrip must recover the original"
    );
}

/// The snap-parity case: a person name straddling the 4096−256 force-flush cut,
/// fed in small chunks. The carry-window must detect on the FULL combined buffer
/// and snap the cut back so the whole name is carried together — so the raw name
/// never appears in the downstream. This is the case that must match Python now.
#[wasm_bindgen_test]
fn person_name_straddle_snap_no_leak() {
    let input = format!(
        "{} Mary Jane Watson Parker {}",
        "q".repeat(3829),
        "z".repeat(300)
    );
    let chunks = chunk(&input, 64);
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let opts = Opts::new("en")
        .with_names(&["Mary Jane Watson Parker"])
        .with_config(&[("person", "realistic")]);
    let (ds, _key) = stream(&refs, &opts);

    assert!(
        !ds.contains("Mary Jane Watson Parker"),
        "person name leaked across the force-flush cut (snap failed)"
    );
}

/// The `cut<=0` open-ended entity: an email head `a@b` followed by many `.co`
/// extensions never resolves a bounded cut. The stream must stay BOUNDED (the
/// buffer drains via the trailing-window force-flush) and never hang/panic.
#[wasm_bindgen_test]
fn open_ended_token_stays_bounded() {
    let mut input = String::from("a@b");
    for _ in 0..3000 {
        input.push_str(".co");
    }
    let chunks = chunk(&input, 64);
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    // The assertion is simply that this returns (no panic / no unbounded hang).
    let (ds, _key) = stream(&refs, &Opts::new("en"));
    // The bounded-drain emits the head; the downstream is non-empty and finite.
    assert!(
        !ds.is_empty(),
        "open-ended token must still drain a bounded prefix"
    );
}

/// A clean multi-chunk redact → restore roundtrip with sentence boundaries: the
/// raw PII is absent from the downstream and the streamed output restores exactly.
#[wasm_bindgen_test]
fn multi_chunk_redact_restore_roundtrip() {
    let input = "Call John Smith at the office. Email a@b.com today. From 8.8.8.8 always.";
    let chunks = chunk(input, 7);
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let opts = Opts::new("en").with_names(&["John Smith"]);
    let (ds, key) = stream(&refs, &opts);

    for raw in ["John Smith", "a@b.com", "8.8.8.8"] {
        assert!(
            !ds.contains(raw),
            "raw PII '{raw}' leaked into the downstream"
        );
    }
    assert_eq!(
        restore_key(&ds, &key),
        input,
        "multi-chunk streamed roundtrip must recover the original"
    );
}

/// zh evidence-gated cross-cut: a bare region (西湖区) fires ONLY because a phone
/// sits within its proximity window. A sentence boundary lands between them, so a
/// naive cut emits the phone and carries the region alone — re-detected below
/// threshold, the bare region would leak. The detection-context window (detect once
/// over ±W of context, redact the emit range with that detection) keeps candidate +
/// evidence in one pass, so the region is redacted, not leaked. Proves the
/// cross-sentence fix holds across the wasm runtime (same leak the Rust/Python
/// regression tests pin).
#[wasm_bindgen_test]
fn zh_region_evidence_cross_cut_no_leak() {
    let input = "我的电话13800138000。西湖区";
    let chunks = chunk(input, 100); // single chunk → feed + flush
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (ds, _key) = stream(&refs, &Opts::new("zh"));
    assert!(
        !ds.contains("西湖区"),
        "bare region leaked in wasm streaming: {ds}"
    );
    assert!(
        !ds.contains("13800138000"),
        "phone leaked in wasm streaming: {ds}"
    );
}

/// Multi-line SSH private key streamed line-by-line: each `\n` is an always-boundary
/// that would commit the BEGIN line + body before END arrives (neither half matches
/// `ssh_private_key` alone) → plaintext leak. The opener pending span (+ raised
/// force-flush ceiling) must hold the in-flight key whole until END so it is
/// redacted, never emitted line-by-line. Proves the Bug-1 fix across the wasm runtime.
#[wasm_bindgen_test]
fn ssh_private_key_line_by_line_no_leak() {
    let line = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAA";
    let key = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{l}\n{l}\n{l}\n-----END OPENSSH PRIVATE KEY-----",
        l = line
    );
    let text = format!("my key:\n{key}\ndone.");
    let chunks: Vec<String> = text.split('\n').map(|l| format!("{l}\n")).collect();
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let (ds, _key) = stream(&refs, &Opts::new("en"));
    assert!(
        !ds.contains("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "SSH BEGIN line leaked in wasm streaming: {ds}"
    );
    assert!(
        !ds.contains("b3BlbnNzaC1"),
        "SSH key body leaked in wasm streaming: {ds}"
    );
}

/// A validating 680-character JWT whose third segment starts late.
///
/// Header is `{"alg":"HS256"}`. The signature is padding, not a MAC. The
/// second dot is at index 620, so the first 621 characters are not three
/// segments. `4096 - 3475 = 621`: at the base drain the shortest prefix still
/// has no closed JWT span, and an entity snap cannot hold the head.
fn jwt_680() -> String {
    let header = "eyJhbGciOiJIUzI1NiJ9";
    let payload = format!("eyJ{}", "A".repeat(596));
    let signature = "B".repeat(59);
    let token = format!("{header}.{payload}.{signature}");
    assert_eq!(token.len(), 680, "fixture token must be 680 characters");
    assert_eq!(
        token.as_bytes()[620],
        b'.',
        "second dot must sit at index 620"
    );
    assert!(token[..621].ends_with('.'));
    assert_eq!(token[..621].matches('.').count(), 2);
    token
}

/// 64-character feeds must not forward the 680-character JWT or its head.
///
/// Prefix lengths are 3475 through 3700 step 25, and 3800. The character
/// before `eyJ` is a space, outside `[A-Za-z0-9_-.]`, so this is not the
/// charset-glued residual. The leak lock is the raw token and its first 40
/// characters absent from the concatenated downstream, and the token present
/// in the accumulated key's values rather than its keys. Restore equality is
/// not the lock: restore is a no-op on a raw forward.
#[wasm_bindgen_test]
fn jwt_64_char_feeds_do_not_forward_token_or_head() {
    let token = jwt_680();
    let head = &token[..40];
    let prefixes = [
        3475, 3500, 3525, 3550, 3575, 3600, 3625, 3650, 3675, 3700, 3800,
    ];
    let tail = " end";
    for prefix_len in prefixes {
        let text = format!("{}{token}{tail}", " ".repeat(prefix_len));
        assert_eq!(text.as_bytes()[prefix_len - 1], b' ');
        assert!(text[prefix_len..].starts_with("eyJ"));
        let chunks = chunk(&text, 64);
        let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
        let (ds, key) = stream(&refs, &Opts::new("en"));
        assert!(
            !ds.contains(&token),
            "prefix {prefix_len}: raw JWT forwarded in 64-character feeds"
        );
        assert!(
            !ds.contains(head),
            "prefix {prefix_len}: JWT head fragment forwarded in 64-character feeds"
        );
        assert!(
            key.values().any(|v| v == &token),
            "prefix {prefix_len}: token not in accumulated key values"
        );
        assert!(
            !key.contains_key(&token),
            "prefix {prefix_len}: token must not be an accumulated-key key"
        );
    }
}

/// 64-character feeds of the reported word slices must not forward the JWT.
///
/// Filler is `lorem ipsum dolor sit amet ` sliced to 3475 through 3700 step
/// 25, and 3800. `prefix[-1]` is a letter, so a space substitution cannot
/// satisfy the fixture. The leak lock is the 680-character token and its first
/// 40 characters absent from the concatenated downstream, and the token present
/// in the accumulated key's values rather than its keys. Restore equality is
/// not the lock.
#[wasm_bindgen_test]
fn reported_word_slices_should_not_forward_jwt_when_prefix_ends_on_a_letter() {
    let token = jwt_680();
    let head = &token[..40];
    let filler = "lorem ipsum dolor sit amet ".repeat(200);
    let prefixes = [
        3475, 3500, 3525, 3550, 3575, 3600, 3625, 3650, 3675, 3700, 3800,
    ];
    assert!(
        prefixes
            .iter()
            .all(|&n| filler.as_bytes()[n - 1].is_ascii_alphabetic()),
        "reported prefixes must end on a letter so a space substitution cannot pass"
    );

    for prefix_len in prefixes {
        let prefix = &filler[..prefix_len];
        assert!(
            prefix.as_bytes()[prefix_len - 1].is_ascii_alphabetic(),
            "prefix {prefix_len} must end on a letter"
        );

        let text = format!("{prefix}{token} end");
        let chunks = chunk(&text, 64);
        let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
        let (ds, key) = stream(&refs, &Opts::new("en"));

        assert!(
            !ds.contains(&token),
            "prefix {prefix_len}: raw JWT forwarded in 64-character feeds"
        );
        assert!(
            !ds.contains(head),
            "prefix {prefix_len}: JWT head fragment forwarded in 64-character feeds"
        );
        assert!(
            key.values().any(|v| v == &token),
            "prefix {prefix_len}: token not in accumulated key values"
        );
        assert!(
            !key.contains_key(&token),
            "prefix {prefix_len}: token must not be an accumulated-key key"
        );
    }
}

// ── CROSS-RUNTIME PARITY (the SSOT proof) ────────────────────────────────────
//
// Expected values captured from the Python one-shot redact path driven through
// the SAME core detection-context-window engine (`_context_cut` + per-segment
// `redact(mode="fast")` with first-seen-wins key merge). If the cut or the
// MT19937 stream drifts, these byte-comparisons fail.

/// Mary Jane straddle: the Python-streamed downstream is exactly
/// `"q"*3829 + " John Roe " + "z"*300` (the `realistic` person fake) with the key
/// `{"John Roe": "Mary Jane Watson Parker"}`. wasm must reproduce it byte-for-byte.
#[wasm_bindgen_test]
fn cross_runtime_parity_person_straddle() {
    let input = format!(
        "{} Mary Jane Watson Parker {}",
        "q".repeat(3829),
        "z".repeat(300)
    );
    let chunks = chunk(&input, 64);
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let opts = Opts::new("en")
        .with_names(&["Mary Jane Watson Parker"])
        .with_config(&[("person", "realistic")]);
    let (ds, key) = stream(&refs, &opts);

    let expected_ds = format!("{} John Roe {}", "q".repeat(3829), "z".repeat(300));
    assert_eq!(
        ds, expected_ds,
        "wasm streamed downstream must match Python byte-for-byte"
    );

    let mut expected_key = HashMap::new();
    expected_key.insert(
        "John Roe".to_string(),
        "Mary Jane Watson Parker".to_string(),
    );
    assert_eq!(key, expected_key, "wasm aggregate key must match Python");
}

/// Email/IPv4 straddle: the Python-streamed key masks the email to
/// `u***@example.com` and pseudonymizes the IPv4 to `IP-94349` (the CPython-exact
/// MT19937 code at salt=42). wasm must reproduce both the key and the absence.
#[wasm_bindgen_test]
fn cross_runtime_parity_email_ipv4_keys() {
    // Email straddle.
    let email_in = format!(
        "{} contact user@example.com here {}",
        "a".repeat(3830),
        "b".repeat(300)
    );
    let echunks = chunk(&email_in, 50);
    let erefs: Vec<&str> = echunks.iter().map(String::as_str).collect();
    let (_eds, ekey) = stream(&erefs, &Opts::new("en"));
    assert_eq!(
        ekey.get("u***@example.com").map(String::as_str),
        Some("user@example.com"),
        "wasm email mask key must match Python"
    );

    // IPv4 straddle.
    let ip_in = format!(
        "{} from 203.0.113.7 ok {}",
        "a".repeat(3830),
        "b".repeat(300)
    );
    let ipchunks = chunk(&ip_in, 50);
    let iprefs: Vec<&str> = ipchunks.iter().map(String::as_str).collect();
    let (_ipds, ipkey) = stream(&iprefs, &Opts::new("en"));
    assert_eq!(
        ipkey.get("IP-94349").map(String::as_str),
        Some("203.0.113.7"),
        "wasm IPv4 pseudonym code must match Python's MT19937 code"
    );
}

/// Normal multi-chunk stream: the full downstream + key are byte-identical to the
/// Python one-shot-driven stream (proves the common boundary path, not just the
/// straddle edges, matches across runtimes).
#[wasm_bindgen_test]
fn cross_runtime_parity_normal_stream() {
    let input = "Call John Smith at the office. Email a@b.com today. From 8.8.8.8 always.";
    let chunks = chunk(input, 7);
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let opts = Opts::new("en").with_names(&["John Smith"]);
    let (ds, key) = stream(&refs, &opts);

    assert_eq!(
        ds, "Call P-83811 at the office. Email a***@b.com today. From IP-94349 always.",
        "wasm streamed downstream must match Python byte-for-byte"
    );
    let mut expected_key = HashMap::new();
    expected_key.insert("P-83811".to_string(), "John Smith".to_string());
    expected_key.insert("a***@b.com".to_string(), "a@b.com".to_string());
    expected_key.insert("IP-94349".to_string(), "8.8.8.8".to_string());
    assert_eq!(key, expected_key, "wasm aggregate key must match Python");
}

/// `salt` is required by the constructor (wasm has no host entropy for the
/// unseeded path) — an opts object without `salt` must error clearly.
#[wasm_bindgen_test]
fn missing_salt_errors() {
    #[derive(Serialize)]
    struct NoSalt {
        lang: String,
        mode: String,
    }
    let opts = serde_wasm_bindgen::to_value(&NoSalt {
        lang: "en".to_string(),
        mode: "fast".to_string(),
    })
    .unwrap();
    assert!(
        StreamingRedactor::new(opts).is_err(),
        "constructing without salt must error"
    );
}

/// zh cross-sentence context window parity: phone in the first sentence, region
/// (西湖区) in the second, separated by a CJK sentence boundary. The region only
/// fires via proximity to the phone (evidence-gated). Input is >W (>128 chars) so
/// the first boundary falls in the safe zone and feed() emits incrementally —
/// this is NOT the flush==batch degenerate case that short inputs produce under
/// W=128. The detection-context window keeps the phone in the retained left-context
/// when the region is evaluated, so the region must be redacted, not leaked.
#[wasm_bindgen_test]
fn zh_cross_sentence_context_window_parity() {
    // Phone + region within proximity window. Filler makes total > 128 chars so
    // the sentence boundary is in the safe zone during feed(), not just at flush().
    let pii_section = "我的电话13800138000。西湖区"; // 19 chars: phone · 。 · region
    let filler = "啊".repeat(200); // 200 chars → total 219 chars, well above W=128
    let input = format!("{pii_section}{filler}");

    // Feed in 10-char chunks. After ≥144 chars fed (boundary at char 16 safe once
    // len−W > 16), feed() must emit the first sentence before flush().
    let chunks = chunk(&input, 10);
    let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
    let opts_js = serde_wasm_bindgen::to_value(&Opts::new("zh")).expect("opts serialize");
    let mut r = StreamingRedactor::new(opts_js).expect("construct StreamingRedactor");

    let mut out = String::new();
    let mut fed_any = false;
    for c in &refs {
        let emit_js = r.feed(c).expect("feed");
        let emit: EmitOut = serde_wasm_bindgen::from_value(emit_js).expect("feed result");
        if !emit.downstream_text.is_empty() {
            fed_any = true;
        }
        out.push_str(&emit.downstream_text);
    }
    let flush_js = r.flush().expect("flush");
    let flush: EmitOut = serde_wasm_bindgen::from_value(flush_js).expect("flush result");
    out.push_str(&flush.downstream_text);

    // Input is >W, so at least one feed() must emit before flush() (the incremental
    // path is actually exercised — not just flush==batch).
    assert!(
        fed_any,
        "input is >W={} but no feed() emitted — context window not exercised",
        128
    );
    // Both the phone and the evidence-gated region must be absent from the downstream.
    assert!(
        !out.contains("13800138000"),
        "phone leaked in zh cross-sentence test: {out}"
    );
    assert!(
        !out.contains("西湖区"),
        "evidence-gated region leaked across the sentence boundary (context window failed): {out}"
    );
}

/// `mode` other than `"fast"` must be rejected at construction (no NER/semantic
/// adapters in wasm).
#[wasm_bindgen_test]
fn non_fast_mode_rejected() {
    let opts = serde_wasm_bindgen::to_value(&Opts {
        mode: "ner".to_string(),
        ..Opts::new("en")
    })
    .unwrap();
    assert!(
        StreamingRedactor::new(opts).is_err(),
        "mode='ner' must be rejected in wasm streaming"
    );
}
