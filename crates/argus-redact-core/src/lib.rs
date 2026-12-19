//! argus-redact core — pure-Rust PII detection/redaction primitives.

/// Maximum accepted input size, in bytes. Enforced unconditionally at the Rust
/// core entry points (`match_patterns`, `detect_l1`) so direct `_core.*` callers
/// are capped identically to the Python wrapper (`pure/normalize.py`).
pub const MAX_INPUT_SIZE: usize = 1024 * 1024;

pub mod cancel;
pub mod conditions;
pub mod confusables;
pub mod coverage;
pub mod data;
pub mod display_marker;
pub mod evidence_detector;
pub mod fakers;
pub(crate) mod fanout;
pub mod grammar;
pub mod hints;
pub mod hints_data;
pub mod hobbies;
pub mod lang_detect;
pub mod masks;
pub mod merger;
pub mod mt19937;
pub mod normalize;
pub mod occupation;
pub mod patterns;
pub mod person_data;
pub mod person_en;
pub mod person_zh;
pub mod pseudonym;
pub mod redact_l1;
pub mod regions;
pub mod replace;
pub mod reserved_range;
pub mod restore;
pub mod risk;
pub mod risk_data;
pub mod seed;
pub mod shake_rng;
pub(crate) mod sharded;
pub mod streaming;
pub mod typeinfo;
pub mod types;
pub mod validators;

pub use cancel::{CancelFlag, DetectError};
pub use coverage::{FilterScope, restore_lost_coverage};
pub use data::{PatternData, builtin_patterns};
pub use display_marker::{
    PRESET_MARKER_CHARS, mark_for_display, resolve_marker, strip_display_markers,
};
pub use fakers::{FakerFn, generate_unique_fake, resolve_faker};
pub use grammar::{SELF_REF_PRONOUNS, is_self_ref, normalize_grammar_en, restore_grammar_en};
pub use hints::{Hint, HintKind, filter_self_reference, get_person_threshold, produce_hints_l1};
pub use hints_data::{
    command_patterns, command_prefixes, command_suffixes, kinship_exact, kinship_prefixes,
};
pub use lang_detect::detect_languages;
pub use merger::{merge_entities, merge_entities_with_text};
pub use mt19937::{Mt19937, MtRandomSource};
pub use normalize::{map_spans_to_original, normalize_text};
pub use patterns::{PatternConfig, PatternError, match_patterns, match_patterns_cancellable};
pub use person_data::{
    common_words_en, common_words_zh, compound_surnames_zh, given_names_en, not_names_zh,
    surnames_en, surnames_zh,
};
pub use person_zh::SCORE_THRESHOLD;
pub use pseudonym::{PseudonymGenerator, RandomSource};
pub use redact_l1::{DetectL1Result, RedactL1Args, detect_l1, detect_l1_cancellable, redact_l1};
pub use replace::{
    FakerFactory, FakerResolution, PseudoFactory, ReplaceArgs, ReplaceResult, TypeInfo, replace,
};
pub use reserved_range::{reserved_range_patterns, scan_for_pollution};
pub use restore::{Anchor, GuardEvent, GuardEventKind, RestoreOutcome};
pub use restore::{
    RestoreError, RestoreResult, RestoreSession, check_restore_safety, restore, restore_full,
    restore_full_guarded,
};
pub use shake_rng::{ShakeRng, seed_from_value};
pub use streaming::{
    CARRY_WINDOW, ContextCut, DEFAULT_MAX_BUFFER, DetectSpans, EVIDENCE_CONTEXT_WINDOW, EmitResult,
    RedactSegment, RestoreStrategy, StreamingRedactor, StreamingRestorer, context_cut,
    emit_possible, last_boundary_index, pem_begin_present, restorer_split,
};
pub use typeinfo::{Config, EntityConfig, build_type_info};
pub use types::PatternMatch;
pub use validators::resolve_validator;
