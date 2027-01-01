//! `devils-seat` — the fleet's fifth instrument: **no claim ships without
//! its strongest sealed attack.**
//!
//! A CLAIM (a changelog line, a safety posture, an absence result) is a
//! celebration waiting to be wrong: quilt-mhs PR #3 proved the pattern
//! empirically — fix round 1 was celebrated, the SECOND adversarial pass
//! found 2 confirmed HIGH defects in the fix itself, with executable
//! repros, and a re-verify had to kill all 4 repros before the merge
//! (see `estop` module: the backfilled contest is KAT #1).
//!
//! devils-seat turns that arc into an instrument: a CONTEST is one
//! hash-chained JSONL file of counter-records. Four record types —
//! `attack` (a defect-class with an executable repro), `excluded_evidence`
//! (what the search could not look at, and why), `resolution` (fix +
//! re-verify), `dissent` (the losing seat's payload). Three laws are
//! enforced fail-closed:
//!
//! - **NO-EXCLUSIONS (exit 21)** — a contest with zero `excluded_evidence`
//!   records CANNOT resolve. An absence of counter-evidence that was never
//!   searched is not safety; it is scope-shrinking (flash's hard rule).
//! - **UNREVERIFIED (exit 22)** — resolution requires ≥1 referenced attack
//!   that is `confirmed` at severity HIGH/MEDIUM **and** a complete
//!   `reverify` block. Celebrating a fix without re-running the repros is
//!   exactly the PR #3 failure mode.
//! - **ORDERING-VIOLATION (exit 20)** — a `resolution` that references
//!   attacks appearing LATER in the file is post-hoc: you cannot resolve a
//!   contest against attacks you filed after the fact. Mirrors
//!   verdict-bind's P2-VOID-POST-HOC law, applied to counter-records.
//!
//! The chain: every record carries `prev_hash` (the previous record's
//! hash) and `sha256` (its own identity over `{seq, ts, measurement,
//! prev_hash}`); genesis is the literal string `DEVILS-SEAT-GENESIS` — a
//! contest file is its OWN document type and can never masquerade as a
//! fleet tape segment. Any tampering anywhere exits 10 naming the first
//! broken link.
//!
//! Zero dependencies, std only, `#![forbid(unsafe_code)]`. The canonical
//! JSON dialect and the chain rule are documented in `json`/`contest`
//! and KAT-pinned byte-for-byte against CPython outputs.

#![forbid(unsafe_code)]

pub mod contest;
pub mod estop;
pub mod json;
pub mod receipt;
pub mod sha256;

/// Crate version, mirrors Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Record schema tag (fleet-cell registry-entry candidate).
pub const SCHEMA: &str = "devils-seat/v1";

/// Genesis `prev_hash` of every contest chain. Deliberately a word, not 64
/// zeros: contest files are their own document type, never fleet tapes.
pub const GENESIS: &str = "DEVILS-SEAT-GENESIS";

// Exit codes (scripts gate on these):
// 0 = contest validates clean / resolve succeeded,
// 1 = schema violation (missing/unknown/mis-shaped field, bad digest, etc.),
// 2 = usage or IO error,
// 10 = chain tamper (first broken link named),
// 20 = ordering law violated (resolution references a later attack),
// 21 = resolve refused: no excluded_evidence records,
// 22 = resolve refused: no confirmed HIGH/MEDIUM attack re-verified,
// 23 = resolve refused: contest carries no resolution record.
pub const EXIT_OK: u8 = 0;
pub const EXIT_SCHEMA: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_CHAIN: u8 = 10;
pub const EXIT_ORDERING: u8 = 20;
pub const EXIT_NO_EXCLUSIONS: u8 = 21;
pub const EXIT_UNREVERIFIED: u8 = 22;
pub const EXIT_NO_RESOLUTION: u8 = 23;

/// Machine-readable law names carried in every refusal line.
pub const LAW_SCHEMA: &str = "SCHEMA-VIOLATION";
pub const LAW_CHAIN: &str = "CHAIN-TAMPER";
pub const LAW_ORDERING: &str = "ORDERING-VIOLATION";
pub const LAW_NO_EXCLUSIONS: &str = "RESOLVE-REFUSED-NO-EXCLUSIONS";
pub const LAW_UNREVERIFIED: &str = "RESOLVE-REFUSED-UNREVERIFIED";
pub const LAW_NO_RESOLUTION: &str = "RESOLVE-REFUSED-NO-RESOLUTION";
