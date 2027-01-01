//! KAT #1 — the quilt-mhs PR #3 estop arc, backfilled as a contest.
//!
//! All facts are [real], from the audit lane's verified receipts:
//!
//! * PR: <https://github.com/SuperInstance/quilt-mhs/pull/3>, merged
//!   `2026-12-31T23:18:56Z`, merge commit
//!   `1ad65fdaf54f1f6ee3087b66d1f6e3a2057be4a3` (`gh pr view 3`).
//! * The celebrated claim (contest target): `CHANGELOG.md` at tip
//!   `f794b52398242faf7661ce682a9e66bd36e91fe3` — “Every writable channel
//!   parks now” — sha256 of those bytes is the bound `claim_digest`.
//! * Findings A1/A2 (confirmed HIGH) and A4 (confirmed MEDIUM) from
//!   `fleet-handoff/reports/qmrl-second-adversarial.md`; executable repros
//!   live on this box at `~/qmrl-review2/repros/crate/tests/adv2{,b}.rs`
//!   (asserts-defect polarity: at the fixed tip the test FAILS — the
//!   verbatim failure lines are the `expected_fail_signal`s).
//! * Fix round 2: `ebca7ccb2e7890a507aea3789f4594056baae670`,
//!   `4388d735242db45a0f7147744ba656e359a03289`,
//!   `43bb0f7d51e71dd204572883e132aadae4022da3`; re-verify PASS at
//!   `43bb0f7` (0 confirmed HIGH/MEDIUM, 4 pass-2 repros DEAD, 7 fresh
//!   attacks safe-side) — `reports/qmrl-second-adversarial.md` §R1–R5.
//! * Envelope `ts` values are the REAL witness timestamps of the
//!   fleet-state tape cells that recorded each receipt (seqs 127/130/138
//!   of `fleet-handoff/fleet-state/state.tape.jsonl`), converted to
//!   integer unix-nanoseconds — never an invented clock.
//!
//! This module is the instrument's founding evidence: `devils-seat
//! backfill-estop` emits the exact bytes, `tests/real_data.rs` pins the
//! file head + contest digest, and the synthetic refusal variants
//! (21/22/20) in `tests/cli.rs` are mutations of these measurements.

use crate::contest::build_chain;
use crate::json::Value;

/// The claim digest: sha256 of `git show
/// f794b52:CHANGELOG.md` (12197 bytes) in the audit checkout
/// `~/qmrl-review2/repo`, computed on this box.
pub const CLAIM_DIGEST: &str = "50f6740d3c57c765e3702679fdecff33a490d8345c0b3f34e0adb3824da22ef2";

/// Where the claim lives (path or URL).
pub const CLAIM_REF: &str = "https://github.com/SuperInstance/quilt-mhs/blob/f794b52398242faf7661ce682a9e66bd36e91fe3/CHANGELOG.md";

/// `lanes.qmrl-second-adversarial` seq 127 (BLOCK receipt) cell ts, ns.
pub const TS_BLOCK: i64 = 1798751055373968000;
/// `lanes.qmrl-second-adversarial` seq 130 (triage ledger) cell ts, ns.
pub const TS_TRIAGE: i64 = 1798752197649011000;
/// `lanes.qmrl-merge-publish` seq 138 (merge → publish ladder) cell ts, ns.
pub const TS_MERGE: i64 = 1798759101656394000;

fn target() -> Value {
    Value::obj(vec![
        ("claim_digest", Value::s(CLAIM_DIGEST)),
        ("claim_ref", Value::s(CLAIM_REF)),
    ])
}

fn finder() -> Value {
    Value::s("minimax negatives lane - second adversarial pass (fresh checkout, tip f794b52)")
}

/// The KAT #1 measurements in arc order (3 attacks, 7 exclusions, 1
/// resolution), each with its witness timestamp.
pub fn measurements() -> Vec<(i64, Value)> {
    let mut v: Vec<(i64, Value)> = Vec::new();

    v.push((
        TS_BLOCK,
        Value::obj(vec![
            ("record_type", Value::s("attack")),
            ("id", Value::s("A1")),
            ("target", target()),
            (
                "defect_class",
                Value::s("estop-park: declared park shape-checked only; the park store bypassed the enforcement envelope (emergency stop granted what operation denied)"),
            ),
            ("severity", Value::s("HIGH")),
            ("confirmed", Value::b(true)),
            ("finder", finder()),
            (
                "repro",
                Value::obj(vec![
                    (
                        "command",
                        Value::s("cd ~/qmrl-review2/repros/crate && cargo test --test adv2 -- --exact a2_declared_park_outside_range_accepted --nocapture"),
                    ),
                    (
                        "expected_fail_signal",
                        Value::s("A2: park-outside-range PASSES validate(): UnparkableWritable { channel: \"stage.x\", kind: Number }"),
                    ),
                    (
                        "witnessed",
                        Value::obj(vec![
                            ("seen", Value::b(true)),
                            ("date", Value::s("2026-12-31")),
                        ]),
                    ),
                ]),
            ),
        ]),
    ));

    v.push((
        TS_BLOCK,
        Value::obj(vec![
            ("record_type", Value::s("attack")),
            ("id", Value::s("A2")),
            ("target", target()),
            (
                "defect_class",
                Value::s("estop-park: a limits-only writable passed all 15 manifest rules and was never parked by abort (falsified the CHANGELOG claim 'Every writable channel parks now')"),
            ),
            ("severity", Value::s("HIGH")),
            ("confirmed", Value::b(true)),
            ("finder", finder()),
            (
                "repro",
                Value::obj(vec![
                    (
                        "command",
                        Value::s("cd ~/qmrl-review2/repros/crate && cargo test --test adv2 -- --exact a1_limit_only_writable_survives_estop --nocapture"),
                    ),
                    (
                        "expected_fail_signal",
                        Value::s("assertion `left == right` failed: A1: estop LEFT THE CHANNEL LIVE (it parked)  left: Float(0.0)"),
                    ),
                    (
                        "witnessed",
                        Value::obj(vec![
                            ("seen", Value::b(true)),
                            ("date", Value::s("2026-12-31")),
                        ]),
                    ),
                ]),
            ),
        ]),
    ));

    v.push((
        TS_BLOCK,
        Value::obj(vec![
            ("record_type", Value::s("attack")),
            ("id", Value::s("A4")),
            ("target", target()),
            (
                "defect_class",
                Value::s("enum park conversion: fractional floors truncated and huge floors saturated at i64::MAX below the channel's own floor"),
            ),
            ("severity", Value::s("MEDIUM")),
            ("confirmed", Value::b(true)),
            ("finder", finder()),
            (
                "repro",
                Value::obj(vec![
                    (
                        "command",
                        Value::s("cd ~/qmrl-review2/repros/crate && cargo test --test adv2 -- --exact a2b_enum_fractional_floor_parks_out_of_range --nocapture"),
                    ),
                    (
                        "expected_fail_signal",
                        Value::s("fractional enum range validates: UnparkableWritable { channel: \"valve.pos\", kind: Enum }"),
                    ),
                    (
                        "witnessed",
                        Value::obj(vec![
                            ("seen", Value::b(true)),
                            ("date", Value::s("2026-12-31")),
                        ]),
                    ),
                ]),
            ),
        ]),
    ));

    fn exc(id: &str, what: &str, why: &str) -> (i64, Value) {
        (
            TS_TRIAGE,
            Value::obj(vec![
                ("record_type", Value::s("excluded_evidence")),
                ("id", Value::s(id)),
                ("target", target()),
                ("what", Value::s(what)),
                ("why_excluded", Value::s(why)),
            ]),
        )
    }

    v.push(exc(
        "E-A3",
        "A3 from_json integer boundary asymmetry: integers >= 2^64 and < i64::MIN arrive already widened to Float; executable repro adv2.rs::a3_integer_boundary_asymmetry; doc claim at types.rs:65 false at those spellings",
        "REAL-CONFIRMED MEDIUM but excluded from the resolution-blocking set: HIGH cut by this lane's triage - the layer that loses integer-ness is serde_json's parse upstream of quilt, range checks still police the substituted float, and the boundary is documented and pinned in-tree (disclosed residual, accepted scope at merge)",
    ));
    v.push(exc(
        "E-A5",
        "A5 enum Str writes skip the range check: stage.mode (Enum, range 0..3) accepts and stores Str(\"WRECK\"); repro adv2b.rs::b5_enum_str_write_bypasses_range",
        "REAL-CONFIRMED MEDIUM, disclosed residual: A-11 pre-admits name-spelled writes are kind-checked only (the wire format has no variant set); claims reworded to match at 43bb0f7, so the contest target no longer overstates it",
    ));
    v.push(exc(
        "E-A6",
        "A6 serve/mcp manifest validation is a startup snapshot: a transport that changes its manifest after startup keeps being served unvalidated; repro adv2.rs::a4_manifest_can_lie_after_startup_validation",
        "REAL-CONFIRMED MEDIUM, partly disclosed: SECURITY discloses consistency-not-honesty; snapshot scope now documented on every surface at 43bb0f7; outside the estop-park claim this contest adjudicates",
    ));
    v.push(exc(
        "E-A7",
        "A7 interlocks() can list grants a transport-side abort dropped (repro adv2b.rs::b7_interlocks_stale_after_transport_side_abort); A9 pre-id framing PARTIAL (mechanism real, desync not reachable in-tree)",
        "A7 excluded: fail-closed direction only - the staleness points safe, the write gets GrantRequired, MHS has no grant-readback surface; documented as the adapter's own record at 43bb0f7. A9 excluded: PARTIAL, no shipped-client impact (WireClient never emits those shapes, pairing stays 1:1)",
    ));
    v.push(exc(
        "E-C9",
        "Conformance C9 conservatively fails write-only writables as 'park unverified' even when parking is fine",
        "Excluded: conservative-direction false-awkward, not a false pass; documented in-tree as accepted scope",
    ));
    v.push(exc(
        "E-SIM",
        "COULD-NOT-LOOK: no physical device sat behind the audited tree - pass 2 ran SimDevice and mock transports on CPU only",
        "Excluded from the evidence set by scope and stated as a limit: the claim adjudicated is envelope-level park semantics; hardware readback was outside what this contest could look at",
    ));
    v.push(exc(
        "E-P1",
        "Adversarial pass-1 repro suite (7 repros incl. F3 bool/text park, F5 FORGET fail-open, F7 wire desync, F4/F10 enum i64::MAX bypass) re-run at the pass-2 tip",
        "Excluded from the pass-2 confirmed set: all 7 verified fixed by fix round 1 (f277abf, 5822a51, 1996afb, f794b52); pass 2 deliberately targeted only the new estop-park cluster carrying the celebrated claim",
    ));

    v.push((
        TS_MERGE,
        Value::obj(vec![
            ("record_type", Value::s("resolution")),
            ("id", Value::s("R1")),
            ("target", target()),
            (
                "attacks",
                Value::Arr(vec![Value::s("A1"), Value::s("A2"), Value::s("A4")]),
            ),
            (
                "fix_commits",
                Value::Arr(vec![
                    Value::s("ebca7ccb2e7890a507aea3789f4594056baae670"),
                    Value::s("4388d735242db45a0f7147744ba656e359a03289"),
                    Value::s("43bb0f7d51e71dd204572883e132aadae4022da3"),
                ]),
            ),
            (
                "merge_commit",
                Value::s("1ad65fdaf54f1f6ee3087b66d1f6e3a2057be4a3"),
            ),
            (
                "reverify",
                Value::obj(vec![
                    (
                        "by",
                        Value::s("minimax negatives lane (adversary re-verify at 43bb0f7, fresh checkout ~/qmrl-review2/repo)"),
                    ),
                    (
                        "method",
                        Value::s("verbatim re-run of all 4 pass-2 repros at the fixed tip + 7 fresh attacks on the new park machinery + independent A8 link-survival check + claims sweep verified on 8 surfaces"),
                    ),
                    (
                        "result",
                        Value::s("PASS: zero confirmed HIGH/MEDIUM at 43bb0f7; 4 pass-2 repros DEAD (a1_limit_only_writable_survives_estop, a2_declared_park_outside_range_accepted, a2b_enum_fractional_floor_parks_out_of_range, b4_enum_huge_floor_parks_saturated); fresh attacks all resolve safe-side (NaN/+-inf parks refused, out-of-limit parks refused, i64-boundary floors refused not saturated)"),
                    ),
                    ("date", Value::s("2026-12-31")),
                ]),
            ),
        ]),
    ));

    v
}

/// The full KAT #1 contest file (byte-deterministic).
pub fn build() -> String {
    build_chain(&measurements())
}

#[cfg(test)]
mod tests {
    #[test]
    fn constants_sanity() {
        assert_eq!(super::CLAIM_DIGEST.len(), 64);
        assert_eq!(super::measurements().len(), 11);
    }
}
