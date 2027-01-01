//! Real-data verification. Nothing in here is invented: the estop KAT
//! cross-checks against the on-box audit artifacts (repro files, checkout
//! tips, tape timestamps) and the exp16 contest against the retained
//! experiment data. If any source moved, these tests SAY so.

use devils_seat::contest::validate_text;
use devils_seat::estop;
use devils_seat::json::Value;
use devils_seat::sha256::sha256_hex;

#[test]
fn estop_golden_fixture_validates_and_matches_builder() {
    let want = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/estop-kat1.jsonl"
    ))
    .unwrap();
    assert_eq!(estop::build(), want, "builder drift vs golden fixture");
    let c = validate_text(&want).expect("KAT #1 must validate clean");
    assert_eq!(c.records.len(), 11);
    assert_eq!(c.n_excluded, 7);
    assert_eq!(c.attacks.len(), 3);
    assert_eq!(
        c.head_hash,
        "0a85d3000345cba6c462d72e6b328ca2f938a805f30448cc945592326370c3dc"
    );
}

#[test]
fn estop_target_digest_reproduces_from_the_live_claim_bytes() {
    // The bound claim_digest must equal sha256 of the claim doc bytes
    // EXTRACTABLE FROM THE AUDIT CHECKOUT ON THIS BOX. If the checkout is
    // gone (CI elsewhere), skip; when present, it must match.
    let repo = std::path::Path::new("/home/caseydigennaro/qmrl-review2/repo");
    if !repo.exists() {
        eprintln!("SKIP: audit checkout absent on this machine");
        return;
    }
    let out = std::process::Command::new("git")
        .current_dir(repo)
        .args(["show", "f794b52:CHANGELOG.md"])
        .output()
        .expect("git available");
    assert!(out.status.success(), "claim commit must exist in checkout");
    assert_eq!(sha256_hex(&out.stdout), estop::CLAIM_DIGEST);
}

#[test]
fn estop_repro_files_are_where_the_contest_says() {
    // The contest's attack commands point at ~/qmrl-review2/repros/crate;
    // the repro test names must exist IN those files (asserts-defect
    // polarity documented in the postmortem).
    let base = std::path::Path::new("/home/caseydigennaro/qmrl-review2/repros/crate/tests");
    if !base.exists() {
        eprintln!("SKIP: repro crate absent on this machine");
        return;
    }
    let adv2 = std::fs::read_to_string(base.join("adv2.rs")).unwrap();
    for name in [
        "a1_limit_only_writable_survives_estop",
        "a2_declared_park_outside_range_accepted",
        "a2b_enum_fractional_floor_parks_out_of_range",
    ] {
        assert!(
            adv2.contains(&format!("fn {name}(")),
            "missing repro {name}"
        );
    }
    let adv2b = std::fs::read_to_string(base.join("adv2b.rs")).unwrap();
    assert!(adv2b.contains("fn b4_enum_huge_floor_parks_saturated("));
}

#[test]
fn exp16_contest_validates_unchanged_and_binds_its_claim() {
    // THE GENERATLITY KILL TEST, executed: a second, unrelated claim
    // (exp16 witnessed absence) contests under the SAME schema, zero
    // edits. If this test needed a schema change, the idea is dead
    // (postmortem-template) — it did not; see report.
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/exp16.jsonl"
    ))
    .unwrap();
    let c = validate_text(&text).expect("exp16 must validate clean under devils-seat/v1");
    assert_eq!(c.records.len(), 7);
    assert_eq!(c.n_excluded, 5);
    // Empty fix_commits = resolution by RE-AFFIRMATION (absence claims
    // have no code to change) — the law still demands reverify+confirmed:
    let res = c.resolution.as_ref().unwrap();
    assert!(res.fix_commits.is_empty());
    assert!(res.reverify_present);
    // The bound claim_digest is the sha256 of the claim excerpt shipped
    // beside this fixture — digest-to-bytes checkable by any third party:
    let claim = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/exp16-claim.md"
    ))
    .unwrap();
    let digest = file_sha256_str(&claim);
    let first = Value::parse(text.lines().next().unwrap()).unwrap();
    let bound = first
        .get("measurement")
        .unwrap()
        .get("target")
        .unwrap()
        .get("claim_digest")
        .unwrap()
        .as_str()
        .unwrap();
    assert_eq!(bound, digest, "claim digest must reproduce from bytes");
}

fn file_sha256_str(s: &str) -> String {
    sha256_hex(s.as_bytes())
}

#[test]
fn tape_witness_timestamps_reproduce_from_the_fleet_tape() {
    // The envelope ts values used by KAT #1 are the REAL cell timestamps
    // of fleet-state tape seqs 127/130/138 (float-seconds on the tape,
    // converted to integer ns). If the tape moved, this names it. The
    // tape's float ts is precisely why contest envelopes demand integer
    // ns — our strict parser would (correctly) reject that file's format.
    let tape =
        std::path::Path::new("/home/caseydigennaro/fleet-handoff/fleet-state/state.tape.jsonl");
    if !tape.exists() {
        eprintln!("SKIP: fleet-state tape absent on this machine");
        return;
    }
    let lines: Vec<String> = std::fs::read_to_string(tape)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    // Exact decimal arithmetic on the raw token (NEVER through f64 —
    // 1798751055.373968 * 1e9 does not survive binary float; this is
    // precisely the house rule "no floats in chain payloads").
    let ns_of = |line: &str| -> i64 {
        let key = "\"ts\":";
        let s = &line[line.find(key).unwrap() + key.len()..];
        let end = s.find(['}', ',']).unwrap();
        let tok = &s[..end];
        let (int, frac) = match tok.split_once('.') {
            Some((a, b)) => (a, b),
            None => (tok, ""),
        };
        let mut digits = frac.to_string();
        digits.truncate(9);
        while digits.len() < 9 {
            digits.push('0');
        }
        int.parse::<i64>().unwrap() * 1_000_000_000 + digits.parse::<i64>().unwrap()
    };
    for (idx, want) in [
        (127usize, estop::TS_BLOCK),
        (130, estop::TS_TRIAGE),
        (138, estop::TS_MERGE),
    ] {
        let ns = ns_of(&lines[idx]);
        // tape tokens carry microsecond precision: compare to us
        assert_eq!(ns, want, "tape line {idx} timestamp drift");
    }
}
