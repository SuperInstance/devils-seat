//! CLI discrimination: every exit code has a fixture proving it FIRES,
//! and the clean paths prove it doesn't. The refusal variants are
//! mutations of the REAL estop measurements (KAT #1), not toy docs.

use devils_seat::contest::{build_chain, signed_line};
use devils_seat::estop;
use devils_seat::json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_devils-seat"))
}

fn tmp(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("devils-seat-cli-{}-{name}", std::process::id()));
    p
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = bin().args(args).output().expect("binary runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn write_contest(path: &Path, items: &[(i64, Value)]) {
    std::fs::write(path, build_chain(items)).unwrap();
}

/// estop measurements with a mutation applied.
fn estop_items() -> Vec<(i64, Value)> {
    estop::measurements()
}

fn kind_of(m: &Value) -> String {
    m.get("record_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn drop_kind(items: &mut Vec<(i64, Value)>, kind: &str) {
    items.retain(|(_, m)| kind_of(m) != kind);
}

fn resolution_mut<T>(items: &mut [(i64, Value)], f: impl FnOnce(&mut Value) -> T) -> Option<T> {
    items
        .iter_mut()
        .find(|(_, m)| kind_of(m) == "resolution")
        .map(|(_, m)| f(m))
}

fn attacks_mut(items: &mut [(i64, Value)], f: impl Fn(&mut Value)) {
    for (_, m) in items.iter_mut() {
        if kind_of(m) == "attack" {
            f(m);
        }
    }
}

fn set_field(m: &mut Value, key: &str, val: Value) {
    if let Value::Obj(p) = m {
        for (k, v) in p.iter_mut() {
            if k == key {
                *v = val;
                return;
            }
        }
        p.push((key.to_string(), val));
    }
}

fn remove_field(m: &mut Value, key: &str) {
    if let Value::Obj(p) = m {
        p.retain(|(k, _)| k != key);
    }
}

#[test]
fn clean_estop_exits_0() {
    let f = tmp("clean.jsonl");
    std::fs::write(&f, estop::build()).unwrap();
    let (code, out, _) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("verdict=CLEAN"), "{out}");
    assert!(out.contains("excluded=7"), "{out}");
    let _ = std::fs::remove_file(&f);
}

#[test]
fn empty_contest_validates_clean() {
    let f = tmp("empty.jsonl");
    std::fs::write(&f, "").unwrap();
    let (code, out, _) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    let _ = std::fs::remove_file(&f);
}

#[test]
fn dissent_records_chain_clean() {
    let mut items = estop_items();
    items.pop(); // drop resolution: open contest with dissent
    let (ts, _) = items[0].clone();
    items.insert(
        1,
        (
            ts,
            Value::obj(vec![
                ("record_type", Value::s("dissent")),
                ("id", Value::s("D1")),
                (
                    "target",
                    Value::obj(vec![
                        ("claim_digest", Value::s(estop::CLAIM_DIGEST)),
                        ("claim_ref", Value::s(estop::CLAIM_REF)),
                    ]),
                ),
                ("seat", Value::s("fix-lane seat")),
                (
                    "position",
                    Value::s("blanket-parking bools at false is enough"),
                ),
            ]),
        ),
    );
    let f = tmp("dissent.jsonl");
    write_contest(&f, &items);
    let (code, out, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 0, "out={out} err={err}");
    let _ = std::fs::remove_file(&f);
}

#[test]
fn refusal_no_exclusions_exits_21() {
    let mut items = estop_items();
    drop_kind(&mut items, "excluded_evidence");
    let f = tmp("noexcl.jsonl");
    write_contest(&f, &items);
    let (code, out, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 21, "out={out} err={err}");
    assert!(out.contains("law=RESOLVE-REFUSED-NO-EXCLUSIONS"), "{out}");
    // resolve refuses identically
    let (code2, _, _) = run(&["resolve", f.to_str().unwrap()]);
    assert_eq!(code2, 21);
    let _ = std::fs::remove_file(&f);
}

#[test]
fn refusal_unreverified_exits_22() {
    // (a) resolution with no reverify block
    let mut items = estop_items();
    resolution_mut(&mut items, |m| remove_field(m, "reverify")).unwrap();
    let f = tmp("noreverify.jsonl");
    write_contest(&f, &items);
    let (code, out, err) = run(&["resolve", f.to_str().unwrap()]);
    assert_eq!(code, 22, "out={out} err={err}");
    assert!(out.contains("law=RESOLVE-REFUSED-UNREVERIFIED"), "{out}");
    let _ = std::fs::remove_file(&f);

    // (b) attacks all unconfirmed (the PR-#3 failure mode: fix celebrated,
    // never re-knocked)
    let mut items = estop_items();
    attacks_mut(&mut items, |m| set_field(m, "confirmed", Value::b(false)));
    let f = tmp("unconfirmed.jsonl");
    write_contest(&f, &items);
    let (code, _, _) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 22);
    let _ = std::fs::remove_file(&f);

    // (c) confirmed but only at LOW severity
    let mut items = estop_items();
    attacks_mut(&mut items, |m| {
        set_field(m, "severity", Value::s("LOW"));
        set_field(m, "confirmed", Value::b(true));
    });
    let f = tmp("lowonly.jsonl");
    write_contest(&f, &items);
    let (code, _, _) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 22);
    let _ = std::fs::remove_file(&f);
}

#[test]
fn post_hoc_resolution_exits_20() {
    // Move the resolution to the FRONT: its referenced attacks now appear
    // AFTER it in the file — the counter-record twin of P2-VOID-POST-HOC.
    let mut items = estop_items();
    let res = items
        .iter()
        .position(|(_, m)| kind_of(m) == "resolution")
        .unwrap();
    let r = items.remove(res);
    items.insert(0, r);
    let f = tmp("posthoc.jsonl");
    write_contest(&f, &items);
    let (code, out, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 20, "out={out} err={err}");
    assert!(out.contains("law=ORDERING-VIOLATION"), "{out}");
    let _ = std::fs::remove_file(&f);
}

#[test]
fn tamper_exits_10_names_first_broken_line() {
    // Single-character payload edit inside the MIDDLE record; the line
    // stays canonical JSON, only the identity hash can catch it.
    let text = estop::build();
    let tampered = text.replace("fractional floors truncated", "fractional floors truncatEd");
    assert_ne!(tampered, text);
    let f = tmp("tamper.jsonl");
    std::fs::write(&f, &tampered).unwrap();
    let (code, out, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 10, "out={out} err={err}");
    assert!(out.contains("law=CHAIN-TAMPER"), "{out}");
    assert!(err.contains("line=3"), "A4 is record 3: {err}");
    assert!(err.contains("record hash mismatch"), "{err}");
    // resolve refuses the same way
    let (code2, _, _) = run(&["resolve", f.to_str().unwrap()]);
    assert_eq!(code2, 10);
    let _ = std::fs::remove_file(&f);
}

#[test]
fn splice_re_signed_record_breaks_the_link_at_the_next_line() {
    // Attacker REPLACES record 2 wholesale with a valid dissent, re-signs
    // it perfectly (its own hash is valid), and leaves record 3 untouched
    // — record 3 still points at the ORIGINAL record-2 hash. A 2-line
    // splice file validates (self-hashes pass); the chain break surfaces
    // at the first line that links to the forged record: line 3, exit 10.
    let items = estop_items();
    let orig = build_chain(&items[..3]);
    let ol: Vec<&str> = orig.lines().collect();
    let h1 = Value::parse(ol[0])
        .unwrap()
        .get("sha256")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let fake = Value::obj(vec![
        ("record_type", Value::s("dissent")),
        ("id", Value::s("FAKE")),
        (
            "target",
            Value::obj(vec![
                ("claim_digest", Value::s(estop::CLAIM_DIGEST)),
                ("claim_ref", Value::s(estop::CLAIM_REF)),
            ]),
        ),
        ("seat", Value::s("attacker")),
        ("position", Value::s("erased A2 from history")),
    ]);
    let (forged, _) = signed_line(1, items[1].0, &h1, fake);
    let f = tmp("splice.jsonl");
    // two-line file: every self-hash valid — proves the chain ALONE
    // cannot see a perfectly re-signed tail splice until something links
    // to it (or the resolve receipt pins the file digest)
    std::fs::write(&f, format!("{}\n{forged}\n", ol[0])).unwrap();
    let (code, _, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    // three-line file: original record 3 carries prev = hash(real record 2)
    std::fs::write(&f, format!("{}\n{forged}\n{}\n", ol[0], ol[2])).unwrap();
    let (code, out, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 10, "out={out} err={err}");
    assert!(err.contains("prev_hash link broken"), "{err}");
    assert!(err.contains("line=3"), "first broken link: {err}");
    let _ = std::fs::remove_file(&f);
}

#[test]
fn schema_holes_exit_1() {
    let f = tmp("missfield.jsonl");
    let mut items = estop_items();
    attacks_mut(&mut items, |m| remove_field(m, "finder"));
    write_contest(&f, &items);
    let (code, _, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("required field(s) finder"), "{err}");
    let _ = std::fs::remove_file(&f);

    // non-canonical line (two leading spaces)
    let text = estop::build();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    lines[1] = format!("  {}", lines[1]);
    let f = tmp("noncanon.jsonl");
    std::fs::write(&f, format!("{}\n", lines.join("\n"))).unwrap();
    let (code, _, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("not canonical"), "{err}");
    let _ = std::fs::remove_file(&f);

    // float in ts — outside the dialect
    let f = tmp("float.jsonl");
    let items = vec![(
        1,
        Value::obj(vec![
            ("record_type", Value::s("dissent")),
            ("id", Value::s("D1")),
            (
                "target",
                Value::obj(vec![
                    ("claim_digest", Value::s(&"ab".repeat(32))),
                    ("claim_ref", Value::s("x")),
                ]),
            ),
            ("seat", Value::s("s")),
            ("position", Value::s("p")),
        ]),
    )];
    let chain = build_chain(&items);
    let broken = chain.replace("\"ts\":1}", "\"ts\":1.5}");
    assert_ne!(broken, chain, "mutation must land");
    std::fs::write(&f, broken).unwrap();
    let (code, _, _) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 1);
    let _ = std::fs::remove_file(&f);

    // dangling attack reference
    let mut items = estop_items();
    resolution_mut(&mut items, |m| {
        set_field(m, "attacks", Value::Arr(vec![Value::s("GHOST")]))
    })
    .unwrap();
    let f = tmp("dangling.jsonl");
    write_contest(&f, &items);
    let (code, _, err) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("unknown attack id"), "{err}");
    let _ = std::fs::remove_file(&f);

    // duplicate ids
    let mut items = estop_items();
    attacks_mut(&mut items, |m| set_field(m, "id", Value::s("A1")));
    let f = tmp("dupid.jsonl");
    write_contest(&f, &items);
    let (code, _, _) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 1);
    let _ = std::fs::remove_file(&f);

    // second resolution record
    let mut items = estop_items();
    let res = items
        .iter()
        .find(|(_, m)| kind_of(m) == "resolution")
        .unwrap()
        .clone();
    items.push(res);
    let f = tmp("twores.jsonl");
    write_contest(&f, &items);
    let (code, _, _) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(code, 1);
    let _ = std::fs::remove_file(&f);
}

#[test]
fn resolve_without_resolution_exits_23() {
    let mut items = estop_items();
    drop_kind(&mut items, "resolution");
    let f = tmp("open.jsonl");
    write_contest(&f, &items);
    let (code, out, err) = run(&["resolve", f.to_str().unwrap()]);
    assert_eq!(code, 23, "out={out} err={err}");
    assert!(out.contains("law=RESOLVE-REFUSED-NO-RESOLUTION"), "{out}");
    // but validate of the same OPEN contest is clean (a contest without a
    // resolution is not yet adjudicated — the laws bind resolve, not life)
    let (vcode, _, _) = run(&["validate", f.to_str().unwrap()]);
    assert_eq!(vcode, 0);
    let _ = std::fs::remove_file(&f);
}

#[test]
fn backfill_estop_matches_the_pinned_fixture_bytes() {
    let f = tmp("backfill-out.jsonl");
    let (code, out, _) = run(&["backfill-estop", "--out", f.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    let got = std::fs::read(&f).unwrap();
    let want = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/estop-kat1.jsonl"
    ))
    .unwrap();
    assert_eq!(got, want, "backfill output must equal the golden fixture");
    let (code, so, _) = run(&["backfill-estop"]);
    assert_eq!(code, 0);
    assert_eq!(so.into_bytes(), want, "stdout form is identical");
    let _ = std::fs::remove_file(&f);
}

#[test]
fn new_and_append_build_a_liftable_contest() {
    let claim = tmp("claim.md");
    std::fs::write(&claim, "").unwrap(); // empty doc -> the e3b0c442 KAT digest
    let contest = tmp("liftable.jsonl");
    let _ = std::fs::remove_file(&contest);
    let (code, out, err) = run(&[
        "new",
        claim.to_str().unwrap(),
        "--out",
        contest.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "out={out} err={err}");
    // empty file hashes to the KAT-pinned constant -> digest pre-bound
    assert!(
        out.contains(
            "claim_digest=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ),
        "{out}"
    );
    assert!(out.contains("state=open"), "{out}");

    let d = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let tgt = Value::obj(vec![
        ("claim_digest", Value::s(d)),
        ("claim_ref", Value::s(claim.to_str().unwrap())),
    ]);
    let mfile = |name: &str, m: Value| {
        let p = tmp(name);
        std::fs::write(&p, m.canonical()).unwrap();
        p
    };
    let a = mfile(
        "a.json",
        Value::obj(vec![
            ("record_type", Value::s("attack")),
            ("id", Value::s("A1")),
            ("target", tgt.clone()),
            ("defect_class", Value::s("test-class")),
            ("severity", Value::s("HIGH")),
            ("confirmed", Value::b(true)),
            ("finder", Value::s("cli-test")),
            (
                "repro",
                Value::obj(vec![
                    ("command", Value::s("false")),
                    ("expected_fail_signal", Value::s("exit 1")),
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
    );
    let e = mfile(
        "e.json",
        Value::obj(vec![
            ("record_type", Value::s("excluded_evidence")),
            ("id", Value::s("E1")),
            ("target", tgt.clone()),
            ("what", Value::s("the GPU leg")),
            ("why_excluded", Value::s("could-not-look: none attached")),
        ]),
    );
    let r = mfile(
        "r.json",
        Value::obj(vec![
            ("record_type", Value::s("resolution")),
            ("id", Value::s("R1")),
            ("target", tgt),
            ("attacks", Value::Arr(vec![Value::s("A1")])),
            ("fix_commits", Value::Arr(vec![Value::s("cafe1234")])),
            (
                "reverify",
                Value::obj(vec![
                    ("by", Value::s("cli-test")),
                    ("method", Value::s("re-ran the repro")),
                    ("result", Value::s("PASS dead")),
                    ("date", Value::s("2026-12-31")),
                ]),
            ),
        ]),
    );
    for m in [&a, &e, &r] {
        let (code, out, err) = run(&[
            "append",
            contest.to_str().unwrap(),
            m.to_str().unwrap(),
            "--ts",
            "1798760000000000000",
        ]);
        assert_eq!(code, 0, "out={out} err={err}");
    }
    let (code, out, _) = run(&["validate", contest.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    let journal = tmp("journal.jsonl");
    let _ = std::fs::remove_file(&journal);
    let (code, out, _) = run(&[
        "resolve",
        contest.to_str().unwrap(),
        "--out",
        journal.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{out}");
    let j = std::fs::read_to_string(&journal).unwrap();
    assert_eq!(j.lines().count(), 1);
    assert!(j.contains("\"verdict\":\"RESOLVED\""), "{j}");
    for p in [claim, contest, a, e, r, journal] {
        let _ = std::fs::remove_file(&p);
    }
}

#[test]
fn append_is_fail_closed_against_target_drift() {
    let f = tmp("drift.jsonl");
    write_contest(&f, &estop_items()[..2]);
    let m = tmp("drift-m.json");
    let other = Value::obj(vec![
        ("record_type", Value::s("dissent")),
        ("id", Value::s("D9")),
        (
            "target",
            Value::obj(vec![
                ("claim_digest", Value::s(&"f".repeat(64))),
                ("claim_ref", Value::s("elsewhere")),
            ]),
        ),
        ("seat", Value::s("s")),
        ("position", Value::s("p")),
    ]);
    std::fs::write(&m, other.canonical()).unwrap();
    let (code, out, _) = run(&["append", f.to_str().unwrap(), m.to_str().unwrap()]);
    assert_eq!(code, 1, "{out}");
    // and nothing was written
    assert_eq!(std::fs::read_to_string(&f).unwrap().lines().count(), 2);
    let _ = std::fs::remove_file(&f);
    let _ = std::fs::remove_file(&m);
}

#[test]
fn usage_errors_exit_2() {
    let (code, _, err) = run(&[]);
    assert_eq!(code, 2);
    assert!(err.contains("USAGE"), "{err}");
    let (code, _, _) = run(&["frobnicate"]);
    assert_eq!(code, 2);
    let (code, _, err) = run(&["validate", "/nonexistent-contest.jsonl"]);
    assert_eq!(code, 2, "{err}");
    let (code, _, _) = run(&["validate"]);
    assert_eq!(code, 2);
}

#[test]
fn version_and_help() {
    let (code, out, _) = run(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.contains(env!("CARGO_PKG_VERSION")), "{out}");
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("backfill-estop"), "{out}");
}
