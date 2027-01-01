//! Known-answer tests: sha256, the canonical JSON dialect, the chain
//! rule, and the genesis identity. Every hex here was generated with
//! CPython 3.12 (`hashlib` + `json.dumps(sort_keys=True,
//! separators=(",",":"))`) on this box — the dialect pins.

use devils_seat::contest::{build_chain, record_hash, signed_line};
use devils_seat::json::Value;
use devils_seat::sha256::sha256_hex;
use devils_seat::GENESIS;

#[test]
fn sha256_kats() {
    // House vectors (fleet-cell lineage).
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // The genesis STRING itself has an identity — contests reference it.
    assert_eq!(
        sha256_hex(GENESIS.as_bytes()),
        "ad01f6630d4804d27b44ed9cc148514c9c07a1610900c3fcb4de57a697beb3d6"
    );
}

#[test]
fn canonical_dialect_kats() {
    // Vector 1: key sort + compact separators + quote escape.
    let p = Value::parse(r#"{"b":1,"a":[true,null,{"z":"\"x"}]}"#).unwrap();
    let c = p.canonical();
    assert_eq!(c, r#"{"a":[true,null,{"z":"\"x"}],"b":1}"#);
    assert_eq!(
        sha256_hex(c.as_bytes()),
        "830131a616eb4a5193cb6d7eaa85046ba217686237e087d6c6f811722ed11f82"
    );
    // Vector 2: empty-string keys, i64 extremes, byte-order sort.
    let p = Value::parse(r#"{"Z":9223372036854775807,"a0":-1,"":{"":[]}}"#).unwrap();
    let c = p.canonical();
    assert_eq!(c, r#"{"":{"":[]},"Z":9223372036854775807,"a0":-1}"#);
    assert_eq!(
        sha256_hex(c.as_bytes()),
        "97bcbd8cae448d0cb2df6892eb9cbc5f0eabc38eb83dbe6ccb67896985f3bcef"
    );
    // Vector 3: control escapes — named where defined, \u00xx lowercase.
    let p = Value::parse(r#"{"n":"line\nbreak","c":"\u0001"}"#).unwrap();
    let c = p.canonical();
    assert_eq!(c, r#"{"c":"\u0001","n":"line\nbreak"}"#);
    assert_eq!(
        sha256_hex(c.as_bytes()),
        "9f29b5ce362de93cbf3c29a1327b80ae1f389caf62c1ce6bcec4016ce7d38349"
    );
    // Vector 4: the DELIBERATE divergence from Python ensure_ascii — non-
    // ASCII emitted RAW (bytes 0xc3 0xa9), pinned as its own dialect.
    let p = Value::parse("{\"s\":\"\u{e9}\"}").unwrap();
    let c = p.canonical();
    assert_eq!(
        sha256_hex(c.as_bytes()),
        "86028b41ba792eaf82aa26a45b218f6734f7f1096a86f1746c8296e088a0ccb4"
    );
}

#[test]
fn chain_rule_kats() {
    // A two-record contest, hand-chained:
    //   r0: prev = "DEVILS-SEAT-GENESIS"
    //   r1: prev = sha256(canonical({seq,ts,measurement,prev_hash}) of r0)
    let m0 = Value::obj(vec![("k", Value::i(1))]);
    let h0 = record_hash(0, 42, GENESIS, &m0);
    assert_eq!(
        h0,
        record_hash(0, 42, GENESIS, &Value::parse(r#"{"k":1}"#).unwrap())
    );
    let (l0, hh0) = signed_line(0, 42, GENESIS, m0.clone());
    assert_eq!(hh0, h0);
    assert!(l0.contains(&format!("\"prev_hash\":\"{GENESIS}\"")), "{l0}");
    let m1 = Value::obj(vec![("k", Value::i(2))]);
    let (l1, h1) = signed_line(1, 43, &h0, m1.clone());
    assert_eq!(h1, record_hash(1, 43, &h0, &m1));
    let chain = build_chain(&[(42, m0.clone()), (43, m1.clone())]);
    assert_eq!(chain, format!("{l0}\n{l1}\n"));
    // r1 embeds r0's identity as its prev_hash:
    assert!(l1.contains(&format!("\"prev_hash\":\"{h0}\"")), "{l1}");
}

#[test]
fn estop_contest_digest_pins() {
    // KAT #1 identity (CPython replica cross-check):
    let text = devils_seat::estop::build();
    assert_eq!(
        sha256_hex(text.as_bytes()),
        "c24e4b9bbed57f0908623d5f4fd52ddaeb97af662f5cac9f2964b609b2831c78"
    );
    assert_eq!(
        devils_seat::contest::head_hash_of(&text),
        "0a85d3000345cba6c462d72e6b328ca2f938a805f30448cc945592326370c3dc"
    );
}

#[test]
fn exp16_contest_digest_pins() {
    // KAT #2 (generality test) identity, same pins from its CPython replica:
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/exp16.jsonl"
    ))
    .unwrap();
    assert_eq!(
        sha256_hex(text.as_bytes()),
        "767ffb161d16a4af2905281b7a013beb8b67cebfb378e04defe22db60ebd1ba0"
    );
    assert_eq!(
        devils_seat::contest::head_hash_of(&text),
        "a8f6a9c7a02c7dd21b67b62badd11eadb7b1408e3950148383cd8316bed24c37"
    );
}
