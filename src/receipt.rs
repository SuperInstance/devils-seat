//! The resolution receipt: what `resolve` emits when every law holds.
//!
//! One canonical JSON line, schema `devils-seat-receipt/v1`, pinning the
//! WHOLE contest file (`contest_sha256` over its bytes), the chain head,
//! the resolution id, and the bound claim digest. Store it beside the
//! contest: any later byte change anywhere in the file (including of the
//! LAST record, which the chain alone cannot see) is caught by comparing
//! the receipt's `contest_sha256`.

use crate::contest::Contest;
use crate::json::Value;
use crate::sha256::sha256_hex;

/// Assemble the receipt object for a validated contest read from `path`.
/// `now_ns` is injected by the caller (tests pin it; the CLI stamps
/// SystemTime).
pub fn build(
    contest_path: &str,
    file_bytes: &[u8],
    c: &Contest,
    now_ns: i64,
) -> Result<Value, String> {
    let res = c
        .resolution
        .as_ref()
        .ok_or("internal: receipt built without a resolution record")?;
    let claim_digest = c
        .records
        .first()
        .and_then(|r| r.measurement.get("target"))
        .and_then(|t| t.get("claim_digest"))
        .and_then(Value::as_str)
        .ok_or("internal: claim_digest missing")?
        .to_string();
    Ok(Value::obj(vec![
        ("schema", Value::s("devils-seat-receipt/v1")),
        ("contest_ref", Value::s(contest_path)),
        ("contest_sha256", Value::s(&sha256_hex(file_bytes))),
        ("head_hash", Value::s(&c.head_hash)),
        ("records", Value::Int(c.records.len() as i64)),
        ("resolution_id", Value::s(&res.id)),
        ("claim_digest", Value::s(&claim_digest)),
        ("verdict", Value::s("RESOLVED")),
        ("now_ns", Value::Int(now_ns)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contest::{build_chain, validate_text};
    use crate::estop;

    #[test]
    fn estop_receipt_fields() {
        let text = estop::build();
        let c = validate_text(&text).unwrap();
        let r = build("estop-kat1.jsonl", text.as_bytes(), &c, 1798800000000000000).unwrap();
        assert_eq!(r.get("verdict").and_then(Value::as_str), Some("RESOLVED"));
        assert_eq!(r.get("records").and_then(Value::as_i64), Some(11));
        assert_eq!(
            r.get("claim_digest").and_then(Value::as_str),
            Some(estop::CLAIM_DIGEST)
        );
        assert_eq!(
            r.get("contest_sha256").and_then(Value::as_str),
            Some("c24e4b9bbed57f0908623d5f4fd52ddaeb97af662f5cac9f2964b609b2831c78")
        );
        // determinism: the receipt text is canonical and stable
        let line = r.canonical();
        assert_eq!(Value::parse(&line).unwrap().canonical(), line);
        let _ = build_chain(&[]);
    }
}
