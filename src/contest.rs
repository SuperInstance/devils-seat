//! Contest files: hash-chained counter-records + the fail-closed laws.
//!
//! Envelope (one canonical JSON object per line):
//!
//! ```text
//! {seq, ts, measurement, prev_hash, sha256}
//! ```
//!
//! * `seq` — 0-based position, must equal the line index;
//! * `ts` — unix-nanoseconds INTEGER (house rule: no floats in chain
//!   payloads; for backfilled records it is the witness timestamp of the
//!   receipt that attests the event, not an invented clock);
//! * `measurement` — the counter-record itself (see `record_type` below);
//! * `prev_hash` — the PREVIOUS record's `sha256`; the first record carries
//!   the literal string `DEVILS-SEAT-GENESIS`;
//! * `sha256` — `sha256(canonical_json({seq, ts, measurement, prev_hash}))`
//!   (the fleet-cell tape rule: identity over the four hashed fields, the
//!   `sha256` field itself excluded).
//!
//! Every line must be stored in canonical form (the validator re-serializes
//! and byte-compares), so a contest file is a byte-pinned document: two
//! tools, two machines, one digest.
//!
//! Measurement `record_type`s and their laws:
//!
//! * `attack` — `defect_class`, `severity` ∈ {HIGH, MEDIUM, LOW},
//!   `confirmed` (bool), `finder`, `repro{command,
//!   expected_fail_signal, witnessed{seen, date}}`. The repro is the
//!   sealing: a command plus the VERBATIM signal that proves the defect
//!   (or, in dead-repro polarity, proves its death at the fixed tip).
//! * `excluded_evidence` — `what`, `why_excluded`, optional
//!   `artifact_digest` (hex64). A contest that contains a resolution with
//!   ZERO excluded-evidence records cannot resolve (exit 21).
//! * `resolution` — `attacks` (ids of attack records, must appear STRICTLY
//!   EARLIER in the file — exit 20 otherwise), `fix_commits` (array of
//!   commit ids; MAY be empty: an absence-claim contest resolves by
//!   re-affirmation, with the reverify block carrying the law), optional
//!   `merge_commit`, optional `reverify{by, method, result, date}`.
//!   Resolution without a complete reverify AND ≥1 referenced attack that
//!   is `confirmed` at HIGH/MEDIUM refuses at exit 22.
//! * `dissent` — `seat`, `position`: the losing seat's payload, filed and
//!   chained, never deleted.
//!
//! Cross-record laws: all records in one file share ONE target
//! (`{claim_digest, claim_ref}` — the claim digest is the sha256 of the
//! claim document bytes); ids are unique; at most one resolution per
//! contest (a reopened claim opens a new contest file); attack references
//! in a resolution must resolve to real attack records (exit 1 on a
//! dangling id).

use crate::json::Value;
use crate::sha256::sha256_hex;
use crate::{
    EXIT_CHAIN, EXIT_NO_EXCLUSIONS, EXIT_ORDERING, EXIT_SCHEMA, EXIT_UNREVERIFIED, GENESIS,
    LAW_CHAIN, LAW_NO_EXCLUSIONS, LAW_ORDERING, LAW_SCHEMA, LAW_UNREVERIFIED,
};

/// One parsed contest line.
#[derive(Debug)]
pub struct Record {
    pub seq: u64,
    pub ts: i64,
    pub prev_hash: String,
    pub sha256: String,
    pub measurement: Value,
    pub line: usize,
}

/// A named law violation: exit code + machine-readable law + pinpoint.
#[derive(Debug)]
pub struct Violation {
    pub exit: u8,
    pub law: &'static str,
    pub line: usize,
    pub detail: String,
}

impl Violation {
    pub fn render(&self) -> String {
        format!(
            "law={} exit={} line={} detail={}",
            self.law, self.exit, self.line, self.detail
        )
    }
}

fn schema(line: usize, detail: impl Into<String>) -> Violation {
    Violation {
        exit: EXIT_SCHEMA,
        law: LAW_SCHEMA,
        line,
        detail: detail.into(),
    }
}

fn chain_err(line: usize, detail: impl Into<String>) -> Violation {
    Violation {
        exit: EXIT_CHAIN,
        law: LAW_CHAIN,
        line,
        detail: detail.into(),
    }
}

/// `sha256(canonical_json({seq, ts, measurement, prev_hash}))` — the
/// record's identity, the value stored in `sha256` and carried as the NEXT
/// record's `prev_hash`.
pub fn record_hash(seq: u64, ts: i64, prev_hash: &str, measurement: &Value) -> String {
    let core = Value::obj(vec![
        ("seq", Value::Int(seq as i64)),
        ("ts", Value::Int(ts)),
        ("measurement", measurement.clone()),
        ("prev_hash", Value::Str(prev_hash.to_string())),
    ]);
    sha256_hex(core.canonical().as_bytes())
}

/// Produce one complete signed contest line for `(seq, ts, prev, m)`.
/// Returns (canonical line WITHOUT newline, record sha256).
pub fn signed_line(seq: u64, ts: i64, prev_hash: &str, measurement: Value) -> (String, String) {
    let sha = record_hash(seq, ts, prev_hash, &measurement);
    let rec = Value::obj(vec![
        ("seq", Value::Int(seq as i64)),
        ("ts", Value::Int(ts)),
        ("measurement", measurement),
        ("prev_hash", Value::Str(prev_hash.to_string())),
        ("sha256", Value::Str(sha.clone())),
    ]);
    (rec.canonical(), sha)
}

/// Build a whole contest from `(ts, measurement)` items, chaining from
/// genesis. The canonical way to author contest files byte-deterministically.
pub fn build_chain(items: &[(i64, Value)]) -> String {
    let mut prev = GENESIS.to_string();
    let mut out = String::new();
    for (i, (ts, m)) in items.iter().enumerate() {
        let (line, sha) = signed_line(i as u64, *ts, &prev, m.clone());
        out.push_str(&line);
        out.push('\n');
        prev = sha;
    }
    out
}

/// `sha256(canonical_json({seq, ts, measurement, prev_hash, sha256}))` of
/// the last record — the contest head. Empty contest → GENESIS.
pub fn head_hash_of(text: &str) -> String {
    let mut prev = GENESIS.to_string();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(v) = Value::parse(line) {
            if let Some(h) = v.get("sha256").and_then(|x| x.as_str()) {
                prev = h.to_string();
            }
        }
    }
    prev
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RType {
    Attack,
    Excluded,
    Resolution,
    Dissent,
}

/// Typed view of an `attack` measurement.
#[derive(Debug)]
pub struct AttackView {
    pub id: String,
    pub line: usize,
    pub severity: String,
    pub confirmed: bool,
}

/// Typed view of a `resolution` measurement.
#[derive(Debug)]
pub struct ResolutionView {
    pub id: String,
    pub line: usize,
    pub attacks: Vec<String>,
    pub fix_commits: Vec<String>,
    pub reverify_present: bool,
    pub merge_commit: Option<String>,
}

/// What one record contributes to the cross-record law check.
#[derive(Debug)]
pub struct RecInfo {
    pub kind: RType,
    pub id: String,
    pub claim_digest: String,
    pub claim_ref: String,
    pub attack: Option<AttackView>,
    pub resolution: Option<ResolutionView>,
}

/// A fully validated contest.
#[derive(Debug)]
pub struct Contest {
    pub records: Vec<Record>,
    pub head_hash: String,
    pub n_excluded: usize,
    pub attacks: Vec<AttackView>,
    pub resolution: Option<ResolutionView>,
}

/// Parse + schema-validate one measurement object (shared by the file
/// validator and the `append` verb before it re-chains).
pub fn parse_measurement(m: &Value, line: usize) -> Result<RecInfo, Violation> {
    let rt = match m.get("record_type") {
        Some(Value::Str(s)) => s.as_str(),
        Some(_) => return Err(schema(line, "record_type must be a string")),
        None => return Err(schema(line, "missing record_type")),
    };
    let kind = match rt {
        "attack" => RType::Attack,
        "excluded_evidence" => RType::Excluded,
        "resolution" => RType::Resolution,
        "dissent" => RType::Dissent,
        other => return Err(schema(line, format!("unknown record_type '{other}'"))),
    };
    let id = req_str(m, "id", line)?;
    let target = m
        .get("target")
        .ok_or_else(|| schema(line, "missing target"))?;
    fields_exact(target, &["claim_digest", "claim_ref"], &[], line, "target")?;
    let claim_digest = req_hex64(target, "claim_digest", line)?;
    let claim_ref = req_str(target, "claim_ref", line)?;

    let mut attack = None;
    let mut resolution = None;

    match kind {
        RType::Attack => {
            fields_exact(
                m,
                &[
                    "record_type",
                    "id",
                    "target",
                    "defect_class",
                    "severity",
                    "confirmed",
                    "finder",
                    "repro",
                ],
                &[],
                line,
                "attack",
            )?;
            req_str(m, "defect_class", line)?;
            let sev = req_str(m, "severity", line)?;
            if !matches!(sev, "HIGH" | "MEDIUM" | "LOW") {
                return Err(schema(
                    line,
                    format!("severity must be HIGH|MEDIUM|LOW, got '{sev}'"),
                ));
            }
            let confirmed = req_bool(m, "confirmed", line)?;
            req_str(m, "finder", line)?;
            let repro = m
                .get("repro")
                .ok_or_else(|| schema(line, "attack missing repro"))?;
            fields_exact(
                repro,
                &["command", "expected_fail_signal", "witnessed"],
                &[],
                line,
                "repro",
            )?;
            req_str(repro, "command", line)?;
            req_str(repro, "expected_fail_signal", line)?;
            let wit = repro
                .get("witnessed")
                .ok_or_else(|| schema(line, "repro missing witnessed"))?;
            fields_exact(wit, &["seen", "date"], &[], line, "witnessed")?;
            req_bool(wit, "seen", line)?;
            let date = req_str(wit, "date", line)?;
            if !is_dateish(date) {
                return Err(schema(
                    line,
                    format!("witnessed.date '{date}' is not YYYY-MM-DD or RFC3339"),
                ));
            }
            attack = Some(AttackView {
                id: id.to_string(),
                line,
                severity: sev.to_string(),
                confirmed,
            });
        }
        RType::Excluded => {
            fields_exact(
                m,
                &["record_type", "id", "target", "what", "why_excluded"],
                &["artifact_digest"],
                line,
                "excluded_evidence",
            )?;
            req_str(m, "what", line)?;
            req_str(m, "why_excluded", line)?;
            if let Some(ad) = m.get("artifact_digest") {
                let s = ad
                    .as_str()
                    .ok_or_else(|| schema(line, "artifact_digest must be a string"))?;
                if !is_hex64(s) {
                    return Err(schema(line, "artifact_digest must be 64 lowercase hex"));
                }
            }
        }
        RType::Resolution => {
            fields_exact(
                m,
                &["record_type", "id", "target", "attacks", "fix_commits"],
                &["reverify", "merge_commit"],
                line,
                "resolution",
            )?;
            let attacks = req_str_arr(m, "attacks", line, false)?;
            let fix_commits = req_str_arr(m, "fix_commits", line, true)?;
            let reverify_present = match m.get("reverify") {
                None => false,
                Some(rv) => {
                    fields_exact(
                        rv,
                        &["by", "method", "result", "date"],
                        &[],
                        line,
                        "reverify",
                    )?;
                    req_str(rv, "by", line)?;
                    req_str(rv, "method", line)?;
                    req_str(rv, "result", line)?;
                    let date = req_str(rv, "date", line)?;
                    if !is_dateish(date) {
                        return Err(schema(
                            line,
                            format!("reverify.date '{date}' is not YYYY-MM-DD or RFC3339"),
                        ));
                    }
                    true
                }
            };
            let merge_commit = match m.get("merge_commit") {
                None => None,
                Some(_) => Some(req_str(m, "merge_commit", line)?.to_string()),
            };
            resolution = Some(ResolutionView {
                id: id.to_string(),
                line,
                attacks,
                fix_commits,
                reverify_present,
                merge_commit,
            });
        }
        RType::Dissent => {
            fields_exact(
                m,
                &["record_type", "id", "target", "seat", "position"],
                &[],
                line,
                "dissent",
            )?;
            req_str(m, "seat", line)?;
            req_str(m, "position", line)?;
        }
    }

    Ok(RecInfo {
        kind,
        id: id.to_string(),
        claim_digest,
        claim_ref: claim_ref.to_string(),
        attack,
        resolution,
    })
}

/// Full contest validation: schema → canonical bytes → chain → cross-record
/// → ordering law → resolve laws (21/22 only when a resolution exists).
pub fn validate_text(text: &str) -> Result<Contest, Violation> {
    let mut records: Vec<Record> = Vec::new();
    let mut infos: Vec<RecInfo> = Vec::new();
    let mut lineno = 0usize;
    for raw in text.lines() {
        lineno += 1;
        if raw.trim().is_empty() {
            continue;
        }
        let v = Value::parse(raw).map_err(|e| schema(lineno, format!("bad JSON: {e}")))?;
        let ok = matches!(&v, Value::Obj(p) if p.len() == 5
            && ["measurement", "prev_hash", "seq", "sha256", "ts"]
                .iter()
                .all(|k| p.iter().any(|(kk, _)| kk == k)));
        if !ok {
            return Err(schema(
                lineno,
                "envelope must carry exactly seq, ts, measurement, prev_hash, sha256",
            ));
        }
        if v.canonical() != raw {
            return Err(schema(
                lineno,
                "line is not canonical JSON (sorted keys, compact separators, integers only)",
            ));
        }
        let seq = v
            .get("seq")
            .and_then(Value::as_i64)
            .ok_or_else(|| schema(lineno, "seq must be an integer"))?;
        let ts = v
            .get("ts")
            .and_then(Value::as_i64)
            .ok_or_else(|| schema(lineno, "ts must be an integer (unix nanoseconds)"))?;
        let prev_hash = v
            .get("prev_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| schema(lineno, "prev_hash must be a string"))?
            .to_string();
        let sha = v
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| schema(lineno, "sha256 must be a string"))?
            .to_string();
        let m = v
            .get("measurement")
            .ok_or_else(|| schema(lineno, "missing measurement"))?
            .clone();
        let info = parse_measurement(&m, lineno)?;
        records.push(Record {
            seq: seq as u64,
            ts,
            prev_hash,
            sha256: sha,
            measurement: m,
            line: lineno,
        });
        infos.push(info);
    }

    // --- chain walk: first broken link names the line, exits 10 ---
    let mut expect_prev = GENESIS.to_string();
    for (i, r) in records.iter().enumerate() {
        if r.seq != i as u64 {
            return Err(chain_err(
                r.line,
                format!("seq out of order: expected {} got {}", i, r.seq),
            ));
        }
        if r.prev_hash != expect_prev {
            return Err(chain_err(
                r.line,
                format!(
                    "prev_hash link broken: expected {expect_prev} got {}",
                    r.prev_hash
                ),
            ));
        }
        let want = record_hash(r.seq, r.ts, &r.prev_hash, &r.measurement);
        if want != r.sha256 {
            return Err(chain_err(
                r.line,
                format!(
                    "record hash mismatch: recomputed {want} stored {}",
                    r.sha256
                ),
            ));
        }
        expect_prev = r.sha256.clone();
    }

    // --- cross-record laws ---
    let mut n_excluded = 0usize;
    let mut attacks: Vec<AttackView> = Vec::new();
    let mut resolution: Option<ResolutionView> = None;
    let mut seen_ids: Vec<String> = Vec::new();
    for (info, r) in infos.iter().zip(records.iter()) {
        if seen_ids.contains(&info.id) {
            return Err(schema(r.line, format!("duplicate record id '{}'", info.id)));
        }
        seen_ids.push(info.id.clone());
        if let Some(first) = infos.first() {
            if info.claim_digest != first.claim_digest || info.claim_ref != first.claim_ref {
                return Err(schema(
                    r.line,
                    "target drifts from the contest claim (all records bind one claim digest/ref)",
                ));
            }
        }
        match info.kind {
            RType::Excluded => n_excluded += 1,
            RType::Attack => {
                if let Some(a) = &info.attack {
                    attacks.push(AttackView {
                        id: a.id.clone(),
                        line: a.line,
                        severity: a.severity.clone(),
                        confirmed: a.confirmed,
                    });
                }
            }
            RType::Resolution => {
                if resolution.is_some() {
                    return Err(schema(r.line, "second resolution record in one contest"));
                }
                if let Some(rv) = &info.resolution {
                    resolution = Some(ResolutionView {
                        id: rv.id.clone(),
                        line: r.line,
                        attacks: rv.attacks.clone(),
                        fix_commits: rv.fix_commits.clone(),
                        reverify_present: rv.reverify_present,
                        merge_commit: rv.merge_commit.clone(),
                    });
                }
            }
            RType::Dissent => {}
        }
    }

    let head_hash = records
        .last()
        .map(|r| r.sha256.clone())
        .unwrap_or_else(|| GENESIS.to_string());

    if let Some(res) = &resolution {
        // --- ordering law (exit 20): referenced attacks must appear BEFORE
        // the resolution in the file ---
        for aid in &res.attacks {
            let atk = attacks.iter().find(|a| a.id == *aid);
            match atk {
                None => {
                    return Err(schema(
                        res.line,
                        format!("resolution references unknown attack id '{aid}'"),
                    ))
                }
                Some(a) if a.line >= res.line => {
                    return Err(Violation {
                        exit: EXIT_ORDERING,
                        law: LAW_ORDERING,
                        line: res.line,
                        detail: format!(
                            "resolution line {} references attack '{aid}' filed LATER at line {} (post-hoc contest — verdict-bind P2-VOID-POST-HOC law, applied to counter-records)",
                            res.line, a.line
                        ),
                    })
                }
                Some(_) => {}
            }
        }
        // --- hard rule: a contest cannot resolve without exclusions (21) ---
        if n_excluded == 0 {
            return Err(Violation {
                exit: EXIT_NO_EXCLUSIONS,
                law: LAW_NO_EXCLUSIONS,
                line: res.line,
                detail: "contest has a resolution but ZERO excluded_evidence records: an unsearched absence is not safety (flash's hard rule)".into(),
            });
        }
        // --- hard rule: resolve requires confirmed attack + reverify (22) ---
        let blocking = res.attacks.iter().any(|aid| {
            attacks.iter().any(|a| {
                &a.id == aid && a.confirmed && matches!(a.severity.as_str(), "HIGH" | "MEDIUM")
            })
        });
        if !res.reverify_present || !blocking {
            let why = if !res.reverify_present && !blocking {
                "no reverify block AND no referenced confirmed HIGH/MEDIUM attack"
            } else if !res.reverify_present {
                "resolution carries no reverify block (the celebrated fix was never re-knocked)"
            } else {
                "no referenced attack is confirmed at HIGH/MEDIUM severity"
            };
            return Err(Violation {
                exit: EXIT_UNREVERIFIED,
                law: LAW_UNREVERIFIED,
                line: res.line,
                detail: format!("resolve refused: {why}"),
            });
        }
    }

    Ok(Contest {
        records,
        head_hash,
        n_excluded,
        attacks,
        resolution,
    })
}

// ---------- schema helpers ----------

fn fields_exact(
    m: &Value,
    req: &[&str],
    opt: &[&str],
    line: usize,
    ctx: &str,
) -> Result<(), Violation> {
    let keys = match m.keys() {
        Some(k) => k,
        None => return Err(schema(line, format!("{ctx} must be an object"))),
    };
    let missing: Vec<&str> = req.iter().copied().filter(|k| m.get(k).is_none()).collect();
    if !missing.is_empty() {
        return Err(schema(
            line,
            format!("{ctx}: missing required field(s) {}", missing.join(",")),
        ));
    }
    let unknown: Vec<&str> = keys
        .into_iter()
        .filter(|k| !req.contains(k) && !opt.contains(k))
        .collect();
    if !unknown.is_empty() {
        return Err(schema(
            line,
            format!("{ctx}: unknown field(s) {}", unknown.join(",")),
        ));
    }
    Ok(())
}

fn req_str<'v>(m: &'v Value, k: &str, line: usize) -> Result<&'v str, Violation> {
    match m.get(k) {
        Some(Value::Str(s)) if !s.is_empty() => Ok(s.as_str()),
        Some(Value::Str(_)) => Err(schema(line, format!("{k} must be a non-empty string"))),
        Some(_) => Err(schema(line, format!("{k} must be a string"))),
        None => Err(schema(line, format!("missing {k}"))),
    }
}

fn req_bool(m: &Value, k: &str, line: usize) -> Result<bool, Violation> {
    match m.get(k) {
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(schema(line, format!("{k} must be a boolean"))),
        None => Err(schema(line, format!("missing {k}"))),
    }
}

fn req_hex64(m: &Value, k: &str, line: usize) -> Result<String, Violation> {
    let s = req_str(m, k, line)?;
    if is_hex64(s) {
        Ok(s.to_string())
    } else {
        Err(schema(
            line,
            format!("{k} must be 64 lowercase hex (sha256)"),
        ))
    }
}

fn req_str_arr(
    m: &Value,
    k: &str,
    line: usize,
    allow_empty: bool,
) -> Result<Vec<String>, Violation> {
    let a = match m.get(k) {
        Some(Value::Arr(a)) => a,
        Some(_) => return Err(schema(line, format!("{k} must be an array"))),
        None => return Err(schema(line, format!("missing {k}"))),
    };
    if a.is_empty() && !allow_empty {
        return Err(schema(line, format!("{k} must not be empty")));
    }
    let mut out = Vec::with_capacity(a.len());
    for v in a {
        match v {
            Value::Str(s) if !s.is_empty() => {
                if out.iter().any(|x| x == s) {
                    return Err(schema(line, format!("{k}: duplicate entry '{s}'")));
                }
                out.push(s.clone());
            }
            _ => {
                return Err(schema(
                    line,
                    format!("{k} entries must be non-empty strings"),
                ))
            }
        }
    }
    Ok(out)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `YYYY-MM-DD` or full RFC3339 (`T` uppercase, zone required for the
/// datetime form: `Z` or `±hh:mm`, optional fractional seconds).
fn is_dateish(s: &str) -> bool {
    let b = s.as_bytes();
    let dig = |i: usize, n: usize| -> bool {
        i + n <= b.len() && b[i..i + n].iter().all(u8::is_ascii_digit)
    };
    let num = |i: usize, n: usize| -> Option<u32> {
        if dig(i, n) {
            s[i..i + n].parse().ok()
        } else {
            None
        }
    };
    if b.len() < 10 || !dig(0, 4) || b[4] != b'-' || !dig(5, 2) || b[7] != b'-' || !dig(8, 2) {
        return false;
    }
    if num(0, 4) == Some(0)
        || !(1..=12).contains(&num(5, 2).unwrap_or(0))
        || !(1..=31).contains(&num(8, 2).unwrap_or(0))
    {
        return false;
    }
    if b.len() == 10 {
        return true;
    }
    if b[10] != b'T'
        || b.len() < 19
        || !dig(11, 2)
        || b[13] != b':'
        || !dig(14, 2)
        || b[16] != b':'
        || !dig(17, 2)
    {
        return false;
    }
    if num(11, 2).unwrap_or(99) >= 24
        || num(14, 2).unwrap_or(99) >= 60
        || num(17, 2).unwrap_or(99) > 60
    {
        return false;
    }
    let mut i = 19usize;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if i == b.len() {
        return false; // datetime form requires a zone
    }
    if b[i] == b'Z' && i + 1 == b.len() {
        return true;
    }
    (b[i] == b'+' || b[i] == b'-')
        && b.len() == i + 6
        && b[i + 3] == b':'
        && dig(i + 1, 2)
        && dig(i + 4, 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attack(id: &str, sev: &str, confirmed: bool, ts: i64) -> (i64, Value) {
        (
            ts,
            Value::obj(vec![
                ("record_type", Value::s("attack")),
                ("id", Value::s(id)),
                (
                    "target",
                    Value::obj(vec![
                        ("claim_digest", Value::s(&"ab".repeat(32))),
                        ("claim_ref", Value::s("claims/x.md")),
                    ]),
                ),
                ("defect_class", Value::s("test-class")),
                ("severity", Value::s(sev)),
                ("confirmed", Value::b(confirmed)),
                ("finder", Value::s("unit")),
                (
                    "repro",
                    Value::obj(vec![
                        ("command", Value::s("true")),
                        ("expected_fail_signal", Value::s("boom")),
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
        )
    }

    fn excluded(id: &str, ts: i64) -> (i64, Value) {
        (
            ts,
            Value::obj(vec![
                ("record_type", Value::s("excluded_evidence")),
                ("id", Value::s(id)),
                (
                    "target",
                    Value::obj(vec![
                        ("claim_digest", Value::s(&"ab".repeat(32))),
                        ("claim_ref", Value::s("claims/x.md")),
                    ]),
                ),
                ("what", Value::s("the GPU leg")),
                ("why_excluded", Value::s("could-not-look: no GPU attached")),
            ]),
        )
    }

    fn resolution(ts: i64, attacks: Vec<&str>, reverify: bool) -> (i64, Value) {
        let mut pairs = vec![
            ("record_type", Value::s("resolution")),
            ("id", Value::s("R1")),
            (
                "target",
                Value::obj(vec![
                    ("claim_digest", Value::s(&"ab".repeat(32))),
                    ("claim_ref", Value::s("claims/x.md")),
                ]),
            ),
            (
                "attacks",
                Value::Arr(attacks.iter().map(|a| Value::s(a)).collect()),
            ),
            ("fix_commits", Value::Arr(vec![Value::s("deadbeef")])),
        ];
        if reverify {
            pairs.push((
                "reverify",
                Value::obj(vec![
                    ("by", Value::s("lane")),
                    ("method", Value::s("re-run repros")),
                    ("result", Value::s("PASS")),
                    ("date", Value::s("2026-12-31")),
                ]),
            ));
        }
        (
            ts,
            Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()),
        )
    }

    #[test]
    fn minimal_clean_contest() {
        let items = vec![
            attack("A1", "HIGH", true, 1),
            excluded("E1", 2),
            resolution(3, vec!["A1"], true),
        ];
        let c = validate_text(&build_chain(&items)).unwrap();
        assert_eq!(c.records.len(), 3);
        assert_eq!(c.n_excluded, 1);
        assert!(c.resolution.is_some());
        assert_eq!(c.head_hash, head_hash_of(&build_chain(&items)));
    }

    #[test]
    fn no_exclusions_refuses_21() {
        let items = vec![
            attack("A1", "HIGH", true, 1),
            resolution(2, vec!["A1"], true),
        ];
        let v = validate_text(&build_chain(&items)).unwrap_err();
        assert_eq!(v.exit, EXIT_NO_EXCLUSIONS);
        assert_eq!(v.law, LAW_NO_EXCLUSIONS);
    }

    #[test]
    fn missing_reverify_or_confirmed_refuses_22() {
        let items = vec![
            attack("A1", "HIGH", true, 1),
            excluded("E1", 2),
            resolution(3, vec!["A1"], false),
        ];
        let v = validate_text(&build_chain(&items)).unwrap_err();
        assert_eq!(v.exit, EXIT_UNREVERIFIED, "{}", v.render());
        let items = vec![
            attack("A1", "HIGH", false, 1),
            excluded("E1", 2),
            resolution(3, vec!["A1"], true),
        ];
        let v = validate_text(&build_chain(&items)).unwrap_err();
        assert_eq!(
            v.exit,
            EXIT_UNREVERIFIED,
            "unconfirmed attack: {}",
            v.render()
        );
        let items = vec![
            attack("A1", "LOW", true, 1),
            excluded("E1", 2),
            resolution(3, vec!["A1"], true),
        ];
        let v = validate_text(&build_chain(&items)).unwrap_err();
        assert_eq!(v.exit, EXIT_UNREVERIFIED, "LOW-only: {}", v.render());
    }

    #[test]
    fn post_hoc_resolution_refuses_20() {
        let items = vec![
            excluded("E1", 1),
            resolution(2, vec!["A1"], true),
            attack("A1", "HIGH", true, 3),
        ];
        let v = validate_text(&build_chain(&items)).unwrap_err();
        assert_eq!(v.exit, EXIT_ORDERING, "{}", v.render());
        assert_eq!(v.law, LAW_ORDERING);
    }

    #[test]
    fn tamper_names_first_broken_line() {
        let items = vec![
            attack("A1", "HIGH", true, 1),
            excluded("E1", 2),
            resolution(3, vec!["A1"], true),
        ];
        let text = build_chain(&items);
        let tampered = text.replace("test-class", "test-clasz");
        assert!(tampered != text);
        let v = validate_text(&tampered).unwrap_err();
        assert_eq!(v.exit, EXIT_CHAIN, "{}", v.render());
        assert_eq!(v.line, 1, "first record is the first broken link");
    }

    #[test]
    fn link_break_names_line_two() {
        // Attacker re-signs record 2 against a WRONG prev (self-hash valid,
        // the LINK fails) — the classic splice.
        let a = attack("A1", "HIGH", true, 1);
        let (line1, h1) = signed_line(0, a.0, GENESIS, a.1.clone());
        let e = excluded("E1", 2);
        let bogus = "f".repeat(64);
        let (line2, _) = signed_line(1, e.0, &bogus, e.1.clone());
        let text = format!("{line1}\n{line2}\n");
        let _ = h1;
        let v = validate_text(&text).unwrap_err();
        assert_eq!(v.exit, EXIT_CHAIN);
        assert_eq!(v.line, 2, "link break is pinned at line 2: {}", v.render());
        assert!(v.detail.contains("prev_hash link broken"));
    }

    #[test]
    fn schema_holes_refuse_1() {
        // missing required field on an attack
        let (ts, mut m) = attack("A1", "HIGH", true, 1);
        if let Value::Obj(p) = &mut m {
            p.retain(|(k, _)| k != "finder");
        }
        let v = validate_text(&build_chain(&[(ts, m)])).unwrap_err();
        assert_eq!(v.exit, EXIT_SCHEMA, "missing finder: {}", v.render());
        // unknown record_type
        let (_, mut m) = attack("A1", "HIGH", true, 1);
        if let Value::Obj(p) = &mut m {
            for (k, v) in p.iter_mut() {
                if k == "record_type" {
                    *v = Value::s("rebuttal");
                }
            }
        }
        let v = validate_text(&build_chain(&[(1, m)])).unwrap_err();
        assert_eq!(v.exit, EXIT_SCHEMA);
        // unknown extra field
        let (_, mut m) = excluded("E1", 1);
        if let Value::Obj(p) = &mut m {
            p.push(("vibes".into(), Value::s("clean")));
        }
        let v = validate_text(&build_chain(&[(1, m)])).unwrap_err();
        assert_eq!(v.exit, EXIT_SCHEMA, "extra field: {}", v.render());
    }

    #[test]
    fn empty_contest_is_open_and_valid() {
        let c = validate_text("").unwrap();
        assert_eq!(c.records.len(), 0);
        assert_eq!(c.head_hash, GENESIS);
    }

    #[test]
    fn dateish_accepts_house_forms() {
        assert!(is_dateish("2026-12-31"));
        assert!(is_dateish("2026-12-31T23:18:56Z"));
        assert!(is_dateish("2026-12-31T23:18:56.123456789Z"));
        assert!(is_dateish("2026-12-31T14:18:56-09:00"));
        assert!(!is_dateish("2026-13-01"), "month");
        assert!(!is_dateish("2026-00-01"), "month 0");
        assert!(!is_dateish("2026-12-32"), "day");
        assert!(!is_dateish("26-12-31"), "short year");
        assert!(!is_dateish("2026-12-31T24:00:00Z"), "hour");
        assert!(!is_dateish("2026-12-31T23:60:00Z"), "minute");
        assert!(!is_dateish("2026-12-31T23:18:56"), "zone required");
        assert!(!is_dateish("yesterday"));
        assert!(!is_dateish("2026-12-31 "));
    }
}
