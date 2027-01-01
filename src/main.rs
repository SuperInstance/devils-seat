//! devils-seat CLI — `validate`, `resolve`, `backfill-estop`, `new`,
//! `append`. House shape: verbs, `RESULT key=value` grep lines, exit-code
//! laws documented in `lib.rs`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use devils_seat::contest::{self, signed_line, validate_text};
use devils_seat::json::Value;
use devils_seat::sha256::{file_sha256, sha256_hex};
use devils_seat::{EXIT_NO_RESOLUTION, EXIT_USAGE, GENESIS, LAW_NO_RESOLUTION, VERSION};

const USAGE: &str = "\
devils-seat — no claim ships without its strongest sealed attack (zero-dep)

USAGE:
    devils-seat validate <contest.jsonl>
    devils-seat resolve <contest.jsonl> [--out JOURNAL.jsonl]
    devils-seat backfill-estop [--out contest.jsonl]
    devils-seat new <claim-path> [--out contest.jsonl]
    devils-seat append <contest.jsonl> <measurement.json> [--ts N]
    devils-seat --version | --help

validate  schema + canonical bytes + hash chain + ordering + resolve laws.
resolve   refuses per the hard rules; on success prints one canonical
          devils-seat-receipt/v1 line (contest digest + chain head +
          resolution id) and, with --out, appends it to a journal.
new       scaffolds an empty contest: computes the claim digest, prints
          the pre-bound first-record template; --out creates the file.
append    signs one measurement file onto the contest chain, fail-closed
          (the re-chained file must validate before anything is written).
backfill-estop  emits the KAT #1 contest file (quilt-mhs PR #3 estop arc,
          all facts real: see src/estop.rs).

EXIT CODES: 0 clean/resolved / 1 schema violation (named) / 2 usage-IO /
10 chain tamper (first broken link) / 20 ordering violation (post-hoc
resolution) / 21 RESOLVE-REFUSED-NO-EXCLUSIONS / 22
RESOLVE-REFUSED-UNREVERIFIED / 23 RESOLVE-REFUSED-NO-RESOLUTION.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ERROR {msg}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

struct Args {
    pos: Vec<String>,
    vals: Vec<(String, String)>,
}

fn parse_args(args: &[String]) -> Args {
    let mut a = Args {
        pos: Vec::new(),
        vals: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let t = &args[i];
        if t.starts_with("--") && t.len() > 2 {
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                a.vals.push((t.clone(), args[i + 1].clone()));
                i += 2;
                continue;
            }
            a.pos.push(t.clone());
        } else {
            a.pos.push(t.clone());
        }
        i += 1;
    }
    a
}

impl Args {
    fn val(&self, k: &str) -> Option<&str> {
        self.vals
            .iter()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v.as_str())
    }
    fn pos(&self, n: usize) -> Option<&str> {
        self.pos.get(n).map(String::as_str)
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(USAGE.into());
    };
    match cmd {
        "--version" | "-V" => {
            println!("devils-seat {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        "--help" | "-h" => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        "validate" => validate_cmd(&args[1..]),
        "resolve" => resolve_cmd(&args[1..]),
        "backfill-estop" => backfill_cmd(&args[1..]),
        "new" => new_cmd(&args[1..]),
        "append" => append_cmd(&args[1..]),
        other => Err(format!("unknown command {other}\n{USAGE}")),
    }
}

/// Outcome of reading + validating a contest file.
enum Loaded {
    Ok(Vec<u8>, contest::Contest),
    Io(String),
    Refused(contest::Violation),
}

fn load_validate(path: &str) -> Loaded {
    let bytes = match std::fs::read(Path::new(path)) {
        Ok(b) => b,
        Err(e) => return Loaded::Io(format!("{path}: {e}")),
    };
    let text = match String::from_utf8(bytes.clone()) {
        Ok(t) => t,
        Err(_) => return Loaded::Io(format!("{path}: not valid UTF-8")),
    };
    match validate_text(&text) {
        Ok(c) => Loaded::Ok(bytes, c),
        Err(v) => Loaded::Refused(v),
    }
}

fn report_refusal(v: &contest::Violation) -> ExitCode {
    eprintln!("REFUSED {}", v.render());
    println!(
        "RESULT verdict=REFUSED exit={} law={} line={}",
        v.exit, v.law, v.line
    );
    ExitCode::from(v.exit)
}

fn validate_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = parse_args(args);
    let path = a.pos(0).ok_or("validate needs a contest file")?;
    match load_validate(path) {
        Loaded::Ok(_bytes, c) => {
            println!(
                "RESULT verdict=CLEAN contest={} records={} excluded={} head={}",
                path,
                c.records.len(),
                c.n_excluded,
                c.head_hash
            );
            Ok(ExitCode::SUCCESS)
        }
        Loaded::Io(msg) => Err(msg),
        Loaded::Refused(v) => Ok(report_refusal(&v)),
    }
}

fn resolve_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = parse_args(args);
    let path = a.pos(0).ok_or("resolve needs a contest file")?.to_string();
    let journal = a.val("--out").map(str::to_string);
    let (bytes, c) = match load_validate(&path) {
        Loaded::Ok(b, c) => (b, c),
        Loaded::Io(msg) => return Err(msg),
        Loaded::Refused(v) => return Ok(report_refusal(&v)),
    };
    if c.resolution.is_none() {
        let v = contest::Violation {
            exit: EXIT_NO_RESOLUTION,
            law: LAW_NO_RESOLUTION,
            line: c.records.len(),
            detail: "contest carries no resolution record — nothing to resolve; file one after the re-verify".into(),
        };
        return Ok(report_refusal(&v));
    }
    let receipt = devils_seat::receipt::build(&path, &bytes, &c, now_ns())
        .map_err(|e| format!("internal: {e}"))?;
    let line = receipt.canonical();
    println!("{line}");
    println!(
        "RESULT verdict=RESOLVED contest={} records={} contest_sha256={} head={}",
        path,
        c.records.len(),
        sha256_hex(&bytes),
        c.head_hash
    );
    if let Some(j) = journal {
        let jp = PathBuf::from(&j);
        if let Some(p) = jp.parent() {
            if !p.as_os_str().is_empty() {
                std::fs::create_dir_all(p).map_err(|e| format!("{j}: {e}"))?;
            }
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&jp)
            .map_err(|e| format!("{j}: {e}"))?;
        f.write_all(line.as_bytes())
            .map_err(|e| format!("{j}: {e}"))?;
        f.write_all(b"\n").map_err(|e| format!("{j}: {e}"))?;
        f.sync_all().map_err(|e| format!("{j}: {e}"))?;
        println!("RESULT journal={j} appended=1");
    }
    Ok(ExitCode::SUCCESS)
}

fn backfill_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = parse_args(args);
    let text = devils_seat::estop::build();
    match a.val("--out") {
        Some(out) => {
            std::fs::write(out, &text).map_err(|e| format!("{out}: {e}"))?;
            println!(
                "RESULT action=backfill-estop out={} records=11 contest_sha256={}",
                out,
                sha256_hex(text.as_bytes())
            );
        }
        None => print!("{text}"),
    }
    Ok(ExitCode::SUCCESS)
}

fn new_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = parse_args(args);
    let claim = a.pos(0).ok_or("new needs a claim path")?.to_string();
    let out = a.val("--out").map(str::to_string);
    let digest =
        file_sha256(Path::new(&claim)).map_err(|e| format!("claim doc unreadable: {e}"))?;
    println!("RESULT action=new claim_ref={claim} claim_digest={digest}");
    // The pre-bound template: a first attack record with the claim digest
    // already wired in. The scaffold is the empty contest file (--out);
    // this is the record that must be filed (via append) before anything.
    let template = Value::obj(vec![
        ("record_type", Value::s("attack")),
        ("id", Value::s("A1")),
        (
            "target",
            Value::obj(vec![
                ("claim_digest", Value::s(&digest)),
                ("claim_ref", Value::s(&claim)),
            ]),
        ),
        (
            "defect_class",
            Value::s("<WHAT KIND OF DEFECT — falsifies the claim how?>"),
        ),
        ("severity", Value::s("HIGH")),
        ("confirmed", Value::b(false)),
        ("finder", Value::s("<WHO FILED IT>")),
        (
            "repro",
            Value::obj(vec![
                (
                    "command",
                    Value::s("<EXECUTABLE CMD THAT PROVES THE DEFECT>"),
                ),
                ("expected_fail_signal", Value::s("<VERBATIM SIGNAL LINE>")),
                (
                    "witnessed",
                    Value::obj(vec![
                        ("seen", Value::b(false)),
                        ("date", Value::s("1970-01-01")),
                    ]),
                ),
            ]),
        ),
    ]);
    println!("TEMPLATE {}", template.canonical());
    let name = out.clone().unwrap_or_else(|| "contest.jsonl".into());
    println!(
        "TEMPLATE_NOTE write measurement JSON files, then: devils-seat append {name} <record.json>"
    );
    if let Some(o) = out {
        let p = Path::new(&o);
        if p.exists() {
            let meta = std::fs::metadata(p).map_err(|e| format!("{o}: {e}"))?;
            if meta.len() > 0 {
                return Err(format!("refusing to overwrite non-empty contest {o}"));
            }
        }
        std::fs::write(p, "").map_err(|e| format!("{o}: {e}"))?;
        println!("RESULT contest={o} records=0 state=open head={GENESIS}");
    }
    Ok(ExitCode::SUCCESS)
}

fn append_cmd(args: &[String]) -> Result<ExitCode, String> {
    let a = parse_args(args);
    let path = a.pos(0).ok_or("append needs a contest file")?.to_string();
    let mpath = a
        .pos(1)
        .ok_or("append needs a measurement file")?
        .to_string();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    // fail-closed: only append onto a chain that already validates
    let c = match validate_text(&text) {
        Ok(c) => c,
        Err(v) => return Ok(report_refusal(&v)),
    };
    let mtext = std::fs::read_to_string(&mpath).map_err(|e| format!("{mpath}: {e}"))?;
    let m = Value::parse(mtext.trim()).map_err(|e| format!("{mpath}: {e}"))?;
    let ts = match a.val("--ts") {
        Some(t) => t
            .parse::<i64>()
            .map_err(|_| format!("--ts must be an integer (unix ns), got '{t}'"))?,
        None => now_ns(),
    };
    let prev = c.head_hash.clone();
    let seq = c.records.len() as u64;
    let (line, sha) = signed_line(seq, ts, &prev, m);
    let mut next = text.clone();
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(&line);
    next.push('\n');
    // write ONLY if the re-chained file passes every law
    if let Err(v) = validate_text(&next) {
        return Ok(report_refusal(&v));
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("{path}: {e}"))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("{path}: {e}"))?;
    f.write_all(b"\n").map_err(|e| format!("{path}: {e}"))?;
    f.sync_all().map_err(|e| format!("{path}: {e}"))?;
    println!(
        "RESULT action=append contest={path} seq={seq} sha256={sha} records={}",
        c.records.len() + 1
    );
    Ok(ExitCode::SUCCESS)
}
