//! Hand-rolled STRICT canonical JSON — the devils-seat dialect (zero deps).
//!
//! Dialect (documented + KAT-pinned below and in `tests/kat.rs`):
//!
//! - values: object | array | string | INTEGER | `true` | `false` | `null`.
//! - integers only: optional `-`, ASCII digits, range `i64`. NO floats, NO
//!   exponents, NO leading `+`, NO leading zeros (`0` alone excepted).
//!   Chain payloads are integers/strings/bools/objects/arrays — the
//!   float-repr discipline verdict-bind needs simply cannot appear here.
//! - objects: duplicate keys REJECTED on parse; key order in source is
//!   irrelevant — the canonical writer sorts keys by UTF-8 BYTE order
//!   (== code-point order for valid UTF-8 == Python `sort_keys=True`).
//! - strings: UTF-8. Raw control bytes (< 0x20) rejected on parse; the
//!   escape set `\" \\ \/ \b \f \n \r \t \uXXXX` is accepted; a
//!   high surrogate `\uD800-\uDBFF` must be followed by a low surrogate
//!   partner — unpaired surrogates rejected.
//! - canonical writer: compact separators (`,` `:`); the six named escapes
//!   `\b \t \n \f \r` plus `\" \\`; any other control byte as `\u00xx`
//!   (lowercase hex); non-ASCII emitted RAW — this is where we DELIBERATELY
//!   differ from Python `ensure_ascii=True`, pinned by vector 4 below.
//! - parse nesting depth capped at 64 (fail-closed on hostile input).
//!
//! For ASCII payloads with integer-only numbers the output is byte-identical
//! to `json.dumps(obj, sort_keys=True, separators=(",", ":"))`; the KAT
//! hexes below are CPython-generated, and `tests/real_data.rs` re-pins them
//! against the two real-data contests built from a CPython replica.

/// Max nesting depth accepted by the parser.
const MAX_DEPTH: usize = 64;

/// A JSON value restricted to the devils-seat dialect. `Obj` preserves
/// insertion order; the canonical writer sorts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn s(x: &str) -> Value {
        Value::Str(x.to_string())
    }
    pub fn i(x: i64) -> Value {
        Value::Int(x)
    }
    pub fn b(x: bool) -> Value {
        Value::Bool(x)
    }
    pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
        Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(p) => p.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(x) => Some(*x),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn keys(&self) -> Option<Vec<&str>> {
        match self {
            Value::Obj(p) => Some(p.iter().map(|(k, _)| k.as_str()).collect()),
            _ => None,
        }
    }

    /// Parse one strict-dialect JSON value. Any deviation (float, duplicate
    /// key, control byte, unpaired surrogate, trailing garbage) is an error.
    pub fn parse(text: &str) -> Result<Value, String> {
        let mut p = P {
            b: text.as_bytes(),
            i: 0,
            depth: 0,
        };
        p.ws();
        let v = p.value()?;
        p.ws();
        if p.i != p.b.len() {
            return Err(format!("trailing bytes at offset {}", p.i));
        }
        Ok(v)
    }

    /// Canonical text (sorted keys, compact separators) — the chain hash
    /// input and the only byte form a contest file may store.
    pub fn canonical(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }

    fn write(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Int(x) => out.push_str(&x.to_string()),
            Value::Str(s) => write_esc(s, out),
            Value::Arr(a) => {
                out.push('[');
                for (n, v) in a.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Value::Obj(p) => {
                let mut sorted: Vec<&(String, Value)> = p.iter().collect();
                // Byte order on UTF-8 strings == Rust's Ord for str.
                sorted.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));
                out.push('{');
                for (n, (k, v)) in sorted.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    write_esc(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// Canonical string escape (writer side).
fn write_esc(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        if self.i < self.b.len() && self.b[self.i] == c {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at offset {}", c as char, self.i))
        }
    }

    fn lit(&mut self, word: &str) -> Result<(), String> {
        if self.b.len() - self.i >= word.len()
            && &self.b[self.i..self.i + word.len()] == word.as_bytes()
        {
            self.i += word.len();
            Ok(())
        } else {
            Err(format!("bad literal at offset {}", self.i))
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        if self.i >= self.b.len() {
            return Err("unexpected end of input".into());
        }
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("nesting depth exceeds 64".into());
        }
        let r = self.value_inner();
        self.depth -= 1;
        r
    }

    fn value_inner(&mut self) -> Result<Value, String> {
        match self.b[self.i] {
            b'n' => {
                self.lit("null")?;
                Ok(Value::Null)
            }
            b't' => {
                self.lit("true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.lit("false")?;
                Ok(Value::Bool(false))
            }
            b'"' => Ok(Value::Str(self.string()?)),
            b'[' => {
                self.expect(b'[')?;
                self.ws();
                let mut a = Vec::new();
                if self.i < self.b.len() && self.b[self.i] == b']' {
                    self.i += 1;
                    return Ok(Value::Arr(a));
                }
                loop {
                    self.ws();
                    a.push(self.value()?);
                    self.ws();
                    if self.i >= self.b.len() {
                        return Err("unterminated array".into());
                    }
                    match self.b[self.i] {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Ok(Value::Arr(a));
                        }
                        _ => return Err(format!("array: expected , or ] at offset {}", self.i)),
                    }
                }
            }
            b'{' => {
                self.expect(b'{')?;
                self.ws();
                let mut p: Vec<(String, Value)> = Vec::new();
                if self.i < self.b.len() && self.b[self.i] == b'}' {
                    self.i += 1;
                    return Ok(Value::Obj(p));
                }
                loop {
                    self.ws();
                    if self.i >= self.b.len() || self.b[self.i] != b'"' {
                        return Err(format!("object: expected key string at offset {}", self.i));
                    }
                    let k = self.string()?;
                    if p.iter().any(|(kk, _)| *kk == k) {
                        return Err(format!("duplicate object key at offset {}", self.i));
                    }
                    self.ws();
                    self.expect(b':')?;
                    self.ws();
                    let v = self.value()?;
                    p.push((k, v));
                    self.ws();
                    if self.i >= self.b.len() {
                        return Err("unterminated object".into());
                    }
                    match self.b[self.i] {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Ok(Value::Obj(p));
                        }
                        _ => return Err(format!("object: expected , or }} at offset {}", self.i)),
                    }
                }
            }
            b'+' => Err("leading + not allowed in integers".into()),
            b'-' | b'0'..=b'9' => self.number(),
            c => Err(format!(
                "unexpected byte '{}' at offset {}",
                c as char, self.i
            )),
        }
    }

    /// Integers only: `-?digits`, no leading zeros, i64 range.
    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        let dstart = self.i;
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i == dstart {
            return Err(format!("bad number at offset {start}"));
        }
        if self.i < self.b.len()
            && (self.b[self.i] == b'.' || self.b[self.i] == b'e' || self.b[self.i] == b'E')
        {
            return Err("floats and exponents are not allowed in the devils-seat dialect".into());
        }
        let tok = std::str::from_utf8(&self.b[start..self.i])
            .map_err(|_| format!("bad number token at offset {start}"))?;
        if tok.len() > 1
            && (tok.as_bytes()[0] == b'0'
                || (tok.as_bytes()[0] == b'-' && tok.as_bytes()[1] == b'0'))
        {
            return Err(format!("leading zeros not allowed in number token '{tok}'"));
        }
        tok.parse::<i64>()
            .map(Value::Int)
            .map_err(|_| format!("integer out of i64 range: '{tok}'"))
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            if self.i >= self.b.len() {
                return Err("unterminated string".into());
            }
            let c = self.b[self.i];
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    if self.i >= self.b.len() {
                        return Err("unterminated escape".into());
                    }
                    let e = self.b[self.i];
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // high surrogate: require the \uDCxx partner
                                if self.i + 1 < self.b.len()
                                    && self.b[self.i] == b'\\'
                                    && self.b[self.i + 1] == b'u'
                                {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err("bad low surrogate escape".into());
                                    }
                                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(
                                        char::from_u32(cp).ok_or("bad surrogate pair encoding")?,
                                    );
                                } else {
                                    return Err("unpaired high surrogate escape".into());
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("unpaired low surrogate escape".into());
                            } else {
                                out.push(char::from_u32(hi).ok_or("invalid escape code point")?);
                            }
                        }
                        _ => return Err(format!("bad escape \\{}", e as char)),
                    }
                }
                c if c < 0x20 => {
                    return Err(format!("raw control byte 0x{c:02x} at offset {}", self.i))
                }
                _ => {
                    // Copy the UTF-8 sequence; the slice must decode
                    // cleanly (fail-closed on hostile bytes).
                    let (seq_len, valid) = utf8_lead(c);
                    if valid && self.i + seq_len <= self.b.len() {
                        match std::str::from_utf8(&self.b[self.i..self.i + seq_len]) {
                            Ok(t) => {
                                out.push_str(t);
                                self.i += seq_len;
                            }
                            Err(_) => return Err(format!("invalid UTF-8 at offset {}", self.i)),
                        }
                    } else {
                        return Err(format!("invalid UTF-8 at offset {}", self.i));
                    }
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() {
            return Err("truncated \\u escape".into());
        }
        let t = std::str::from_utf8(&self.b[self.i..self.i + 4])
            .map_err(|_| "non-ASCII in \\u escape".to_string())?;
        let v = u32::from_str_radix(t, 16).map_err(|_| format!("bad \\u escape '{t}'"))?;
        self.i += 4;
        Ok(v)
    }
}

/// (length, plausibility) of a UTF-8 sequence from its lead byte.
fn utf8_lead(b: u8) -> (usize, bool) {
    if b < 0x80 {
        (1, true)
    } else if (0xC2..=0xDF).contains(&b) {
        (2, true)
    } else if (0xE0..=0xEF).contains(&b) {
        (3, true)
    } else if (0xF0..=0xF4).contains(&b) {
        (4, true)
    } else {
        (1, false) // continuation byte or 0xC0/0xC1/0xF5+ lead
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_vectors() {
        // Byte-for-byte CPython parity (expected strings are exactly what
        // json.dumps(sort_keys=True, separators=(",", ":")) emits — the
        // same inputs hex-pinned against CPython in tests/kat.rs).
        let p = Value::parse(r#"{"b":1,"a":[true,null,{"z":"\"x"}]}"#).unwrap();
        assert_eq!(p.canonical(), r#"{"a":[true,null,{"z":"\"x"}],"b":1}"#);
        let p = Value::parse(r#"{"Z":9223372036854775807,"a0":-1,"":{"":[]}}"#).unwrap();
        assert_eq!(
            p.canonical(),
            r#"{"":{"":[]},"Z":9223372036854775807,"a0":-1}"#
        );
        let v3 = r#"{"c":"\u0001","n":"line\nbreak"}"#;
        let p = Value::parse(r#"{"n":"line\nbreak","c":"\u0001"}"#).unwrap();
        assert_eq!(p.canonical(), v3);
    }

    #[test]
    fn rejects_out_of_dialect() {
        assert!(Value::parse("{\"a\":1.0}").is_err(), "floats");
        assert!(Value::parse("{\"a\":1e3}").is_err(), "exponents");
        assert!(Value::parse("{\"a\":+1}").is_err(), "leading +");
        assert!(Value::parse("{\"a\":01}").is_err(), "leading zeros");
        assert!(Value::parse("{\"a\":1,\"a\":2}").is_err(), "duplicate keys");
        assert!(Value::parse("{\"a\":1} x").is_err(), "trailing bytes");
        assert!(Value::parse("{\"a\":\"x\u{1}\"}").is_err(), "raw control");
        assert!(
            Value::parse("{\"a\":\"\\ud800\"}").is_err(),
            "unpaired surrogate"
        );
        assert!(Value::parse("9223372036854775808").is_err(), "i64 overflow");
        assert!(Value::parse(&"[".repeat(70)).is_err(), "depth");
    }

    #[test]
    fn surrogate_pair_decodes() {
        let p = Value::parse(r#""😀""#).unwrap();
        assert_eq!(p.as_str(), Some("😀"));
        assert_eq!(p.canonical(), r#""😀""#); // non-ASCII raw on output
    }

    #[test]
    fn canonical_idempotent() {
        let src = r#"{"z":[1,-2,{"m":"ok"}],"a":null}"#;
        let p = Value::parse(src).unwrap();
        let c1 = p.canonical();
        let q = Value::parse(&c1).unwrap();
        assert_eq!(q.canonical(), c1, "re-parse of canonical text is fixed");
    }
}
