//! Minimal strict JSON parser (zero dependencies) for RPC and catalog files.
//!
//! Writing JSON is handled by [`crate::output::Json`]; this module only covers
//! parsing request lines (serve/MCP) and flat JSONL catalogs (devdb). It accepts
//! standard JSON (objects, arrays, strings with `\uXXXX`, numbers, booleans,
//! null) and rejects trailing data.

/// Parsed JSON value. Object keys keep insertion order.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    /// Look up a key in an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Num(n) if *n >= 0.0 && n.fract() == 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Obj(o) => Some(o),
            _ => None,
        }
    }
}

/// Maximum nesting depth accepted (protects the serve loop from stack
/// exhaustion via maliciously deep JSON).
const MAX_DEPTH: usize = 128;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn err<T>(&self, msg: &str) -> Result<T, String> {
        Err(format!("JSON error at byte {}: {}", self.pos, msg))
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self) -> Result<Value, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') | Some(b'[') => {
                if self.depth >= MAX_DEPTH {
                    return self.err("nesting depth limit exceeded");
                }
                self.depth += 1;
                let value = if self.peek() == Some(b'{') {
                    self.object()
                } else {
                    self.array()
                };
                self.depth -= 1;
                value
            }
            Some(b'"') => self.string().map(Value::Str),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            Some(_) => self.err("unexpected character"),
            None => self.err("unexpected end of input"),
        }
    }

    fn literal(&mut self, text: &str, value: Value) -> Result<Value, String> {
        if self.bytes[self.pos..].starts_with(text.as_bytes()) {
            self.pos += text.len();
            Ok(value)
        } else {
            self.err("invalid literal")
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(
            self.peek(),
            Some(b'0'..=b'9') | Some(b'.') | Some(b'e') | Some(b'E') | Some(b'+') | Some(b'-')
        ) {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8".to_string())?;
        let n = raw
            .parse::<f64>()
            .map_err(|_| format!("JSON error at byte {start}: invalid number `{raw}`"))?;
        if !n.is_finite() {
            return Err(format!(
                "JSON error at byte {start}: number out of range `{raw}`"
            ));
        }
        Ok(Value::Num(n))
    }

    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return self.err("expected string");
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return self.err("dangling escape");
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // surrogate pair
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return self.err("lone high surrogate");
                                }
                                self.pos += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return self.err("invalid low surrogate");
                                }
                                let c = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                out.push(char::from_u32(c).ok_or("invalid code point")?);
                            } else {
                                out.push(char::from_u32(code).ok_or("invalid code point")?);
                            }
                        }
                        _ => return self.err("unsupported escape"),
                    }
                }
                b if b < 0x20 => return self.err("unescaped control character"),
                _ => {
                    // Copy one UTF-8 lead + continuation bytes verbatim.
                    let start = self.pos - 1;
                    let len = if b < 0x80 {
                        1
                    } else if b >> 5 == 0b110 {
                        2
                    } else if b >> 4 == 0b1110 {
                        3
                    } else if b >> 3 == 0b11110 {
                        4
                    } else {
                        return self.err("invalid UTF-8 lead byte");
                    };
                    if start + len > self.bytes.len() {
                        return self.err("truncated UTF-8 sequence");
                    }
                    let s = std::str::from_utf8(&self.bytes[start..start + len])
                        .map_err(|_| "invalid UTF-8".to_string())?;
                    out.push_str(s);
                    self.pos = start + len;
                }
            }
        }
        self.err("unterminated string")
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return self.err("truncated \\u escape");
        }
        let raw = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid hex".to_string())?;
        self.pos += 4;
        u32::from_str_radix(raw, 16).map_err(|_| format!("invalid \\u escape `{raw}`"))
    }

    fn object(&mut self) -> Result<Value, String> {
        self.pos += 1; // {
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Obj(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return self.err("expected object key");
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return self.err("expected `:`");
            }
            self.pos += 1;
            let value = self.value()?;
            fields.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Obj(fields));
                }
                _ => return self.err("expected `,` or `}`"),
            }
        }
    }

    fn array(&mut self) -> Result<Value, String> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Arr(items));
        }
        loop {
            let value = self.value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Arr(items));
                }
                _ => return self.err("expected `,` or `]`"),
            }
        }
    }
}

/// Parse one complete JSON document (whitespace around it is allowed).
pub fn parse(text: &str) -> Result<Value, String> {
    let mut p = Parser::new(text);
    let value = p.value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return p.err("trailing data");
    }
    Ok(value)
}

/// Escape a string as a JSON literal (including quotes).
pub fn quote(s: &str) -> String {
    format!("\"{}\"", crate::output::json_escape(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_objects_arrays_and_escapes() {
        let v = parse(r#" {"id":1,"method":"tools/call","params":{"name":"x","args":["a",true,null,-2.5],"note":"a\nb\u0041\ud83d\ude00"}} "#).unwrap();
        assert_eq!(v.get("id").unwrap().as_u64(), Some(1));
        assert_eq!(v.get("method").unwrap().as_str(), Some("tools/call"));
        let params = v.get("params").unwrap();
        let args = params.get("args").unwrap().as_array().unwrap();
        assert_eq!(args.len(), 4);
        assert_eq!(args[0].as_str(), Some("a"));
        assert_eq!(args[1].as_bool(), Some(true));
        assert_eq!(args[2], Value::Null);
        assert_eq!(args[3].as_str(), None);
        assert_eq!(params.get("note").unwrap().as_str(), Some("a\nbA😀"));
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(parse("").is_err());
        assert!(parse("{").is_err());
        assert!(parse("{\"a\":1,}").is_err());
        assert!(parse("[1 2]").is_err());
        assert!(parse("\"unterminated").is_err());
        assert!(parse("{} trailing").is_err());
        assert!(parse("nul").is_err());
        // Deep nesting is rejected instead of overflowing the stack.
        let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        assert!(parse(&deep).unwrap_err().contains("depth"));
        assert!(parse("1e999").is_err());
    }

    #[test]
    fn quote_escapes_control_and_quotes() {
        assert_eq!(quote("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote("line\n"), "\"line\\n\"");
    }
    #[test]
    fn deterministic_mutations_never_panic_and_keep_invariants() {
        let seeds = [
            "{\"id\":1,\"command\":\"w\",\"args\":[\"boot_a\",\"img.bin\"]}",
            "[1,2,{\"k\":[true,false,null,-3.5e2]}]",
            "\"escaped \\\" quote\"",
            "{\"unicode\":\"\\u4e2d\\u6587\"}",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for seed in seeds {
            let base = seed.as_bytes().to_vec();
            for _ in 0..2000 {
                let mut bytes = base.clone();
                let mutations = 1 + (next() % 4) as usize;
                for _ in 0..mutations {
                    if bytes.is_empty() {
                        break;
                    }
                    let idx = (next() as usize) % bytes.len();
                    match next() % 4 {
                        0 => bytes[idx] = (next() & 0xFF) as u8,
                        1 => {
                            bytes.remove(idx);
                        }
                        2 => bytes.insert(idx, (next() & 0xFF) as u8),
                        _ => {
                            let end = ((next() as usize) % bytes.len()).min(idx);
                            bytes.truncate(end);
                        }
                    }
                }
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    // Must never panic; success or a descriptive error are both fine.
                    match parse(text) {
                        Ok(v) => {
                            // Accepted input must at least expose a well-defined value.
                            let _ = v.get("id");
                        }
                        Err(err) => assert!(!err.is_empty()),
                    }
                }
            }
        }
    }
}
