//! Strict, dependency-free JSON reader for local case libraries (M6).
//!
//! `src/output` builds strict JSON but has no parser; `src/cmd/script.rs` uses a
//! permissive scanner that tolerates comments and trailing commas. Case records
//! come from untrusted local files, so this module implements a bounded,
//! strict RFC-8259 subset parser: no comments, no trailing commas, bounded
//! nesting and input size. No external crate is required.

const MAX_DEPTH: usize = 16;
const MAX_INPUT: usize = 512 * 1024;

/// Parsed JSON value. Numbers are kept as raw text to avoid float precision loss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JVal {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    /// Look up a field in an object (linear scan; case objects are small).
    pub fn get(&self, key: &str) -> Option<&JVal> {
        match self {
            Self::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(s) => s.parse().ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[cfg(test)]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

/// Parse one strict JSON value, rejecting trailing garbage.
pub fn parse(input: &str) -> Result<JVal, String> {
    if input.len() > MAX_INPUT {
        return Err("JSON input too large".into());
    }
    let mut p = Parser {
        b: input.as_bytes(),
        i: 0,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err("trailing characters after JSON value".into());
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while let Some(&c) = self.b.get(self.i) {
            if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn lit(&mut self, word: &[u8]) -> bool {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<JVal, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting too deep".into());
        }
        self.ws();
        match self.peek().ok_or("unexpected end of JSON")? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => Ok(JVal::Str(self.string()?)),
            b't' if self.lit(b"true") => Ok(JVal::Bool(true)),
            b'f' if self.lit(b"false") => Ok(JVal::Bool(false)),
            b'n' if self.lit(b"null") => Ok(JVal::Null),
            b'-' | b'0'..=b'9' => self.number(),
            c => Err(format!("unexpected byte '{c}' in JSON")),
        }
    }

    fn object(&mut self, depth: usize) -> Result<JVal, String> {
        self.i += 1; // '{'
        let mut fields = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(JVal::Obj(fields));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err("expected object key string".into());
            }
            let key = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after object key".into());
            }
            self.i += 1;
            let val = self.value(depth + 1)?;
            fields.push((key, val));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(JVal::Obj(fields));
                }
                _ => return Err("expected ',' or '}' in object".into()),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<JVal, String> {
        self.i += 1; // '['
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(JVal::Arr(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(JVal::Arr(items));
                }
                _ => return Err("expected ',' or ']' in array".into()),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // '"'
        let mut out = String::new();
        while let Some(&c) = self.b.get(self.i) {
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or("unterminated escape")?;
                    self.i += 1;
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
                            let ch = char::from_u32(code).ok_or("invalid unicode escape")?;
                            out.push(ch);
                        }
                        _ => return Err("invalid escape sequence".into()),
                    }
                }
                c if c < 0x20 => return Err("unescaped control character in string".into()),
                _ => {
                    let start = self.i - 1;
                    // Advance over UTF-8 continuation bytes; ASCII handled above.
                    while self.i < self.b.len() && self.b[self.i] >= 0x80 {
                        self.i += 1;
                    }
                    let s = std::str::from_utf8(&self.b[start..self.i])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    out.push_str(s);
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() {
            return Err("truncated unicode escape".into());
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4])
            .map_err(|_| "invalid unicode escape")?;
        self.i += 4;
        u32::from_str_radix(s, 16).map_err(|_| "invalid unicode escape".into())
    }

    fn number(&mut self) -> Result<JVal, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err("invalid number".into()),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid fraction".into());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid exponent".into());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "invalid number")?;
        Ok(JVal::Num(s.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_case_record() {
        let s = r#"{"a":1,"b":"x\ny","c":{"title":"t"},"d":null,"e":true,"f":["a",2]}"#;
        let v = parse(s).unwrap();
        assert_eq!(v.get("a").and_then(JVal::as_u64), Some(1));
        assert_eq!(v.get("b").and_then(JVal::as_str), Some("x\ny"));
        assert_eq!(
            v.get("c")
                .and_then(|o| o.get("title"))
                .and_then(JVal::as_str),
            Some("t")
        );
        assert!(v.get("d").unwrap().is_null());
        assert_eq!(v.get("e").and_then(JVal::as_bool), Some(true));
    }

    #[test]
    fn rejects_unsafe_json() {
        assert!(parse("{\"a\":1,}").is_err());
        assert!(parse("// comment\n{}").is_err());
        assert!(parse("{} trailing").is_err());
        assert!(parse("{\"a\":\"\u{0001}\"}").is_err());
        assert!(parse("{\"a\":01}").is_err());
        assert!(parse("{\"a\":1.}").is_err());
        assert_eq!(parse("1700000000").unwrap().as_u64(), Some(1700000000));
    }
}
