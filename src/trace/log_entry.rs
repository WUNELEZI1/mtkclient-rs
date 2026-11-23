//! 结构化日志/失败轨迹条目（Phase 3.1 + 3.2 共用的数据契约）。
//!
//! 设计约束：
//! - **零外部依赖**：项目不引入 serde，手写严格的 JSON 字符串转义；
//! - **可回放**：每条带单调 `seq`，`to_json_line()` 产出可逐行解析的 JSONL，
//!   `from_json_line()` 反向解析（Phase 3.2 的 `--replay` 直接消费）；
//! - **绝对防御**：输入非法 JSON 一律返回错误，不猜、不静默丢弃字段。

use std::fmt;

/// 日志级别（与 `log::Level` 对齐，但独立定义以保持 trace 层零依赖）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl EntryLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }

    #[allow(dead_code)] // Phase 3.2 --replay 解析 JSONL 时用
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ERROR" => Some(Self::Error),
            "WARN" => Some(Self::Warn),
            "INFO" => Some(Self::Info),
            "DEBUG" => Some(Self::Debug),
            "TRACE" => Some(Self::Trace),
            _ => None,
        }
    }
}

/// 一条结构化日志/轨迹事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// 单调递增序号（环形缓冲覆盖后仍连续）。
    pub seq: u64,
    /// 本地时间戳字符串（由调用方生成，trace 层不碰系统时间）。
    pub timestamp: String,
    pub level: EntryLevel,
    /// 日志目标模块（如 `nusb`、`mtkclient_rs`）。
    pub target: String,
    /// 消息正文。
    pub message: String,
}

#[allow(dead_code)] // Phase 3.2 --replay 解析错误类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryParseError {
    /// 不是合法的 JSON 对象行
    Malformed,
    /// 缺少必需字段
    MissingField,
    /// 级别字段无法识别
    BadLevel,
    /// 序号字段无法解析为 u64
    BadSeq,
}

impl fmt::Display for EntryParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Malformed => "轨迹行不是合法的 JSON 对象",
            Self::MissingField => "轨迹行缺少必需字段",
            Self::BadLevel => "轨迹行级别字段无法识别",
            Self::BadSeq => "轨迹行序号字段无法解析",
        };
        write!(f, "{}", msg)
    }
}

/// 手写 JSON 字符串转义（严格：引号/反斜杠/控制字符全部转义）。
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if c.is_control() => {
                // 其余控制字符用 \uXXXX 精确表示，不丢字节
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// 从一个 JSON 字符串字段中提取值（找到 `"key"` 后的第一个 `"..."`，处理转义）。
#[allow(dead_code)] // Phase 3.2 from_json_line 用
fn extract_string_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("\"{}\"", key);
    let key_pos = line.find(&marker)?;
    let after_key = &line[key_pos + marker.len()..];
    let colon = after_key.find(':')?;
    let after_colon = after_key[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let bytes = after_colon.as_bytes();
    let mut i = 1usize; // 跳过起始引号
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2, // 跳过转义序列的下一个字节
            b'"' => return Some(&after_colon[1..i]),
            _ => i += 1,
        }
    }
    None
}

/// 反转义 JSON 字符串（还原 \" \\ \n \r \t \b \f \uXXXX）。
#[allow(dead_code)] // Phase 3.2 from_json_line 用
fn json_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{08}'),
            Some('f') => out.push('\u{0c}'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if let Ok(code) = u32::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
}

impl LogEntry {
    /// 序列化为一行严格 JSON（JSONL 格式）。
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"seq\":{},\"timestamp\":\"{}\",\"level\":\"{}\",\"target\":\"{}\",\"message\":\"{}\"}}",
            self.seq,
            json_escape(&self.timestamp),
            self.level.as_str(),
            json_escape(&self.target),
            json_escape(&self.message),
        )
    }

    /// 从一行 JSON 解析；字段缺失或非法一律返回结构化错误（绝对防御）。
    #[allow(dead_code)] // Phase 3.2 --replay 用
    pub fn from_json_line(line: &str) -> Result<Self, EntryParseError> {
        let line = line.trim();
        if !line.starts_with('{') || !line.ends_with('}') {
            return Err(EntryParseError::Malformed);
        }
        // seq 是数字字段（无引号），用专用解析器；其余是字符串字段。
        let seq = extract_u64_field(line, "seq")?;
        let timestamp =
            extract_string_field(line, "timestamp").ok_or(EntryParseError::MissingField)?;
        let level_raw = extract_string_field(line, "level").ok_or(EntryParseError::MissingField)?;
        let level = EntryLevel::parse(level_raw).ok_or(EntryParseError::BadLevel)?;
        let target = extract_string_field(line, "target").ok_or(EntryParseError::MissingField)?;
        let message = extract_string_field(line, "message").ok_or(EntryParseError::MissingField)?;

        Ok(Self {
            seq,
            timestamp: json_unescape(timestamp),
            level,
            target: json_unescape(target),
            message: json_unescape(message),
        })
    }
}

/// 从 `"key":` 后提取无引号数字字段。
#[allow(dead_code)] // Phase 3.2 from_json_line 用
fn extract_u64_field(line: &str, key: &str) -> Result<u64, EntryParseError> {
    let marker = format!("\"{}\"", key);
    let key_pos = line.find(&marker).ok_or(EntryParseError::MissingField)?;
    let after_key = &line[key_pos + marker.len()..];
    let colon = after_key.find(':').ok_or(EntryParseError::Malformed)?;
    let digits: String = after_key[colon + 1..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return Err(EntryParseError::BadSeq);
    }
    digits.parse::<u64>().map_err(|_| EntryParseError::BadSeq)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> LogEntry {
        LogEntry {
            seq: 7,
            timestamp: "12:00:00.123".into(),
            level: EntryLevel::Warn,
            target: "nusb".into(),
            message: "hello \"world\" \\ line\nbreak".into(),
        }
    }

    #[test]
    fn json_line_roundtrip() {
        let e = sample();
        let line = e.to_json_line();
        assert!(line.contains("\"seq\":7"));
        assert_eq!(LogEntry::from_json_line(&line).unwrap(), e);
    }

    #[test]
    fn json_escape_handles_control_chars() {
        let e = LogEntry {
            message: "tab\tcr\rnull\u{0}".into(),
            ..sample()
        };
        let line = e.to_json_line();
        assert_eq!(LogEntry::from_json_line(&line).unwrap(), e);
    }

    #[test]
    fn all_levels_parse_and_format() {
        for lvl in [
            EntryLevel::Error,
            EntryLevel::Warn,
            EntryLevel::Info,
            EntryLevel::Debug,
            EntryLevel::Trace,
        ] {
            assert_eq!(EntryLevel::parse(lvl.as_str()), Some(lvl));
        }
        assert_eq!(EntryLevel::parse("BOGUS"), None);
    }

    #[test]
    fn malformed_lines_rejected() {
        assert_eq!(
            LogEntry::from_json_line("not json").unwrap_err(),
            EntryParseError::Malformed
        );
        assert_eq!(
            LogEntry::from_json_line("{\"seq\":x}").unwrap_err(),
            EntryParseError::BadSeq
        );
        let no_level =
            "{\"seq\":1,\"timestamp\":\"t\",\"level\":\"NOPE\",\"target\":\"x\",\"message\":\"m\"}";
        assert_eq!(
            LogEntry::from_json_line(no_level).unwrap_err(),
            EntryParseError::BadLevel
        );
    }
}
