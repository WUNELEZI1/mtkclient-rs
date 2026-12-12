//! 零依赖错误层：携带上下文字符串 + 可选 OS 错误码，供上层做结构化判断。

use std::fmt;

/// 统一错误类型。零第三方依赖，替代 anyhow。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    msg: String,
    os_code: Option<u32>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// 由消息构造。
    pub fn msg(s: impl Into<String>) -> Self {
        Error { msg: s.into(), os_code: None }
    }

    /// 由消息 + OS 错误码构造（结构化，避免字符串匹配）。
    pub fn os(s: impl Into<String>, code: u32) -> Self {
        Error { msg: s.into(), os_code: Some(code) }
    }

    /// 取 OS 错误码。
    pub fn os_code(&self) -> Option<u32> {
        self.os_code
    }

    /// 取消息文本。
    pub fn message(&self) -> &str {
        &self.msg
    }

    /// 附加上下文前缀。
    pub fn context(mut self, ctx: impl AsRef<str>) -> Self {
        self.msg = format!("{}: {}", ctx.as_ref(), self.msg);
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.os_code {
            Some(c) => write!(f, "{} (os error {c})", self.msg),
            None => write!(f, "{}", self.msg),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        let code = e.raw_os_error().map(|c| c as u32);
        Error { msg: e.to_string(), os_code: code }
    }
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error::msg(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Error::msg(s)
    }
}

impl From<std::str::Utf8Error> for Error {
    fn from(e: std::str::Utf8Error) -> Self {
        Error::msg(format!("UTF-8 decode failed: {e}"))
    }
}

impl From<std::string::FromUtf8Error> for Error {
    fn from(e: std::string::FromUtf8Error) -> Self {
        Error::msg(format!("UTF-8 conversion failed: {e}"))
    }
}

impl From<std::num::ParseIntError> for Error {
    fn from(e: std::num::ParseIntError) -> Self {
        Error::msg(format!("integer parse failed: {e}"))
    }
}

/// 等价于 anyhow!：格式化一条消息。
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => {
        $crate::error::Error::msg(format!($($arg)*))
    };
}

/// 等价于 bail!：返回一条格式化错误。
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::err!($($arg)*))
    };
}

/// 把 Result 解包，失败时用格式化消息附加上下文。
#[macro_export]
macro_rules! ctx {
    ($e:expr, $($arg:tt)*) => {
        $e.map_err(|e| $crate::error::Error::msg(format!("{}: {}", format!($($arg)*), e)))
    };
}
