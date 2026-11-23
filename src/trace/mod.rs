//! 可观测性与失败回放（Phase 3 骨架）。
//!
//! 依赖方向：`trace` 是纯数据结构层，不引用 `da` / `transport` / `usb`，
//! 因此可被 Executor 记录、也可被日志/回放读取，不破坏分层。
//!
//! 当前落地：`ring`（固定容量环形缓冲，完整实现 + 单测）。
//! 后续 Phase 3.2 在此加入 `fail_trace` / `replay`。

pub mod log_entry;
pub mod replay;
pub mod ring;

#[allow(unused_imports)] // Phase 3.2 replay 与诊断导出使用
pub use log_entry::{EntryLevel, EntryParseError, LogEntry};
#[allow(unused_imports)] // Phase 3 骨架 API，供后续 fail_trace/Replay 与诊断命令使用
pub use ring::{RingBuffer, RingError, Sequenced};
