//! 交互式 TUI（Phase 4 骨架，尚未启用）。
//!
//! 解耦铁律：TUI **只调用 Executor 的公开 API**，不得直接持有
//! `Session` / `DAXFlash` / USB 句柄。本模块刻意不引入 ratatui 依赖，
//! 也不引用 `da` / `transport` / `usb`，从结构上保证依赖方向单向
//! （`tui → exec`，而非 `tui → 底层`）。
//!
//! Phase 4 落地顺序：
//! 1. `App` 状态机 + 命令列表（从 Executor 暴露的 op 清单生成）；
//! 2. ratatui 渲染层；
//! 3. 高危操作的 **SN 后 4 位确认**（作为 `confirm` 的第三种模式）；
//! 4. `--serial` 选择设备 / `helpall` 完整帮助。

/// TUI 当前是否启用（Phase 4 前恒为 false）。
#[allow(dead_code)] // Phase 4 骨架常量
pub const ENABLED: bool = false;

/// TUI 入口占位。Phase 4 前返回明确的"未启用"，不做任何设备操作。
#[allow(dead_code)] // Phase 4 骨架入口，接线前预留
pub fn run() -> Result<(), &'static str> {
    Err("TUI 尚未启用（Phase 4）")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_disabled_before_phase4() {
        // ENABLED 是编译期常量，其值由上面的定义保证；这里验证运行时入口明确拒绝操作。
        assert!(run().is_err());
        let _ = ENABLED;
    }
}
