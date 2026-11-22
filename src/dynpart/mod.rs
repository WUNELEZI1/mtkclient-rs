//! Android 动态分区解包/打包（Phase 2 骨架）。
//!
//! 依赖方向：`dynpart` 只依赖 `partition::lp`（元数据解析），不碰 DA / USB / Session，
//! 因此既可做离线 CLI（`lunpack` / `lpack`），也可被 Executor 调用。
//!
//! 落地状态：
//! - `validate_extent_bounds()` —— **完整实现**（绝对防御的边界校验原语）；
//! - `unpack()` —— stub，Phase 2.3 实现（把 extent 拼成连续镜像）；
//! - `pack()`  —— stub，Phase 2.3 实现（镜像切回 extent + 重建元数据）。
//!
//! stub 一律返回 [`DynPartError::NotImplemented`]，绝不返回伪造的成功数据。

// Phase 2 骨架：命令层（cmd/dynpart.rs）在 Phase 2.3 才接线，接口与防御原语先行。
#![allow(dead_code)]

pub mod pack;
pub mod unpack;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynPartError {
    /// 该能力尚未在本 Phase 实现（Phase 2.3）
    NotImplemented(&'static str),
    /// extent 越界 / 长度非法（绝对防御：中止，不截断）
    InvalidExtent {
        partition: String,
        offset: u64,
        length: u64,
        image_size: u64,
    },
}

impl std::fmt::Display for DynPartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DynPartError::NotImplemented(what) => write!(f, "{} 尚未实现（Phase 2.3）", what),
            DynPartError::InvalidExtent {
                partition,
                offset,
                length,
                image_size,
            } => write!(
                f,
                "分区 {} 的 extent 越界: offset=0x{:X} length=0x{:X} 超出镜像 0x{:X}",
                partition, offset, length, image_size
            ),
        }
    }
}

/// 绝对防御原语：校验一个 extent 的 [offset, offset+length) 是否完全落在镜像内。
///
/// 使用 checked_add 防止 u64 溢出绕过校验；任何越界返回 Err，调用方必须中止，
/// 严禁静默截断长度。
pub fn validate_extent_bounds(
    partition: &str,
    offset: u64,
    length: u64,
    image_size: u64,
) -> Result<(), DynPartError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| DynPartError::InvalidExtent {
            partition: partition.to_string(),
            offset,
            length,
            image_size,
        })?;
    if end > image_size {
        return Err(DynPartError::InvalidExtent {
            partition: partition.to_string(),
            offset,
            length,
            image_size,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_extent_passes() {
        assert!(validate_extent_bounds("system", 0, 100, 100).is_ok());
        assert!(validate_extent_bounds("vendor", 40, 60, 100).is_ok());
    }

    #[test]
    fn out_of_bounds_is_rejected() {
        assert_eq!(
            validate_extent_bounds("system", 90, 20, 100),
            Err(DynPartError::InvalidExtent {
                partition: "system".into(),
                offset: 90,
                length: 20,
                image_size: 100,
            })
        );
    }

    #[test]
    fn u64_overflow_is_rejected() {
        assert!(validate_extent_bounds("system", u64::MAX, 2, u64::MAX).is_err());
    }

    #[test]
    fn stubs_are_explicitly_not_implemented() {
        assert!(matches!(
            unpack::unpack(&[], 0),
            Err(DynPartError::NotImplemented(_))
        ));
        assert!(matches!(
            pack::pack(&[], &[]),
            Err(DynPartError::NotImplemented(_))
        ));
    }
}
