//! `lunpack` — 从 super / metadata 镜像解出各动态分区（Phase 2.3 实现）。
//!
//! 接口已定稿，实现保持 stub。设计契约（供 Phase 2.3 落地时遵循）：
//! 1. 先用 `crate::partition::lp::SuperMetadata::parse()` 解析元数据；
//! 2. 对每个分区的每个 extent，调用 `super::validate_extent_bounds()` 校验边界；
//! 3. 按 extent 顺序拼接字节；任一校验失败即整体报错，绝不产出半个镜像。

use super::DynPartError;

/// 从 `super` 镜像解出名为 `partition` 的动态分区连续字节。
///
/// Phase 2.3 实现；当前返回 `NotImplemented`，不伪造任何数据。
pub fn unpack(image: &[u8], partition_offset: u64) -> Result<Vec<u8>, DynPartError> {
    let _ = (image, partition_offset); // 明确标注：参数尚未消费
    Err(DynPartError::NotImplemented("lunpack 动态分区解包"))
}
