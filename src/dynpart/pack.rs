//! `lpack` — 将子分区镜像打包回 super（Phase 2.3 实现）。
//!
//! 接口已定稿，实现保持 stub。设计契约（供 Phase 2.3 落地时遵循）：
//! 1. 输入 = 原始 super 镜像 + (分区名 → 新镜像) 列表；
//! 2. 按原 extent 布局写回；若新镜像大于原 extent 总量，必须报错而非截断；
//! 3. 重建 lp 元数据的校验和，写出新 super 镜像。

use super::DynPartError;

/// 将 `parts` 中的镜像打包回 `super_image`。
///
/// `parts` 每项是 `(分区名, 镜像字节)`。Phase 2.3 实现；当前返回 `NotImplemented`。
pub fn pack(super_image: &[u8], parts: &[(&str, &[u8])]) -> Result<Vec<u8>, DynPartError> {
    let _ = (super_image, parts); // 明确标注：参数尚未消费
    Err(DynPartError::NotImplemented("lpack 动态分区打包"))
}
