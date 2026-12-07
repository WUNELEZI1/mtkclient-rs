# fs_toolkit-rs 后端能力需求清单（mtkclient-rs 侧契约映射）

> 日期：2026-12-07　核对口径：逐项对照 fs_toolkit-rs HEAD 的 `src/api.rs` / `src/traits.rs`
> / `src/fs/*` / `src/image/*` / `src/crypto/rsa.rs` 与 mtkclient-rs 的
> `src/fskit/fs_backend.rs`。不凭记忆，不盲信提交标题。
>
> **分工**：文件系统底层全部由 `fs_toolkit-rs` 完成；mtkclient-rs 只保留 stub 契约与密码学
> （XTS/CTS/HKDF/AES-GCM，已 oracle 验证）。本仓**不引入** fs_toolkit-rs 作为 crate 依赖，
> 仅在契约层声明"需要什么"——用户据此去完成 fs_toolkit-rs 后，再决定是否接线。

## 0. 结论先行

逐项核对发现：**fs_toolkit-rs 已实现本清单 16 项能力中的 14 项**，剩下 2 项是"类型/签名对齐"
而非从零实现。因此用户要做的**主要是把已有 API 对齐到本仓契约的可对接形态**，而非新写解析器。

| 状态 | 数量 | 含义 |
|---|---|---|
| ✅ 已具备 | 14 | API 已存在，只需确认签名/返回类型可被本仓消费 |
| ⚠️ 需对齐 | 2 | 语义已实现，但接口形态需小幅调整（见 P0-2、P1-3） |
| ❌ 需新做 | 0 | 无 |

---

## 1. 契约对应表（16 项）

本仓 trait `FsBackend`（`src/fskit/fs_backend.rs`）的每个方法 ↔ fs_toolkit-rs 现状 ↔ 需改点。

| # | 本仓 stub 方法 | fs_toolkit-rs 对应 API | 状态 | 需要用户改的点 |
|---|---|---|---|---|
| 1 | `detect_fs_kind(image) -> FsKind` | `api::detect(io) -> FsKind` | ✅ | 确认 `FsKind` 含 `Sparse` 且 `as_str()` 稳定；本仓多一个 `Unknown` 兜底，对接时映射 |
| 2 | `list_dir(image, path) -> Vec<FsEntry>` | `FsImage::list(io, path) -> Vec<Entry>` | ✅ | `Entry` → 本仓 `FsEntry` 字段映射（name/name_raw/path/inode/is_dir/size/mode）；`EntryKind`→is_dir |
| 3 | `walk_tree(image) -> Vec<FsEntry>` | `FsImage::walk(io) -> Vec<Entry>` | ✅ | 同上字段映射；确保返回顺序稳定（本仓测试要可复现） |
| 4 | `stat_entry(image, path) -> FsEntry` | `FsImage::stat(io, path) -> Entry` | ✅ | 同上字段映射 |
| 5 | `read_file(image, path) -> Vec<u8>` | `FsImage::read(io, path) -> Vec<u8>` | ✅ | 无 |
| 6 | `read_xattr(image, path, name)` | `FsImage::xattr(io, path, name)` | ✅ | 无 |
| 7 | `raw_name_by_inode(image, ino)` | `FsReader::raw_name(ino)` | ✅ | 确认 ext4 的 inode→name 缓存已启用（5fee88fa） |
| 8 | `xattr_by_inode(image, ino, name)` | `FsReader::xattr_by_inode(ino, name)` | ✅ | 无 |
| 9 | `read_by_inode(image, ino)` | `FsReader::read_by_inode(ino)` | ✅ | 无 |
| 10 | `fscrypt_context_by_inode(image, ino)` | `FsReader::fscrypt_context_by_inode(ino)` | ✅ | 返回完整 v1 28B / v2 40B context；本仓解析见 `crypto/fscrypt_policy` |
| 11 | `fs_uuid(image) -> [u8;16]` | `FsReader::fs_uuid()` | ✅ | 无（ext4 `s_uuid` @0x68，IV_INO_LBLK 派生必需） |
| 12 | `read_inode_data_units(image, ino)` | `FsReader::read_inode_data_units(ino)` | ✅ | 返回 `(lblk, bytes, is_zero)`，按 `ee_block` 精确；hole/unwritten 标 is_zero |
| 13 | `build_fs_image(kind, spec)` | `FsImage::commit(io, overlay)` / `FsWriter::build` | ⚠️ | **需对齐**：本仓用"overlay spec bytes"输入；确认 fs_toolkit-rs 能消费等价的序列化 spec，或提供一个 bytes 入口 |
| 14 | `format_fs_image(kind, total_size)` | `FsEraser::format(total_size, out)` | ✅ | 确认 F2fsEraser 等实现的 `kind` 与 `FsKind` 一致 |
| 15 | `parse_vendor_boot(image)` | `image::vboot`（vendor_boot v3/v4 解析） | ⚠️ | **需对齐**：本仓要 `Vec<u8>`（JSON-ish 描述）；确认 fs_toolkit-rs 有可序列化的解析结果 API，或补一个 |
| 16 | `verify_signature(data, sig, cert)` | `crypto::rsa`（PKCS#1 v1.5 + X.509 DER） | ✅ | 确认验签入口接受 (data, sig, cert) 三元组并明确哈希算法（SHA-256） |

---

## 2. 需要用户动手的点（按优先级）

### P0 — 必须对齐，否则无法接线

- **P0-1：`Entry` → `FsEntry` 字段映射入口**
  fs_toolkit-rs 的 `Entry` 字段（name/name_raw/path/kind/size/mode/uid/gid/mtime/inode/xattrs）
  与本仓 `FsEntry`（name/name_raw/path/inode/is_dir/size/mode）不完全一致。
  建议在 fs_toolkit-rs 侧加一个 `impl From<Entry> for` 可序列化结构，或提供 `to_json()`，
  让本仓用 bytes 边界消费，避免两侧类型互相依赖。

- **P0-2：`build_fs_image` 的 bytes 入口（#13）**
  本仓契约是 `build_fs_image(kind, spec: &[u8]) -> Vec<u8>`。fs_toolkit-rs 当前 `commit` 走
  `Overlay` 结构化对象 + `dyn RandomRead`。请确认是否能新增 `overlay_from_bytes(spec)` 或等价入口，
  把 overlay 操作（put/delete/mkdir/attr）序列化后重建。

- **P0-3：`parse_vendor_boot` 的可序列化结果（#15）**
  本仓要 `Vec<u8>` 描述。请确认 fs_toolkit-rs 的 vboot 解析结果能导出为 bytes/JSON；否则补一个
  `vendor_boot_to_json()`。

### P1 — 建议对齐，提升可对接性

- **P1-1：稳定错误码**
  fs_toolkit-rs 的 `Error` 与本仓 `FsError` 不同。建议两边约定一组稳定 token（如 magic 不符、
  长度不符、CRC 不符、不支持的 op），本仓可据此分类，避免只拿到字符串。

- **P1-2：by-inode API 的 is_zero 语义锁定**
  `read_inode_data_units` 的 `is_zero` 必须与本仓解密器一致（hole/unwritten → true → 跳过解密）。
  建议在 fs_toolkit-rs 加单测锁定：合成 sparse ext4 → `is_zero` 序列精确匹配。

- **P1-3：`FsKind::Unknown` 兜底**
  本仓契约有 `Unknown`，fs_toolkit-rs 的 `detect()` 在无法识别时应返回什么需明确（错误 or Unknown）。
  建议返回 `FsKind::Unknown` 而非 error，便于本仓分层提示。

### P2 — 已具备、仅需回归验证

- 其余 13 项 API 已存在。建议 fs_toolkit-rs 补一个"契约回归测试"文件，逐项调用上表 API 并断言
  类型/行为，防止后续改动破坏本仓契约。

---

## 3. 边界与禁止事项（绝对防御）

- fs_toolkit-rs **不得**自行实现 fscrypt 的 AES/HKDF/CTS/XTS——密码学留在 mtkclient-rs。
  它只负责把磁盘原始字节原封不动交给调用方。
- 文件名必须保留 raw bytes（`name_raw` / `raw_name()`），**不得**用 `String::from_utf8_lossy`
  的结果替代定位字段。
- 所有 size / count / offset 异常必须硬报错，不得静默截断（本仓 stub 已在 guard 层示范）。
- 明确拒绝不支持的 op（如 OTA 的 BROTLI_BSDIFF/PUFFDIFF/ZUCCHINI、zstd Huffman literals 缺陷），
  不得产出错误镜像。

---

## 4. 本仓侧已完成的准备

- `src/fskit/fs_backend.rs`：`FsBackend` trait + `UnimplementedFsBackend` stub（16 方法，
  先 guard 后 Unsupported，绝不伪造），5 个单测覆盖清单/守卫/零大小/不伪造。
- `src/fskit/types.rs`：新增 `FsKind`/`FsEntry`/`DataUnit` 类型与 `FS_BACKEND_CAPABILITIES` 清单，
  不变量测试确保 token 与方法一一对应。
- 本仓已自研且**不交给 fs_toolkit-rs** 的部分：`partition/sparse`、`partition/lp`（GPT/super）、
  `format/boot`（bootimg v0–v4）、`compress/*`、`crypto/*`——这些保持现状，避免推翻既有 oracle 验证。
