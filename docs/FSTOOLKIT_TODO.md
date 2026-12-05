# fs_toolkit-rs 待实现清单（供 GitHub 端对接 mtkclient-rs）

> 核对口径：逐行对照 fs_toolkit-rs HEAD 源码（`src/traits.rs` / `src/fs/ext4/reader.rs` /
> `src/image/sparse.rs` / `src/image/superimg.rs`）与 mtkclient-rs 的 stub 契约
> （`src/fskit/fscrypt_resolver.rs`）。不凭记忆。

> **⚠️ 2026-12-04 重大更新（请以本条为准）**
>
> 按照用户上传的 `MTK_USERDATA_DECRYPT_SPEC.md` 实现本仓的 `fs_shell userdata` 后，
> **门2（fscrypt FBE）已在本仓闭环，不再依赖 fs_toolkit-rs**：
> - 新增 `crypto/fscrypt_policy.rs`：`fscrypt_context` v1/v2 解析 + `"c"`(index 9) xattr 读取；
> - 新增 `crypto/fscrypt_io.rs`：identifier 选 key、IV/padding、文件名 CTS + 内容 XTS 解密编排；
> - 本仓 `partition/explorer/ext4.rs` 的 `parse_dir` 已保留 `d_name` 原始字节（`name_raw`）；
> - `fs_shell userdata ... --fbe-key <hex64>` 已能解出明文文件名与内容（有 oracle 对拍 + 端到端单测）。
>
> 因此**下面这份清单仅在"想把 fs_toolkit-rs 当作 ext4 后端接入 mtkclient-rs"时才需要**。
> 当前 mtkclient-rs 自带 explorer 已完成同样能力，本清单从"阻塞项"降级为"可选对接项"。
> 三处历史分歧的实证结论见 `docs/SPEC_CROSSCHECK.md`。

## 0. 职责边界（先定这条，避免做错方向）

userdata 离线解密有两道门：

| 门 | 内容 | 归属 | 状态 |
|---|---|---|---|
| 门1 | 块层 dm-default-key AES-256-XTS | **mtkclient-rs**（`crypto/xts_io.rs`） | ✅ 已完成、oracle 验证 |
| 门2 | fscrypt FBE：文件名 CTS + 内容 XTS | 字节来自 **fs_toolkit-rs**，解密在 **mtkclient-rs** | ⬜ 本清单的主体 |

**关键约定：fs_toolkit-rs 不要自己实现 fscrypt 的 AES/HKDF/CTS/XTS。** 密码学留在
mtkclient-rs（已用成熟 crate：`cts 0.7` / `xts-mode 0.6` / `hkdf` / `aes-gcm`）。
fs_toolkit-rs 只负责一件事：**把磁盘上的原始字节原封不动交给调用方**。

当前卡点恰恰在这里：fs_toolkit-rs 的 API design 假设"文件名是合法 UTF-8 字符串"，
而 fscrypt 加密目录里的文件名是**任意二进制**，走 `String` 这条路字节就丢了。

---

## 1. 核心缺口：让密文文件名的原始字节可达

### 1.1 现状（精确位置）

| 位置 | 现状 | 后果 |
|---|---|---|
| `src/traits.rs:41` | `Entry.name: String` | 没有字段能装原始字节 |
| `src/fs/ext4/reader.rs:412` | `parse_dir_entries() -> Vec<(String, u32, u8)>` | 返回类型就是 String |
| `src/fs/ext4/reader.rs:426` | `String::from_utf8_lossy(&data[pos+8..pos+8+name_len])` | 密文 `d_name` 在此**不可逆损坏** |
| `src/fs/ext4/reader.rs:463` | `resolve_inode(path: &str)` 用 `n == &seg` 匹配段 | 密文名无法作为 `&str` 路径传入 |
| `src/fs/ext4/reader.rs:566` | `read(path)` / `stat(path)` / `xattr(path)` 全走 `resolve_inode` | 加密文件无法按路径读 |
| `src/fs/f2fs/reader.rs:315` | 同样的 `from_utf8_lossy` | f2fs 加密目录同样失效（目标机是 ext4，可后置） |
| `src/fs/erofs/reader.rs:976` | xattr 名 `from_utf8_lossy` | erofs 场景后置 |

**结论**：只加一个 `name_raw` 字段不够——因为 `read`/`xattr` 走路径，密文路径根本解析不到 inode。
必须提供**按 inode 寻址**的一组 API，绕开 `String` 路径。

### 1.2 需要实现的 4 项（按优先级）

#### ① `Entry` 增加原始名字段

```rust
// src/traits.rs — Entry
pub name: String,       // 保留：from_utf8_lossy，仅用于展示
pub name_raw: Vec<u8>,  // 新增：d_name 原始字节，绝不 lossy
```

- `Entry::new()` 初始化 `name_raw = name.as_bytes().to_vec()`（明文场景行为不变）。
- 补一个便捷方法 `pub fn raw_name(&self) -> &[u8]`。
- 同步 f2fs / erofs 的 `entry_from_inode`。

#### ② `parse_dir_entries` 保留原始字节

```rust
// src/fs/ext4/reader.rs:412
fn parse_dir_entries(&mut self, data: &[u8]) -> Result<Vec<(Vec<u8>, u32, u8)>>
// 426 行改为：
let raw = data[pos + 8..pos + 8 + name_len].to_vec();
out.push((raw, ino, ftype));
```

- `resolve_inode` 里比较改为 `n == seg.as_bytes()`（明文行为完全等价，回归测试应全绿）。
- `list_inner` 里 `Entry.name = String::from_utf8_lossy(&raw).into_owned()`，
  `Entry.name_raw = raw.clone()`。
- `child_path` 仍用 lossy name，但**文档注明：加密目录里 `path` 仅供展示，定位一律用 `inode`**。

#### ③ 新增三个 by-inode API（核心，绕开 String 路径）

加到 `FsReader` trait（`traits.rs:85`）并让三个 fs 实现：

```rust
/// 按 inode 取目录项原始名字节（fscrypt 的 CTS 密文输入）
fn raw_name(&mut self, ino: u64) -> Result<Vec<u8>>;

/// 按 inode 取 xattr（fscrypt nonce 的入口，绕开密文路径）
fn xattr_by_inode(&mut self, ino: u64, name: &str) -> Result<Option<Vec<u8>>>;

/// 按 inode 读文件原始内容（fscrypt 内容 XTS 的密文输入）
fn read_by_inode(&mut self, ino: u64) -> Result<Vec<u8>>;
```

ext4 实现要点：
- `raw_name`：遍历父目录的 `parse_dir_entries` 找 `ino`，返回 `name_raw`；
  或者更省事——在 `parse_dir_entries` 结果里建一张 `ino -> raw` 的缓存表。
- `xattr_by_inode`：把现有私有 `read_xattrs(&inode)`（`reader.rs:305`）暴露出来，
  内部逻辑一行不用改，只是入口从 `resolve_inode(path)` 换成 `read_inode_raw(ino as u32)`。
- `read_by_inode`：`read(path)` 里 `resolve_inode` 之后的 `read_inode_data` 部分抽出来复用。

#### ④ nonce 的 xattr 名（重要，需真机确认）

- 本工程 stub 与既有笔记约定为 **`security.c`**。
- 但 Linux 内核 fscrypt 的标准 xattr 是 `security.fscrypt`
  （`FSCRYPT_XATTR_NAME = "fscrypt"`，存在 `EXT4_XATTR_INDEX_SECURITY` 下，
  经 `reader.rs:366 xattr_full_name(6, suffix)` 拼成 `security.{suffix}`）。
- **建议**：`xattr_by_inode` 里同时兼容 `security.c` 与 `security.fscrypt` 两个名字，
  以真机 dump 实际存在的那个为准；不要写死单一值。
  16 字节 nonce 就是 `fscrypt_context_v2` 里的 `nonce` 字段（context 结构偏移见内核
  `struct fscrypt_context_v2`：version(1)+contents_encryption_mode(1)+filenames_encryption_mode(1)
  +flags(1)+reserved(4)+master_key_identifier(16)+nonce(16)，nonce 在末 16 字节）。

### 1.3 验收标准

- 造一个 `Entry.name_raw` 含非法 UTF-8（如 `0xFF 0xFE`）的 ext4 目录，
  `list()` 后 `raw_name()` 能逐字节取回，`name` 是 lossy 展示值。
- `xattr_by_inode(ino, "security.c")` 能从带 fscrypt context 的 inode 取到 16 字节 nonce。
- `read_by_inode(ino)` 能绕过 `String` 路径读到文件内容，与 `read(path)` 在明文场景结果一致。
- 现有全部明文测试零回归（这是硬约束）。

---

## 2. 已经具备、无需重复实现（避免白干）

逐行核对后，以下能力 fs_toolkit-rs HEAD **已经完整**，不要再写：

| 能力 | 位置 | 状态 |
|---|---|---|
| ext4 xattr 读取（inode 内嵌 i_extra_isize + 外部 i_file_acl_lo） | `fs/ext4/reader.rs:305-357` | ✅ 完整，`security.` 前缀映射在 `:366` 已就位 |
| sparse 解析/展开/CRC/重分片/**写入** | `image/sparse.rs` | ✅ `parse` / `chunks` / `expanded_size` / `verify_crc` / `resparse` / `write:285` / `write_partition_sparse:370` 全有 |
| super / lp 元数据解析 +  translator + 写侧 Spec | `image/superimg.rs` | ✅ `parse:103` / `LpTranslator:51` / `LpMetadataSpec:241` |
| erofs 读写 | `fs/erofs/{mod,reader,writer}.rs` | ✅ 完整 |
| 压缩 / 归档 | `compress/*`、`archive/*` | ✅ 完整 |
| fscrypt 加解密原语 | — | ❌ **不要在这里做**，留 mtkclient-rs |

---

## 3. 接线点在 mtkclient-rs 侧（不是 fs_toolkit-rs 的活）

这几项 fs_toolkit-rs 侧能力已够，缺的是本仓接线；按你之前的安排它们属于"fs 相关"，
等你确认后再动：

- **sparse 写入接线**（G4）：`fs_toolkit-rs::image::sparse::write_partition_sparse` 已能生成 sparse，
  但 mtkclient-rs 的 `ops::write` 没有调用它。仿真先行后接线。
- **lunpack/lpack 命令层**（G5）：`superimg.rs` 的 parse + Spec 已备，mtkclient-rs 的
  `dynpart/{unpack,pack}.rs` 仍是 16 行 stub。

---

## 4. mtkclient-rs 侧拿到这些 API 后会怎么接（供你判断接口是否够用）

```
fs_toolkit-rs 提供字节               mtkclient-rs 做密码学（成熟 crate）
─────────────────────────────        ──────────────────────────────────────
raw_name(ino)       ──────────────▶  derive_filename_key(master, nonce)
                                     → cts::decrypt_cts(CbcCs3) → 明文文件名

xattr_by_inode(ino, "security.c")──▶  16B nonce + master key
                                     → derive_contents_key(master, nonce) → [u8;64]

read_by_inode(ino)  ──────────────▶  xts::decrypt_sector(key, lblk, buf) → 明文内容
```

对应替换 `src/fskit/fscrypt_resolver.rs` 里 `UnimplementedFscryptResolver` 的四个
`Unsupported` 方法（`raw_filename` / `file_nonce` / `decrypt_filename` / `decrypt_contents`），
是**接线点的一行替换**，不需要改契约。

---

## 5. 一句话总结

**fs_toolkit-rs 只需做一件事：把"文件名必须能当 `String` 用"这个假设打破，
改成保留 `d_name` 原始字节 + 提供按 inode 取 `raw_name` / `xattr` / `read` 的三个 API。**
加解密算法一个字都不用在 fs_toolkit-rs 里写。
