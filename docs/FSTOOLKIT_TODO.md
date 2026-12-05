# fs_toolkit-rs 待实现清单（供 GitHub 端对接 mtkclient-rs）

> 核对口径：逐行对照 fs_toolkit-rs HEAD 源码（`src/traits.rs` / `src/fs/ext4/reader.rs` /
> `src/image/sparse.rs` / `src/image/superimg.rs`）与 mtkclient-rs 的 stub 契约
> （`src/fskit/fscrypt_resolver.rs`）。不凭记忆。

> **⚠️ 2026-12-05 更新（请以本条为准）**
>
> 本仓现已按用户逐条决定完成门2全部确定项：CTS 改 `CbcCs3`、extent tree 按 `ee_block`
> 精确匹配 lblk、`IV_INO_LBLK_64/32` 完整支持（per-mode key + fs_uuid + SipHash-2-4）、
> xattr 兜底、分层 `verify-key`、结构 `verify`、交互 REPL。
> **门2 已在本仓闭环，mtkclient-rs 自带 explorer 已具备下列全部能力**，
> 因此本清单从"阻塞项"降级为"可选对接项"——仅在你想把 fs_toolkit-rs 当作 ext4
> **原始字节后端**接入 mtkclient-rs 时才需要。
>
> 三处历史分歧的实证结论见 `docs/SPEC_CROSSCHECK.md`。本轮新增的三项上游依赖
> （完整 context / `s_uuid` / 精确 lblk）已在下面第 1.2、1.4 节标出。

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

#### ④ policy xattr：名字、索引与完整 context（已由 spec 实证，不再是待确认项）

- **名字 = `"c"`，index = 9**（本仓 `crypto/fscrypt_policy.rs` 常量
  `FSCRYPT_XATTR_NAME="c"` / `FSCRYPT_XATTR_INDEX=9`，已用单测锁定）。
  旧笔记里的 `security.c` / `security.fscrypt` 是错的，**不要再兼容那两个名字**。
- **必须返回完整 `fscrypt_context`，不是只有 16 字节 nonce**。原因：解密需要
  `contents_mode` / `filenames_mode` / `flags` / `master_key_identifier` / `nonce`
  全部字段；只给 nonce 无法选 key、无法判断 `IV_INO_LBLK_64/32`。
  - v1 = 28 字节；v2 = 40 字节
    （version(1)+contents_mode(1)+filenames_mode(1)+flags(1)+reserved(4)
    +key_identifier(16)+nonce(16)）。
  - 布局有两种，**都要支持**：inode 内嵌 `i_block` 的 inline ibody
    （magic `0xEA020000`，见 `XATTR_IBODY_MAGIC`）与外部 xattr block
    （`i_file_acl_lo`）。128 字节 inode 无 ibody 时**必须**走外部 block。
  - `e_value_inum != 0` 时报错（fscrypt 正常不用外部 inode 存值）。
- 建议 API：`fn fscrypt_context_by_inode(&mut self, ino: u64) -> Result<Option<Vec<u8>>>`，
  取代原来只取 nonce 的 `xattr_by_inode`。

#### ⑤ 暴露 superblock 的 `s_uuid`（本轮新增，`IV_INO_LBLK_64/32` 必需）

- ext4 超块字节偏移 `0x68`，16 字节。
- 内核对 `IV_INO_LBLK_64`(flag 0x08) / `IV_INO_LBLK_32`(flag 0x10) 的 key 派生是
  per-mode key：HKDF context 4/6，info = `mode_num(1) || fs_uuid(16)`。
  **没有 `s_uuid` 就无法正确解这两类 policy**，不再是"可选"。
- 建议 API：`fn fs_uuid(&mut self) -> Result<[u8; 16]>`。
  普通 policy(flags=0) 不用，但接口应统一提供。

#### ⑥ 按 `ee_block` 精确映射 lblk 的数据单元（本轮新增，纯正确性）

- 旧的 `read_by_inode` 若按"extent 在树中的顺序"推断逻辑块号，碎片化文件必然错位。
- 必须遍历 extent tree（递归 depth>0 索引节点，用 `ext4_extent_idx` 布局读子块），
  用每个叶子的 `ee_block` 作为逻辑块号，返回 `(lblk, bytes, is_zero)` 序列：
  - extent 间隙（hole）→ `is_zero=true`，补 4096 个 0；
  - unwritten extent（`ee_len & 0x8000`）→ `is_zero=true`，补 0；
  - 索引节点的物理块号按 `ext4_extent_idx` 读，不能当叶子解析。
- 建议 API：`fn read_inode_data_units(&mut self, ino: u64) -> Result<Vec<(u64, Vec<u8>, bool)>>`。
- 本仓对应实现：`partition/explorer/ext4.rs::read_inode_data_units`，可作参考。

### 1.3 验收标准

- 造一个 `Entry.name_raw` 含非法 UTF-8（如 `0xFF 0xFE`）的 ext4 目录，
  `list()` 后 `raw_name()` 能逐字节取回，`name` 是 lossy 展示值。
- `fscrypt_context_by_inode(ino)` 能从带 fscrypt policy 的 inode 取到**完整**
  v1(28B)/v2(40B) context，inline ibody 与外部 xattr block 两种布局都覆盖。
- `read_by_inode(ino)` 能绕过 `String` 路径读到文件内容，与 `read(path)` 在明文场景结果一致。
- `fs_uuid()` 返回值与超块 `0x68..0x78` 逐字节一致。
- `read_inode_data_units` 在碎片化 + hole + unwritten 混合镜像上按 `ee_block` 正确排序并补零。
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
fs_toolkit-rs 只提供原始字节         mtkclient-rs 做全部密码学（成熟 crate）
─────────────────────────────        ──────────────────────────────────────────
raw_name(ino)            ─────────▶  CbcCs3 解密 → 明文文件名

fscrypt_context_by_inode(ino) ────▶  parse_policy(v1/v2) → identifier 选 key
                                     → flags 分支：per-file(2) 或 per-mode(4/6)+fs_uuid
                                     → derive_filename_key / derive_contents_key

fs_uuid()                ─────────▶  per-mode key 的 info = mode_num || fs_uuid
                                     （IV_INO_LBLK_64/32 必需）

read_inode_data_units(ino) ──────▶  按 (lblk, bytes, is_zero) 逐单元 XTS 解密
                                     → IV_INO_LBLK_32 再叠加 SipHash-2-4(inode hash)
```

**注意 stub 契约已过时**：`src/fskit/fscrypt_resolver.rs` 的 `FscryptResolver` trait
是门2闭环前的旧设计——它把 `decrypt_filename` / `decrypt_contents` 也放在后端侧，
且 `file_nonce` 只返回 16B。真正对接时应按上面 6 个 API 重新定义 trait，
**不要**让 fs_toolkit-rs 碰任何 AES/HKDF/CTS/XTS 原语。

---

## 5. 一句话总结

**fs_toolkit-rs 只需做一件事：把"文件名必须能当 `String` 用"这个假设打破，
改成保留 `d_name` 原始字节 + 提供按 inode 取 `raw_name` / `xattr` / `read` 的三个 API。**
加解密算法一个字都不用在 fs_toolkit-rs 里写。
