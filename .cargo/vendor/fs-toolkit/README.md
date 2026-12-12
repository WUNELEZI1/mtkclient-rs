# FsToolkit-rs

[![CI](https://github.com/WUNELEZI1/fs_toolkit-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/WUNELEZI1/fs_toolkit-rs/actions/workflows/ci.yml)

零第三方依赖、全部自研的 Android 文件系统 / 镜像读写擦工具链。

- **定位**：可被其他 Rust 项目直接依赖的库 crate（`fs-toolkit`），价值在公开 API；`fstool` CLI 仅作开发期回归验证入口，不安装、不分发。
- **平台**：Windows x86_64（nightly / edition 2024 / Rust 1.87+），亦可 host 侧跑回归测试。
- **依赖**：`[dependencies]` 为空；压缩、加密、归档、文件系统全部自研。
- **许可证**：MIT，见 [LICENSE](LICENSE)。作者：WUNELEZI1。
- **仓库**：https://github.com/WUNELEZI1/fs_toolkit-rs

## 1. 能力矩阵

### 1.1 高层 API（`src/api.rs`，其他项目首选）

```
FsImage::detect(io)                        自动探测镜像类型（ext4 / f2fs / erofs / sparse）
FsImage::walk(io)                          遍历节点树
FsImage::read(io, path)                    读文件内容
FsImage::commit(io, overlay, total_size, out)   应用 Overlay 并重建写回
Overlay::put / remove / mkdir / attr       新增 / 替换 / 删除 / 改属性
```

改写语义为 **read-modify-rebuild**：读出原镜像全部节点，应用 Overlay，再由写侧重建成新镜像；未改动节点原样保留。sparse 是容器，需先展开。ext4 / f2fs / erofs 三种文件系统均可 `commit`。

### 1.2 文件系统（`src/fs/`）

| 文件系统 | 读 | 写 / 格式化 | 擦除 | 关键能力 |
|---|---|---|---|---|
| ext4 | ✅ | ✅ `build` / `format` | — | inode / extent / xattr，清单 TSV 打包；支持 64BIT 大镜像（>16 TiB）解析 |
| f2fs | ✅ | ✅ `create_minimal_f2fs` | ✅ `F2fsEraser` | segment / checkpoint 最小镜像，923 直接块 + 间接 node 大文件 |
| erofs | ✅ | ✅ `commit` 重建 | — | legacy full index、COMPRESSED_COMPACT 多 pcluster、big pcluster、FLAT_INLINE、CHUNK_BASED(layout4)、**fragment / packed inode（含尾部 pcluster 与 interlaced）**、deflate / lz4 / zstd、xattr |

erofs 压缩读侧覆盖内核 `zmap.c` 风格 compact index、`big pcluster`、zstd 跨 block 历史窗口引用，面向真机大镜像。`CHUNK_BASED`（layout4，含 4 字节 blkaddr 数组与 8 字节 index 两种形态）与 `fragment`（整文件打包 / 仅尾部 pcluster 打包，packed inode 为 interlaced 亦可）已完整支持，erofs-utils 1.7.1 生成的 4 类镜像 96 个文件全部逐字节比对通过。

### 1.3 镜像格式（`src/image/`）

| 模块 | 能力 |
|---|---|
| `sparse` | Android sparse 解析 / 展开，chunk 0xCAC1 RAW / 0xCAC2 FILL / 0xCAC3 DON'T_CARE / CRC32 |
| `gpt` | GPT 分区表解析，列出分区 / GUID |
| `superimg` | super 动态分区 + `lp_metadata` 解析与写侧（逻辑分区表） |
| `bootimg` | boot / recovery v0–v4 完整头；解包 / 打包（kernel/ramdisk/second/dtb/dtbo/signature + manifest）；ramdisk 重压支持 gzip / lz4-frame / lz4-legacy / xz / zstd / raw |
| `vboot` | vendor_boot v3/v4 解析；解包 / 打包（vendor_ramdisk 表、bootconfig） |
| `payload` | OTA `payload.bin` 解析 + 全量/增量分区提取（REPLACE 系列、ZERO/DISCARD、MOVE、SOURCE_COPY、BSDIFF/SOURCE_BSDIFF） |
| `sha256` | 自研 SHA-256（FIPS 180-4） |

### 1.4 压缩 / 归档 / 密码学（全部自研）

| 模块 | 实现 |
|---|---|
| `lz4` | block / legacy / frame 解压；LZ4 block / legacy / frame 压缩（frame 64KiB 块 + XXH32 头校验） |
| `deflate` | inflate + gzip 解压；fixed Huffman + LZ77 压缩（gzip 写侧） |
| `bzip2` | 完整解码器（BWT + MTF + Huffman） |
| `xz` | xz 解压 + **压缩**（LZMA2 range encoder / LZ77 hash chain / 完整 xz 容器，Python lzma 严格校验通过） |
| `zstd` | 解压支持 raw / RLE / Huffman literals（**Huffman 路径有已知缺陷，见边界**）；**压缩**输出 raw/RLE block，Python zstandard 校验通过 |
| `zstd` | 帧容器 + RAW / RLE / COMPRESSED block + FSE + Huffman + 跨 block 历史（Huffman literals 有已知缺陷，见第 4 节） |
| `xxhash` | XXH64 + XXH32；zstd Content_Checksum、LZ4 frame HC 校验 |
| `crc32c` | CRC32C |
| `cpio` | newc 070701 / 070702(CRC)，boot ramdisk 解析与改写 |
| `zip` | Central Directory 解析，OTA zip 内 `payload.bin` 提取 |
| `rsa` | PKCS#1 v1.5 SHA-256 验签、X.509 SPKI / 证书 DER 解析、多精度模幂 |

### 1.5 OTA payload 支持（`src/image/payload.rs`）

| op | 支持 | 说明 |
|---|---|---|
| REPLACE (0) | ✅ | 全量 |
| REPLACE_BZ (1) | ✅ | bzip2 |
| REPLACE_XZ (8) | ✅ | xz / LZMA2 |
| REPLACE_ZSTD (14) | ✅ | zstd |
| ZERO / DISCARD | ✅ | |
| MOVE (2) / SOURCE_COPY (4) | ✅ | 需旧分区（`--old`）；MOVE 同分区内移动、SOURCE_COPY 跨旧分区复制 |
| BSDIFF (5) / SOURCE_BSDIFF (6) | ✅ | BSDIFF40 补丁，bz2 解压 ctrl/diff/extra 三块；SOURCE_BSDIFF 需 `--old` |
| BROTLI_BSDIFF / PUFFDIFF / ZUCCHINI / LZ4DIFF_* | ❌ | 需 brotli/puffdiff/zucchini 解码器，明确报错而非静默产出错误镜像 |

## 2. fstool CLI

```
fstool detect <image>                         自动探测镜像类型
fstool <ext4|f2fs|erofs> info <image>         文件系统信息
fstool <ext4|f2fs|erofs> list <image> [p]     列目录（p 为根相对路径）
fstool <ext4|f2fs|erofs> read <image> <p> [-o <file>]   读文件内容
fstool <ext4|f2fs|erofs> extract <image> [-d <dir>]     全量提取到目录
fstool ext4 build <src-dir> <manifest> <out.img> <size> 打包（清单 TSV）
fstool <ext4|f2fs> format <out.img> <size>     格式化出空镜像
fstool sparse info|unpack <file> [-o <file>]  sparse 信息 / 展开
fstool gpt dump <image>                       列出 GPT 分区
fstool super info <super.img>                 列出 super 逻辑分区
fstool boot info <boot.img>                   boot / recovery 头 + ramdisk 信息
fstool boot unpack <boot.img> [-d <dir>]      解包 kernel/ramdisk/dtb/dtbo + manifest
fstool boot repack <dir> -o <out.img>         重新打包 boot 镜像（ramdisk.cpio 改动自动重压）
fstool vboot info <vendor_boot.img>           vendor_boot v3/v4 头 + ramdisk 表
fstool vboot unpack <vendor_boot.img> [-d <dir>]   解包 vendor_ramdisk/dtb/bootconfig
fstool vboot repack <dir> -o <out.img>        重新打包 vendor_boot
fstool payload info <payload.bin>             OTA payload 头 + 分区清单
fstool payload list <payload.bin>             列出 payload 内分区
fstool payload extract <p.bin|ota.zip> -p <part> -o <file>   提取分区镜像（全量）
fstool payload apply <p.bin> -p <part> [--old <old.img>] -o <file>   应用增量 op
```

## 3. 构建与验证

```bash
rustup toolchain install nightly
rustup target add x86_64-pc-windows-msvc
cargo test --target x86_64-unknown-linux-gnu
cargo clippy --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
cargo check --target x86_64-pc-windows-msvc
```

回归状态：**`cargo test` 与 `cargo clippy --all-targets -- -D warnings` 均通过**。

所有解码器均用外部权威工具交叉验证，不依赖自圆其说：Python `zlib` / `bz2` / `lzma` / `zstandard` / `xxhash`、`openssl` + `cryptography`、GNU cpio 2.15、`erofs-utils 1.9.4`、按 AOSP proto 生成的 payload 与 Python `zipfile`。见 `tests/*_external.rs` 与 `tests/fixtures/`。

**真机镜像回归**：现场 32MB boot（v4 + lz4-legacy ramdisk）与 9MB boot（v0 + gzip）解包成功；v4 lz4-legacy 镜像改 cmdline → repack → 再解包，kernel 20MB 与 cpio 2.1MB 字节完全一致。

### ext4 × fscrypt：原始字节名与按 inode 寻址

fscrypt（FBE）加密目录里文件名是**任意二进制**，无法用 `String` 路径表达。本仓只负责
**把原始字节原封不动交给调用方**，密码学（CTS / XTS / HKDF）由上层工具负责，本仓不含任何加解密实现。

| API | 说明 |
|---|---|
| `Entry::raw_name()` | 目录项 `d_name` 原始字节（`name` 仍是 lossy 展示值） |
| `FsReader::raw_name(ino)` | 按 inode 反查原始名（ext4 无父指针，内部建 inode→name 映射并缓存） |
| `FsReader::xattr_by_inode(ino, name)` | 按 inode 取 xattr |
| `FsReader::read_by_inode(ino)` | 按 inode 读内容 |
| `FsReader::fscrypt_context_by_inode(ino)` | 取**完整** policy context 原始字节（v1 28B / v2 40B），见 `crypto::fscrypt_policy` |
| `FsReader::fs_uuid()` | `s_uuid`（超块 0x68），`IV_INO_LBLK_64/32` 的 per-mode key 派生必需 |
| `FsReader::read_inode_data_units(ino)` | 按 `ee_block` 精确映射逻辑块，返回 `(lblk, bytes, is_zero)`；hole / unwritten 标 `is_zero=true` |

fscrypt policy 的扩展属性名是 `c`、name index 是 **9**（`crypto::fscrypt_policy` 常量，已用单测锁定）。

## 4. 已知边界（明确拒绝，非静默错误）

- payload 补丁 op（BROTLI_BSDIFF / PUFFDIFF / ZUCCHINI / LZ4DIFF_*）
- erofs：extent index（EXTENTS）布局
- 压缩写侧覆盖 lz4（block / legacy / frame）、gzip、xz（LZMA2）、zstd（raw/RLE block，不做熵编码）；bzip2 仍只有解压
- **zstd 解压的 Huffman literals 路径存在已知缺陷**：Python zstandard 生成的 30 个样本中 17 个解出的内容与原文不一致（长度正确、字节错）。当前只保证 raw/RLE literals 正确；关键数据请用 `zstd -t` 交叉验证。该问题已在跟进，未修复前不要依赖 zstd 解压做数据恢复
- bzip2 randomized、xz 非 LZMA2 过滤器、ZIP 多磁盘 / 其他压缩法、sparse minor > 1

设计原则：**明确报错优先于静默产出错误数据**。

## 5. 更多资料

- `RESEARCH.md`：官方固件下载渠道、格式规范链接、技术要点、验证方法论。
- `examples/verify_real_boot.rs` / `verify_real_ota.rs`：真机 boot / OTA 验证入口。
