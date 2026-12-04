# 规范 vs 现有实现：三处冲突的实证结论（2026-12-04）

> 依据：用户上传的 `MTK_USERDATA_DECRYPT_SPEC.md`（bootrom 版，来自 `udecrypt.c` 实测）
> 与 mtkclient-rs 现有代码的逐项对照。**全部结论有 oracle 或源码支撑，不凭记忆。**

## 结论速览

| # | 分歧点 | 规范说法 | 现有代码 | 实证结论 | 处理 |
|---|---|---|---|---|---|
| 1 | CTS 变体 | filenames mode 4 = CBC-CS3 | `cts` crate `CbcCs1` | **`CbcCs1` 就是标准 CS3 / openssl `CRYPTO_nistcts128`** | 不改代码，命名差异 |
| 2 | dm data unit | 4096，IV=LE64(offset/4096) | 默认 512 扇区 | 规范对：真机 metadata encryption 用 4096 | CLI 默认改 4096，保留 `--sector-size` |
| 3 | policy xattr | `"c"`，index 9 | 笔记写 `security.c`(index 6) | 规范对：内核 `FSCRYPT_XATTR_NAME="c"` + `EXT4_XATTR_INDEX_ENCRYPTION=9` | 按 `"c"/9` 实现 |

---

## 1. CTS 变体（最关键，解错则文件名全乱码）

### 实证方法
现有 `crypto/cts.rs` 内已有 5 组权威向量（注释标注来自 openssl `CRYPTO_nistcts128`，
key=0x11×32、iv=0、openssl 实测密文），且当前测试全绿。用一个临时探针让 `cts` crate 的
**`CbcCs1` 和 `CbcCs3` 分别解密同一批权威密文**，看谁还原出明文：

```
len   CbcCs1  CbcCs3
16B   MATCH   no
17B   MATCH   no
20B   MATCH   no
32B   MATCH   no
48B   MATCH   no
```

### 结论
- **openssl `CRYPTO_nistcts128` = NIST SP 800-38A CTS = 规范所说 CBC-CS3**，
  其密文只有 `cts` crate 的 **`CbcCs1`** 能还原，`CbcCs3` 5/5 全错。
- 即 **`cts` crate 的命名与标准术语相反**：crate 的 `CbcCs1` 实现的是标准 CS3/nistcts
  语义。现有代码选 `CbcCs1` 是**正确的**，规范的"CBC-CS3"描述与之一致。
- 这是命名差异，不是算法分歧。**保持 `CbcCs1` 不动。**
- 附：`crypto/cts.rs` 对 16 字节输入走普通 CBC 单块（内核 `crypto/cts.c` 的
  `nbytes == bsize` 特判），也已包含在这些向量里验证。

### 附注（尝试过但废弃的路径）
尝试用 ctypes / C 直接调 openssl 3 的 `CRYPTO_nistcts128_encrypt` 现场生成向量，
但该低层函数在 openssl 3 内部把 `EVP_CIPHER_CTX*` 强转为 `cbc128_f` 函数指针，
签名敏感、易段错误（实测 core dump）。最终改用"已有权威向量 + crate 双变体交叉解密"
的判据，更干净且同样确凿。

---

## 2. 块层 dm-default-key data unit

### 规范
- AES-256-XTS，data unit = **4096 字节**（固定，与 fs 块大小无关）。
- IV = 16 字节 = `LE64(dun)`，`dun = 字节偏移 / 4096`。

### 现有代码
- `crypto/xts_io.rs` 的 `XtsBlockReader` 把 `sector_size` 做成参数（默认常量 512），
  tweak = `base_sector + offset / sector_size`，`get_tweak_default` 生成 `LE64` 小端 tweak。
- 之前用合成镜像 + 512 扇区加密做的端到端验证是**自洽但用了非真机参数**。

### 结论与处理
- 规范对：Android metadata encryption（`dm-default-key`）标准 data unit 是 4096。
- `fs_shell userdata` CLI 默认改为 **4096**（`DEFAULT_DM_SECTOR_SIZE`），
  保留 `--sector-size <n>` 供旧 fixture / 非标准设备覆盖。
- 现有合成测试 fixture 是 512 加密的，通过 `browse_decrypted_userdata`（内部显式 512）
  保持零回归；CLI 走 4096 的 `_ex` 路径。

---

## 3. fscrypt policy xattr 名与索引

### 规范
- xattr 名是**单字节 `"c"`**，`e_name_index = 9`（`EXT4_XATTR_INDEX_ENCRYPTION`）。
- ibody magic `0xEA020000` 在 `inode + 128 + i_extra_isize`；
  `e_value_offs` 基准是 IFIRST（`ibody_header + 4`）；外部块在 `i_file_acl_lo`(0x68)。
- v2 policy = 40 字节，nonce 在 `value[24..40]`，key_identifier 在 `value[8..24]`。

### 现有代码 / 历史笔记
- `fskit/fscrypt_resolver.rs` 注释写 `security.c`(index 6) —— **错误**。
- fs_toolkit-rs 的 `xattr_full_name` 只映射 1/6/4/7，index 9 会走 `_ => suffix`，
  即返回裸 `"c"`，与规范一致（值可用 `xattr(path,"c")` 读到）。

### 结论与处理
- 规范对（且与内核 `include/uapi/linux/fscrypt.h` 一致）：`FSCRYPT_XATTR_NAME="c"`，
  index = 9（`EXT4_XATTR_INDEX_ENCRYPTION`），不是 `security.` 命名空间。
- 新实现的 `crypto/fscrypt_policy.rs` 按 `"c"`/`9` 解析，含 inline 与外部 xattr 块两种路径。

---

## 落地清单（本轮已做）

| 文件 | 内容 |
|---|---|
| `crypto/fscrypt_policy.rs` | v1/v2 policy 解析 + `"c"` xattr(inline/external) + 绝对防御，14 测试 |
| `crypto/fscrypt_io.rs` | identifier 选 key + IV(flags 分支) + filename CTS 去 padding + content XTS，14 测试（含完整门2 调用链） |
| `partition/explorer/ext4.rs` | `parse_dir` 保留 `name_raw` 原始字节 + `read_inode_fscrypt_policy`，2 测试 |
| `ops/fsshell.rs` | `fs_shell userdata ... --fbe-key <hex64> [--sector-size <n>]` 真正解明文文件名/内容；CLI 默认 4096 |
