# 规范 vs 现有实现：三处冲突的实证结论（2026-12-04）

> 依据：用户上传的 `MTK_USERDATA_DECRYPT_SPEC.md`（bootrom 版，来自 `udecrypt.c` 实测）
> 与 mtkclient-rs 现有代码的逐项对照。**全部结论有 oracle 或源码支撑，不凭记忆。**

## 结论速览

| # | 分歧点 | 规范说法 | 现有代码 | 实证结论 | 处理 |
|---|---|---|---|---|---|
| 1 | CTS 变体 | filenames mode 4 = CBC-CS3 | `cts` crate `CbcCs1`（旧） | **旧结论错：CS1 块对齐不交换，内核 CS3 无条件交换最后两块；`CRYPTO_nistcts128` 是 CS1 不是 CS3** | 已改代码：`CbcCs1` → `CbcCs3`，用 OpenSSL 3.0 `ctsMode=CS3` 权威向量重验 |
| 2 | dm data unit | 4096，IV=LE64(offset/4096) | 默认 512 扇区 | 规范对：真机 metadata encryption 用 4096 | CLI 默认改 4096，保留 `--sector-size` |
| 3 | policy xattr | `"c"`，index 9 | 笔记写 `security.c`(index 6) | 规范对：内核 `FSCRYPT_XATTR_NAME="c"` + `EXT4_XATTR_INDEX_ENCRYPTION=9` | 按 `"c"/9` 实现 |

---

## 1. CTS 变体（最关键，解错则文件名全乱码）

### 旧结论（2026-12-04，已被推翻，保留作教训）
旧文档断言 "`CbcCs1` 就是标准 CS3 / `CRYPTO_nistcts128`，保持不动"。
该结论**错误**，根因是把 `CRYPTO_nistcts128` 误当成 CBC-CS3。

### 修正实证（2026-12-05）
用 OpenSSL 3.0 **EVP** API `EVP_aes_256_cbc_cts()` + `ctsMode` 参数现场生成权威向量
（key=0x11×32、iv=0、plaintext=00 01 02 …），让 `cts` crate 的 `CbcCs1`/`CbcCs3`
分别解密。关键分水岭是**块对齐多块**：

```
len=32 (2 块, 块对齐):
  openssl CS1 = 2169e247895c0845fddb880601db44 137c99f331cab06c306d3697c81e454d
  openssl CS3 = 137c99f331cab06c306d3697c81e454d 2169e247895c0845fddb880601db445c
                                                   ↑ 最后两块交换
```

- 旧代码 `/crypto/cts.rs` 的 32B 向量是 `2169e247…454d…`（未交换）= **CS1**。
- 内核 fscrypt 的 `cts(cbc(aes))` 是 **CBC-CS3**（kernel commit `ecd6d5c9`
  "document NIST standard status" 明确：kernel 的 cts = CBC-CS3；RFC 3962/Kerberos
  同样无条件交换最后两块）。
- openssl `CRYPTO_nistcts128` = NIST SP 800-38A 原版 = **CS1**（块对齐不交换），
  **不是** CBC-CS3；旧文档把它当 CS3 是根本性误判。
- crate `CbcCs3` 逐字节匹配 openssl `ctsMode=CS3`（9 组 16..80 向量全中）。

### 结论（现行）
- 已把 `crypto/cts.rs` 从 `CbcCs1` 改为 **`CbcCs3`**，并用 OpenSSL 3.0 `ctsMode=CS3`
  的权威向量（16/17/31/32/33/48/64/65/80）替换测试，5/5 全绿。
- 影响范围：**所有 ≥2 块（≥32 字节）的文件名**，包括 32/48/64 字节这种整块的——
  CS3 对整块也交换最后两块，CS1 不交换。旧实现会把这些文件名全解错。
- 16 字节单块仍走普通 CBC（内核 `crypto/cts.c` 的 `nbytes == bsize` 特判），无 padding。

### 附注（正确生成向量的方式）
直接调低层 `CRYPTO_nistcts128_encrypt` 需把 `EVP_CIPHER_CTX*` 强转 `cbc128_f`，
签名敏感、实测 core dump。改用高层 **EVP fetch + `OSSL_CIPHER_PARAM_CTS_MODE`**
参数（`oracle.c`）干净且确凿；CS1/CS3 两组同时输出以交叉验证。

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
