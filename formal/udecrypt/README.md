# UDecrypt：fscrypt / MTK userdata 解密流程的 Lean4 模型

本包是 `udecrypt.c`（MTK userdata 离线解密工具）配套的**性质级数学模型**，
用 Lean4 形式化并用机器检查证明。它证明的是**模式构造与分层组合的正确性**
（可逆性、IV 单射、块映射、目录操作、流水线还原），而不是 C 代码的逐行
refinement，也不包含密码学原语的实现或安全归约。

## 环境与构建

需要 Lean4 v4.36.0（`lean-toolchain` 已锁定），可通过 elan 安装：

```bash
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh -s -- -y
export PATH=$HOME/.elan/bin:$PATH
cd lean
lake build          # 无外部依赖，build 产物写入 .lake/
```

预期输出：`Build completed successfully (16 jobs).`，无 warning、无 `sorry`。
当前共 43 条定理；`#print axioms` 只出现 `propext`/`Quot.sound`/`Classical.choice`。

## 目录结构

| 文件 | 内容 |
|---|---|
| `UDecrypt.lean` | 入口，导入下列全部模块 |
| `UDecrypt/Basic.lean` | 字节/块/列表助手，XOR 群性质，长度前缀编码可逆 |
| `UDecrypt/Cipher.lean` | XTS、CBC-ESSIV、流密码、HBSH（Adiantum/HCTR2）、CBC-CS3 两块 |
| `UDecrypt/IV.lean` | `Flags` 与 plain / DIRECT_KEY / INO_LBLK_64 / INO_LBLK_32 的 IV 构造 |
| `UDecrypt/KDF.lean` | AEAD 软密钥封装、HKDF 上下文常量、key identifier、上下文分离假设 |
| `UDecrypt/Ext4.lean` | extent 查找（含 unwritten）、目录项查找/插入/删除 |
| `UDecrypt/Pipeline.lean` | 元数据层与内容层的组合、整条解密流水线 |

## 主要定理

- `bxor_cancel` 等：XOR 消去律，是各模式可逆性的基础。
- `xts_correct`：`xtsDec ∘ xtsEnc = id`。
- `cbc_correct`：CBC-ESSIV 链式可逆。
- `streamXor_invol`：计数器流加密自逆。
- `hbsh_correct`：Adiantum / HCTR2 共用的 HBSH 结构可逆。
- `cts2_correct`：文件名 CBC-CS3（两块全块情形）可逆。
- `makeIV_plain_inj`、`makeIV_direct_inj`、`makeIV_ino64_inj`：各 flag 下 IV 单射。
- `makeIV_ino32_index_form`：IV_INO_LBLK_32 的 index 是 `(hash(ino)+lblk) mod 2^32`
  （与内核 v6.6 一致）；**刻意不声明单射**——该模式把两个字段相加取模，
  本就不单射，区分 inode 依赖 per-inode key 而非 IV。
- `makeIV_direct_ino_irrel`：DIRECT_KEY 的 IV 与 inode 号无关。
- `unwrapThenDecrypt_wrap`：软密钥解包后接恒等层可还原密钥。
- `contentsContext_*`：HKDF 上下文 1/2/3/4/6 与策略 flag 的对应。
- `ContextSeparated` / `subkeys_differ`：上下文分离作为显式 PRF 假设。
- `extLookup_hole`、`extLookup_some_witness`、`extLookup_in_range`：
  空洞、命中物理区间、边界。
- `extents_separated_disjoint`、`extLookup_unique_of_separated`：区间分离 ⇒ 映射唯一。
- `dirRemove_insert`、`dirLookup_insert`、`dirLookup_remove_other`：目录操作一致性。
- `cryptoPipeline_roundtrip`、`cryptoPipeline_dec_order`：加密 content→meta，
  解密 meta→content，且整体可逆。
- `Layer.comp_assoc`、`Layer.comp_correct`：分层组合的结合律与通用正确性，
  覆盖混合内容层（stream/CBC/HBSH）而非仅 XTS+XTS。
- `FilenamesAligned` / `aligned_filename_two_blocks`：文件名 CTS 的对齐纪律，
  说明 `cts2_correct` 的"两块全块"前提。

## 公理检查

对关键定理执行 `#print axioms`，只出现 `propext`、`Quot.sound`、
`Classical.choice`（`omega`/decide 所需）。没有 `sorryAx`，也没有自定义公理。

## 建模边界

1. AES / XChaCha12 / NH / Poly1305 / POLYVAL / GHASH / SipHash 是带逆律的
   **接口参数**，证明不覆盖其实现正确性。
2. AEAD 的 `unwrap∘wrap` 正确性、HKDF 的上下文分离是**显式密码学假设**。
3. 未建模：XTS 的 K2 与初始 tweak、CBC-ESSIV 的 salt 派生、文件名尾部 NUL 截断、
   任意尾长 CTS、ext4 多级 index extent / htree / journal replay / inline xattr、
   v1 key descriptor、目录块内顺序与链接计数、`Flags` 非法组合。
4. 因此本模型与 C 实现是**性质级对应**，不能据此声称实现级等价。

## 与实现的对应关系

模型与 `udecrypt.c` 的对应点已在上一轮审查中逐项核对，主要包括：
`xts_decrypt_unit`、`cbc_decrypt`、`adiantum_crypt`、`hctr2_*`、`w_content_iv`、
`fscrypt_iv_name`、`fctx_derive_fname_key`/`fctx_derive_contents_key`、
`ext_map_depth`（含 unwritten）、`dir_load`/`w_dir_*`、`fdec_block` 的解密顺序。
