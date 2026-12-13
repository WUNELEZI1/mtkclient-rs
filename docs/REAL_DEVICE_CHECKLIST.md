# 真机验证清单（需 MT6768 / eMMC 设备）

> 工程侧所有离线能做的都已验证（616+ 单测、合成镜像端到端、交叉编译）。
> 本文只列**必须真机**的两项，按此清单操作即可直接判定成功/失败，不伪造任何 POC。
> 生成日期：2026-12-04，对应 HEAD 见 `git log`。

## G2 — userdata 离线解密端到端

### 目标
确认门1（块层 dm-default-key XTS）在**真实加密 userdata 镜像**上能解出明文 ext4，
而非仅在合成镜像上成立。门2（fscrypt FBE 明文）本清单不覆盖——它还需 fs_toolkit-rs
的 raw name 钩子 + 真机 CE/DE key，由 fs_toolkit-rs 侧补齐后接入。

### 需采集的输入（设备上，只读）
1. **加密 userdata 镜像**：`dd if=/dev/block/... of=/sdcard/userdata_enc.img`（或已有 dump）。
   - 必须是**块层加密后**的原始镜像（dm-default-key 之上），不是已挂载的明文。
2. **metadata key 相关 blob**（`/metadata/vold/metadata_encryption/key/` 下）：
   - `encrypted_key`、`keymaster_key_blob`、`secdiscardable`、`stretching`、`version`（若有）。
   - 采集命令示例：`tar -cf /sdcard/mk.tar .`（在该 key 目录内）。
3. **fstab**（判加密参数，可选但建议）：`cryptinfo boot` 或从 boot 镜像 ramdisk 取 `fstab.*`。

### 离线解出 64B metadata key（在 PC 上）
离线链：soft-keymaster AES-256-GCM unwrap → `fscrypt\0` HKDF-SHA512 →
key identifier → 得到 64 字节 XTS key。相关原语在 `src/crypto/fscrypt.rs`，
分诊用 `cryptinfo metadata <dir>`。命令：
```
mtkclient-rs cryptinfo metadata <mk.tar 解包目录>
```
输出应显示 `structurally_valid = true`；若 false，先核对 blob 是否采全。

### 跑门1 解密浏览
```
mtkclient-rs cryptinfo userdata <userdata_enc.img>          # 先看 fscrypt 标志/块大小分诊
mtkclient-rs fs_shell userdata info <userdata_enc.img> --key <64字节hex>
mtkclient-rs fs_shell userdata ls   <userdata_enc.img> --key <64字节hex> /
```

### 判定标准
- **成功**：`info` 输出明文 ext4 几何（`block_size=4096 / inode_size=256` 等合理值），
  `ls /` 列出真实目录项。
- **失败/防御**：错误 key 会触发 superblock magic 不匹配**硬错误**（不静默产出垃圾）——
  这是预期行为，说明绝对防御生效。若正确 key 仍 magic 不符，检查：
  (a) key 是否为 64 字节 XTS（两个 32B half 不能相同）；
  (b) 镜像是否含分区起点偏移（需要时 `xts_io` 的 `base_sector` 支持）；
  (c) 扇区大小是否 512（默认，dm-crypt 通常如此）。
- 输出里会**明确标注门2 未接入**：看到的是 fscrypt 密文文件名/内容，属正常。

## G7 — heapb8 成功路径

### 目标
验证 `HeapBait::plan()` 的成功路径（真实 DA2 的字符串 xref / 寄存器值动态定位），
并把 registry 里 `heapbait` 从 `InProgress` 升到 `Adapted`。当前只有防御拒绝路径被离线测过。

### 需采集的输入
1. **真实 DA1 与 DA2 二进制**（从设备 handshake/下载阶段取得，非合成 fixture）。
   - DA2 必须是**未加固**版本（不含 `Dest XML file name buffer overflow` 等 5 条 protection pattern）。
2. **DA2 加载地址** `--addr`、**UART 基址** `--uart`、**hw_code** `--hw-code`（能从 DA 元数据取就取）。

### 离线跑编排
```
mtkclient-rs heapb8 <da1.bin> <da2.bin> [--addr 0x...] [--uart 0x...] [--hw-code 0x...]
```
- 若 DA2 加固：预期硬拒绝（`Protected`），属正确防御，不是失败。
- 若 DA2 可用：应输出 `HeapBaitPlan`（shellcode 大小、补丁块数、sled/DA2 地址），
  且 `warnings` 中明确"设备侧堆溢出效果需真机对拍"。

### 真机下发（仅在确认对目标设备写入时）
```
mtkclient-rs --exploit heapb8 ...   # 走 XmlSession::run_heapbait() 五阶段
```
- XML 帧级时序已仿真，但**设备侧堆整形/越界写效果未仿真**。
- 成功后才把 `exploit/registry/entries.rs` 的 `heapbait` 状态改为 `Adapted` 并提交。
- 若设备无效果/崩溃，保持 `InProgress`，如实记录，不改状态。

### 判定标准
- 编排成功 + 真机下发有预期效果 → 升 `Adapted`。
- 任一环节不符 → 保持现状，不伪造 POC（工程铁律）。

## 共同原则
- 所有真机动作前用 `--sim` 仿真预设确认命令序列不死锁。
- 绝对防御优先：大小/哈希/长度不符一律中止，严禁静默截断或猜测。
- 这两项完成后，把结果回填 `docs/GAP_INVENTORY.md` 与 `docs/ROADMAP.md`。
