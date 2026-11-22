# Heapbait 算法实现说明（Phase 2.5）

## 查证来源

`bkerler/mtkclient` `Library/Exploit/heapbait.py`（2026-11-22 抓取核对）。
本项目 `src/exploit/heapbait/mod.rs` 实现其中的**纯静态可验证部分**。

## 算法要点（上游对照）

| 环节 | 上游 Python | 本项目 Rust | 状态 |
|---|---|---|---|
| 架构判定 | `entry=int.from_bytes(da2[4:8],'little'); is_arm64 = entry & 0xF0 == 0xC0` | `detect_arch()` | ✅ 实现 + 单测 |
| 已修补判定 | DA2 含 `Dest XML file name buffer overflow` → 不可用 | `is_patched()` / `PATCHED_MARK` | ✅ 实现 + 单测 |
| SLA patch | `da2.find(b"DA.SLA\0ENABLED")` → 改写 `b"DA.SLA\0DISABLE"` | `locate_patch_points()` / `sla_disable_patch()` | ✅ 实现 + 单测（等长校验） |
| register 判定 | `b"mot_sec" in da2` → call_func(secure_cmds) | `should_register` 字段 | ✅ 实现 + 单测 |
| force-return | `archtools.force_return(...)`（arm64/arm32 NOP/RET 序列） | `force_return_bytes()` = RET(0xD65F03C0)/BX-LR(0xE12FFF1E) | ✅ 实现 + 单测 |
| 命令构造 | `create_cmd("EXP-PATCH-MEM"/"EXP-CALL-FUNC", "1.0", {...})` | `cmd_exp_patch_mem()` / `cmd_exp_call_func()`（复用 `da::xml::cmd::create_cmd`） | ✅ 实现 + 单测 |

## 明确未接线（绝不伪造）

heapbait 真正跑通还需要三样本项目没有的东西：

1. **XML DA 会话通道**：把 `EXP-PATCH-MEM` / `EXP-CALL-FUNC` 命令发给 V6 设备并读回响应。
   `src/da/xml/` 有协议帧与部分 handler，但没有把这两个 exploit 命令接进会话层。
2. **匹配 DA2 的 shellcode blob**：上游依赖 `payloads/heapbait_arm64.bin` / `heapbait_arm.bin`
   以及针对具体 DA 版本硬编码的 shellcode 地址（自检里写死 `0x44c6a580` 等）。本项目无这些 blob。
3. **动态地址解析**：上游 `extract_params()` 通过反汇编 DA2（找 `Enter 2nd-DA` 字符串引用、
   回溯 BL 定位 heap_init 等）得出 patch 地址。本项目不做反汇编，故不产出这些地址——
   避免编造可用 POC。

因此 `heapbait::run()` 明确返回 `ExecutionNotWired`，registry 中 heapbait 仍为
`InProgress`、不进自动规划。这是「按原理实现大概」与「绝对防御、不造假」的平衡：
算法骨架与 XML 命令构造已真实落地并单测覆盖，执行层留给具备真实设备/DA 的环境接线。

## 已知上游自检常量（仅参考，非通用）

上游 `self_test()` 对两组 DA 断言了硬编码地址（arm64: shellcode=0x44c6a580,
sled=0x5000000, dpc=0x400636a4 ...；arm32: shellcode=0x44c6a580, sled=0x5000000,
dpc=0x400636a4 ...）。这些**绑定具体 DA 版本**，不可当作通用常量使用，故只记录不编码。
