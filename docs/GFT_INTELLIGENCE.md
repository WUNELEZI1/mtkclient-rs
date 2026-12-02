# GeekFlashTool 研究报告情报对照（对 mtkclient-rs 可用部分）

> 来源：`geekflashtool_研究报告_20261130`（同源性分析 + 动态脱壳 + 动态逆向 + GeekFlashCore 源码）。
> 本文只记录**对 mtkclient-rs 有实际参考价值**的交叉核验结果，不复制任何第三方代码。
> 分析日期：2026-12-02。

## 1. 结论：payload blob 同源，已确认

GeekFlashCore（AGPL-3.0）内嵌 7 个来自 Penumbra 的 payload，其中 **3 个与本工程 `src/exploit/heapbait/blobs/` 下的文件 SHA256 完全一致**——说明两边用的是同一批二进制：

| payload | 本工程 | GeekFlashCore | SHA256 一致 |
|---|---|---|---|
| `sla_xml.bin` (232B) | ✅ | ✅ | ✅ `35690b4a…` |
| `hakujoudai.bin` (29316B) | ✅ | ✅ | ✅ `53a43dd2…` |
| `extloader_v6.bin` (1204B) | ✅ | ✅ | ✅ `ab2c6477…` |
| `brom_defuse.bin` (1668B) | ❌ 缺失 | ✅ | — |
| `extloader_v5.bin` (66B) | ❌ 缺失 | ✅ | — |
| `da_x.bin` (33632B) | ❌ 缺失 | ✅ | — |
| `da_xml.bin` (115612B) | ❌ 缺失 | ✅ | — |

**增量价值**：报告包里 `reverse/GeekFlashCore/src/GeekFlashCore.Protocol.Mtk/Exploits/Resources/Payloads/` 下的 7 个 bin 与本工程 blob 同源，可安全取用缺失的 4 个（见第 3 节对应关系）。原始出处 shomykohai/mtk-payloads，AGPL-3.0/GPL-3.0，报告已附许可证文本。

## 2. 策略 → 资源映射（来自 GeekFlashCore `dependencies.json`）

GeekFlashCore 把 4 种 exploit 策略与所需资源显式建模，本工程的策略覆盖如下：

| 策略 | 所需资源 | 本工程现状 |
|---|---|---|
| **LineCode** | `brom_defuse` + `extloader_v5` | `bypass_security.rs` 走动态 sdata payload，非此套；两资源缺失 |
| **Carbonara** | `extloader_v6` + `sla_xml` | `exploit/carbonara/` 已实现；✅ 两资源齐备 |
| **HeapBait** | `hakujoudai` + `extloader_v6` + `sla_xml` | `exploit/heapbait/` 已实现；✅ 三资源齐备 |
| **Unfused** | `extloader_v6` + `sla_xml` | 未单独建模；资源齐备 |

**判断**：本工程已集中实现 Carbonara/HeapBait 两条主力策略，资源齐备；LineCode/Unfused 是潜在的覆盖缺口，但属于"是否要新增策略"的产品决策，不是 bug。

## 3. BROM 命令目录交叉核验（已一致）

GeekFlashCore `MtkBromCommand.cs` 的 60+ 命令与本工程 `src/transport/wire.rs` + `src/preloader/` 的常量对照，核心命令码一致：

| 命令码 | 名称 | 本工程位置 |
|---|---|---|
| `0xFD` | GET_HW_CODE | `wire.rs::BROM_GET_HW_CODE` |
| `0xFE` | GET_BL_VER | `preloader/brom_init/` |
| `0xFF` | GET_BROM_VER | `preloader/brom_init/` |
| `0xFC` | GET_HW_SW_VER | `preloader/brom_init/` |
| `0xD8` | GET_TARGET_CONF | `preloader/brom_init/` |
| `0xD7` / `0xD5` | SEND_DA / JUMP_DA | `preloader/brom_io.rs` |
| `0xA2` | READ16 | `preloader/brom_reg_access.rs` |
| `0xE7` / `0xE1` | SOC_ID / ME_ID | `preloader/brom_io.rs` |

响应码：`0x5A` ACK / `0xA5` NAK / `0x69` Continue / `0x96` Stop。握手 `a0 0a 50 05`→逐字节取反应答，大端多字节字段——与本工程实现一致，**无需改动**。

## 4. 芯片表增量线索

报告 `NOTICE-MTK.md` 记录了 GeekFlashCore 从 `shomykohai/acon` 采纳了 SoC MMIO 表（uart0/toprgu/hacc/tzcc/ssr 基址 + hwcode 映射），**包含 mtkclient 缺失的较新 SoC**。

本工程 `src/system/chips_generated.rs` 由 mtkclient `brom_config.py` 生成，共约 87 条芯片记录。若后续要补齐新 SoC，可参考报告包内 `GeekFlashCore.Protocol.Mtk.Abstractions/` 的芯片目录（需人工核对字段语义，不做机器复制）。

## 5. 协议行为权威参考路径（NOTICE-MTK.md）

报告精确列出了 GeekFlashCore 交叉核对过的 mtkclient/penumbra 路径，可作为本工程对应模块的"行为对拍清单"：

- **BROM**：`Library/mtk_preloader.py`、`config/brom_config.py`、`config/mtk_config.py`（echo/status/checksum、watchdog 寄存器）
- **DA 配置**：`Library/DA/mtk_da_handler.py::configure_da`、`daconfig.py`
- **Legacy/XFlash/XML**：`Library/DA/{legacy,xflash,xml}/*_lib.py`
- **seccfg / SEJ**：`Library/Hardware/seccfg.py`、`hwcrypto_sej.py`
- **penumbra**：`core/src/da/dafile.rs`、`da/{xflash,xml}/{cmds,da_protocol,exts}.rs`、`exploit/mod.rs`

这些与本工程 `da/`、`exploit/`、`security/seccfg/`、`security/sej.rs` 一一对应，可用于逐行为复核。

## 6. 明确不采纳的部分

- 报告的 **GeekFlashTool GUI / NativeAOT exe** 逆向成果：本工程是 CLI 库，无 GUI，不相关。
- 报告的 **payload 落地到设备** 的利用算法细节：本工程只做 host 侧协议，遵守同一合规边界（仅供学习研究）。
- "重建完整 C# 源码"：报告已论证不可行（NativeAOT 无 IL/BSJB 元数据），与本工程无关。

## 7. 可选的后续动作（未执行，需决策）

1. 若补齐 LineCode 策略：从报告包取 `brom_defuse.bin` + `extloader_v5.bin`（4 个缺失 payload 的子集），按 AGPL-3.0 保留出处声明。
2. 若补新 SoC：对照 GeekFlashCore 芯片目录人工增补 `chips_generated.rs`（注意该文件头注明"Do NOT edit manually"，应同步改生成脚本）。
3. 本报告原始材料在 `/workspace/geekflashtool_研究报告/`。
