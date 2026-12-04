# mtkclient-rs 剩余缺口清单（2026-12-04）

> 核对口径：源码逐项 grep 验证。
> 分类标准：**A = 纯工程侧可离线推进**（无需真机）；**B = 需真机数据/设备**；
> **C = 需外部依赖就位**（用户的大 fs crate / fs_toolkit-rs 改动）；**D = 已取消或已冻结，不建议动**。
>
> **2026-12-04 进展**：按用户指示"除 fs 相关外全部开始"，已完成 **G3 / G8 / G9**，
> 并为 **G2 / G7** 备好真机验证手册（`docs/REAL_DEVICE_CHECKLIST.md`）。
> **G1 / G4 / G5 / G6 属 fs 相关，按用户指示跳过**（在 GitHub 端 fs_toolkit-rs 补齐）。

## 总览

| 编号 | 缺口 | 分类 | 现状 | 结果 |
|---|---|---|---|---|
| G1 | userdata 门2 fscrypt 明文 | C+B | stub 契约就位，未接真 key | **跳过（fs 相关，用户在 fs_toolkit-rs 补）** |
| G2 | 真机 userdata 全盘端到端 | B | 仅合成镜像验证过门1 | **已备真机手册，待设备** |
| G3 | 补齐 4 个缺失 payload | A | 4 个 bin 已入库 + SHA256 清单 | ✅ **完成**（`37f518d`） |
| G4 | sparse 写入链路接线 | A | `sparse.rs` 能展开，未接 `ops::write` | **跳过（fs 相关）** |
| G5 | lunpack/lpack 命令层 | C | `dynpart/` 仅 16 行 stub | **跳过（fs 相关）** |
| G6 | explorer erofs 支持 | D | 未移植，与 shell 架构冲突 | 不建议动 |
| G7 | heapb8 成功路径 + 设备下发 | B | 编排已接线，防御路径已测 | **已备真机手册，待设备** |
| G8 | Windows x64 交叉编译复验 | A | 本轮沙箱 nightly 缺 std target | ✅ **完成**（rsproxy 装 target，`RC=0`） |
| G9 | blobs AGPL 许可证合规 | A | `blobs/` 当前为空 | ✅ **完成**（`ed0d474`，NOTICE + AGPL 全文） |

---

## A 类：可立即离线推进

### G3 — 补齐 4 个缺失 payload（最高性价比）

- **事实**：GFT 报告包 7 个 payload 与本工程 blob 同源（3 个 SHA256 一致）。报告包里已存在
  `brom_defuse.bin` / `extloader_v5.bin` / `da_x.bin` / `da_xml.bin` 四个文件。
- **路径**：`/workspace/geekflashtool_研究报告/reverse/GeekFlashCore/src/GeekFlashCore.Protocol.Mtk/Exploits/Resources/Payloads/`
- **动作**：纳入 `blobs/` + 注册表 + 出处声明（AGPL-3.0，文档已备）。`LineCode` 策略需
  `brom_defuse + extloader_v5`，补齐后可真正进 registry 规划。
- **风险**：低。纯资源与注册，无算法改动。

### G4 — sparse 写入链路接线

- **事实**：`partition/sparse.rs`（Phase T-D）能展开 sparse 镜像，但写分区时自动检测 sparse
  并展开**未接入** `ops::write`（grep 确认 write.rs 无 sparse 引用）。
- **动作**：写入前检测 sparse magic → 展开 → 走现有写链路；保持绝对防御（CRC/长度不符中止）。
- **风险**：中。属高危写路径，必须先在 SimSession 用合成 sparse 镜像测试通过再接线。

### G8 — Windows x64 交叉编译复验（低价值）

- **事实**：ROADMAP 多轮记录"通过"，但本轮沙箱 nightly 缺 Windows std target、联网下载卡住，
  未能复验。本轮改动为纯 Rust、无跨平台代码。
- **动作**：换有 target 的环境跑 `cargo check --target x86_64-pc-windows-msvc`。

### G9 — blobs 许可证合规

- **事实**：`blobs/` 当前为空（无文件），但 T-B 提交曾引入 AGPL 背景 blob；补齐 G3 后需重新评估。
- **动作**：闭源/商业分发前，逐 blob 标注出处与许可证，保留 NOTICE。

---

## B 类：需真机（工程侧只能备好编排）

### G2 — 真机 userdata 全盘端到端（最终验证）

- **现状**：门1 用合成加密 ext4 镜像经 CLI 实测——正确 key 解出 superblock/目录，错误 key
  触发 magic 不匹配硬错误。但**MT6768 dump 的真实加密 userdata 未跑过**。
- **需你提供**：加密 userdata 镜像 + 已解出的 64B metadata key。
- **命令**：`fs_shell userdata info <img> --key <hex>`（先确认门1），再推进门2。

### G7 — heapb8 成功路径

- **现状**：`--exploit heapb8` 已进 AppConfig，离线 `heapb8 <da1> <da2>` + orchestrate 决策链可用，
  防御拒绝路径已测；`plan()` 成功路径依赖真实 DA2 的 xref/寄存器值。
- **需你提供**：真机 DA2 样本；在设备上执行 `XmlSession::run_heapbait()` 后把 Registry 升 `Adapted`。

---

## C 类：需外部依赖就位

### G1 — userdata 门2 fscrypt 明文

- **现状**：`fskit/fscrypt_resolver.rs` 已声明 `raw_filename` / `file_nonce` / `decrypt_filename` /
  `decrypt_contents` 四个能力，stub 一律 `Unsupported`；加解密原语（CTS/XTS/HKDF/AES-GCM）齐全。
- **卡点（两项都需就位）**：
  1. fs_toolkit-rs 暴露密文 raw name（当前目录名走 `from_utf8_lossy`，字节已损坏）；
  2. KeyProvider 供给真机 CE/DE master key。
- **可先做**：编排层（拿到 raw name + nonce → CTS 解文件名 → XTS 解内容）的纯逻辑与测试，
  用 stub 注入假数据，等真 key 到位数。

### G5 — lunpack/lpack 命令层

- **现状**：`dynpart/{unpack,pack}.rs` 各 16 行 `NotImplemented` stub；lp 元数据解析器
  （`partition/lp/parse.rs` 442 行）已完备。
- **卡点**：用户的大 fs crate 完成后统一接线（fs 冻结策略）。

---

## D 类：已取消/已冻结，不建议动

- **G6 explorer erofs**：Trae 版有 656 行解析器，与当前 shell 架构冲突，已评估暂缓。
- **ratatui TUI**：用户 2026-11-22 取消，`src/tui/` 已移除。
- **vdev 三模块矩阵**：评估后收益小于风险，暂缓。

---

## 建议动手顺序

1. **G3**（补齐 payload）—— 立即可做、零风险、解锁 LineCode 策略。
2. **G4**（sparse 写入链路）—— 仿真先行后接线，补齐写路径闭环。
3. **G1 编排层**（不含真 key）—— 门2 明文逻辑先用 stub 数据测通。
4. 其余等真机 / 大 fs crate。
