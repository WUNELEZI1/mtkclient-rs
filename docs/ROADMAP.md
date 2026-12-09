# mtkclient-rs 工业级演进总蓝图（落地追踪）

> 工程铁律（不可违反）：
> 1. **一次一 Phase，一步一 Commit**；
> 2. **仿真先行**——高危动作必须先在 SimSession 通过测试才准进真机；
> 3. **绝对防御**——大小 / 哈希 / CRC / 长度不符一律报错中止，严禁静默截断或猜测；
> 4. **保持解耦**——展示层只调 Executor，不直接碰 Session / DA；
> 5. **默认参数最稳**，兼顾小白与开发者；日志与多语言翻译同步加强；
> 6. **用户说法需查证**——不盲信任何外部材料（含 CVE 编号、地址常量）。
>
> 注：原 Phase 4 的 ratatui TUI 计划已由用户取消（2026-11-22，"有更好的打算"），
> `src/tui/` 骨架已移除；`--serial` / `helpall` 等非 TUI 项保留。

版本号全程锁定 **0.1.6**（0.1.6 为 QQ 群内测版，未公开发布；0.5.1 是 ZYBClient 阶段、Gitee 描述为"错误道路"，不与之混淆）。

## 状态总览

| Phase | 主题 | 状态 | 落地位置 | 关键提交 |
|---|---|---|---|---|
| 0 | 构建基线（非 Windows gating） | ✅ 完成 | `src/app/mod.rs` | `0eb4348` |
| 1.1 | 混沌故障注入 `--sim-chaos` | ✅ 完成 | `transport/vdev/chaos.rs` | `75d2862` |
| 1.1b | 有界重试与续传硬化 | ✅ 完成 | `transport/retry.rs` | `2c99a88` |
| 1.2 | `.resume` v2 + GPT 哈希 + 分块 CRC | ✅ 完成 | `ops/checkpoint/` | `6f3d2bd` |
| 1.3 | 写入后强制 AVB 体检 | ✅ 完成 | `ops/avb_guard.rs` | `aca059e` |
| 1.5.1 | 设备透视（统一安全标志） | ✅ 完成 | `core/safety.rs`, `ops/printgpt.rs` | `60de197` |
| 1.5.2 | 闪存健康（EXT_CSD 寿命/坏块） | ✅ 完成 | `core/flash_health.rs` | `a7a45d2` |
| 1.5.3 | 断点自愈（Panic Hook + `.resume` 扫描） | ✅ 完成 | `ops/self_heal.rs` | `878f0d4` |
| 2.1 | DA extension `boot_to` 报错复现与修复 | ✅ 完成 | `da/engine/protocol.rs`, `session/sim.rs` | `862f1e4` |
| 2.2 | 整体框架骨架与 stub | ✅ 完成 | `docs/ROADMAP.md`, `src/trace/ring.rs`, `src/dynpart/` | — |
| 2.3a | planner 风险感知 + 无解建议 + 漏洞元数据 | ✅ 完成 | `exploit/registry/`, `exploit/planner/`, `core/plan.rs` | 见下 |
| 2.4 | 补齐 9 位安全标志 + 未知位绝对防御 | ✅ 完成 | `core/safety.rs`, `ops/printgpt.rs` | `53c4373` |
| 2.5 | heapbait 纯算法层（按原理实现） | ✅ 完成 | `exploit/heapbait/`, `docs/heapbait_algorithm.md` | `e9e8e01` |
| **T-A** | **移植 ARM32/AArch64/Thumb2 反汇编器** | ✅ 完成 | `exploit/analysis/` | `b9a5587` |
| **T-B** | **heapb8 真实 payload + DA2 补丁 + 计划** | ✅ 完成 | `exploit/heapbait/ext.rs`, `blobs/` | `7297a31` |
| **T-C** | **heapb8 五阶段执行链接入 XML DA 会话** | ✅ 完成 | `da/xml/heapbait.rs`, `cmd/cli.rs` | `d241480` |
| **T-D** | **Android sparse 镜像解析/展开** | ✅ 完成 | `partition/sparse.rs` | `7a88fa6` |
| 2.3b | lunpack / lpack 动态分区命令 | ⬜ 待办（fs 冻结） | `src/dynpart/`, `cmd/dynpart.rs` | — |
| **3.1** | **5MB 环形日志接线 + JSONL 导出** | ✅ 完成 | `trace/log_entry.rs`, `app/log_ring.rs` | `3653991` |
| **3.2** | **`--replay` 离线轨迹分析** | ✅ 完成 | `trace/replay.rs` | `c9e5683` |
| **4.3** | **`--serial` / `helpall`** | ✅ 完成 | `cmd/serial.rs`, `cmd/help.rs` | `3695f76` |
| **U1** | **上游能力对齐 genkey 离线化** | ✅ 完成 | `cmd/genkey.rs` | `7e696d5` |
| **E1** | **heapb8 端到端编排接线（离线）** | ✅ 完成 | `exploit/heapbait/orchestrate.rs`, `cmd/heapb8.rs` | `a44cf6a` |
| M | vdev 三模块矩阵（brom/preloader/da） | ⏸ 评估后暂缓 | `transport/vdev/`（已多文件拆分，再拆风险>收益） | — |
| S1 | carbonara-hardened 场景 | ✅ 完成 | `exploit/registry/` | `c2219fd` |
| S2 | CVE-2022-20069 场景 | ✅ 完成 | `exploit/registry/` | `8d6be40` |

## Phase 2.3a：planner 智能化与漏洞元数据（2026-11-22）

用户反馈"planner 太傻、漏洞太少"。查证后按绝对防御口径做了**有据可依**的改进，没有编造 CVE：

- **风险维度**：`ExploitRisk::{Low,Medium,High}` 标注每条路径的稳健程度（与 `Confidence` 的
  "当前设备是否可打"是两个维度）；`Plan.risk` 记录路径上所有 exploit 的最高风险。
- **排序更稳**：成本差超过一个 `STEP_W` 时仍按成本；**同一量级内低风险优先**，
  避免"2 步高危"压过"3 步稳妥"，落实"默认参数最稳"。
- **无解可操作**：`NoSolution` 新增 `suggestions`，根据被排除原因给出"提供 --da / 换 --mode /
  显式 --exploit"等下一步，不再是死胡同。决策日志的 reason 也带上风险说明。
- **漏洞广度（诚实口径）**：查证到 CVE-2022-20055/20058/20059 与已实现的 20069 同族
  （MediaTek preloader USB OOB write），但**只有补丁 ID、无公开利用代码**，按
  `docs/preloader_cve_status.md` 的判定规则标 `DeadCode`，仅登记知识库、不进 registry、不进
  自动规划。真正的可用路径仍以 registry 的 `Adapted` 项为准（kamakiri2 / carbonara / cve-20069）。
  上游 mtkclient 的全部 7 个 exploit 基类此前已全部登记，没有可正当新增的"第 10 个已实现漏洞"。

## Phase 2：动态分区（lunpack / lpack）

**目标**：把 `super` 动态分区镜像解包为各子分区镜像、再打包回去，支持稀疏布局。

**已有基础**：`src/partition/lp/`（`parse.rs` 442 行 + `types.rs` 96 行 + `parse/tests.rs` 324 行）已能解析 lp 元数据（geometry / partition table / extent groups）。缺的是命令层与打包器。

**骨架落点**（Phase 2.2 先建 stub，2.3 实现）：
- `src/dynpart/mod.rs` — 对外 API：`unpack_image() / pack_image()` trait 与错误类型。
- `src/dynpart/unpack.rs` — 从 `super` 读出各动态分区的 extent → 拼成连续镜像。
- `src/dynpart/pack.rs` — 反向：把子分区镜像写成 extent 并重建元数据。
- `src/cmd/dynpart.rs` — CLI 子命令 `lunpack` / `lpack`。

**验收**：MVP 用合成 `super` 镜像，unpack→pack 往返后 lp 元数据分区名/大小一致；extent 越界一律报错中止（绝对防御）。

## Phase 3：可观测性与回放

**目标**：5MB 有限内存的失败轨迹记录，支持 `--replay` 重放定位现场。

**骨架落点**：
- `src/trace/ring.rs` — **固定容量环形缓冲**（Phase 2.2 完整实现，因为它是纯数据结构、可独立测试）。
- `src/trace/fail_trace.rs` — 结构化事件（阶段 / 命令 / 状态 / 时间），stub 接口 + 单测。
- `src/trace/replay.rs` — `--replay` 输入解析与重放驱动，stub。

**验收**：ring 缓冲写满 10× 容量后只保留最近 N 条、序号连续、无内存增长；fail_trace 能导出可解析的 JSON 行。

## Phase 4：运维增强（TUI 已取消）

**目标**：`--serial` 设备选择、`helpall` 完整帮助。

> ratatui TUI 与 SN 后 4 位弹窗确认已由用户取消（2026-11-22），`src/tui/` 骨架已删除。
> SN 后 4 位确认若未来需要，可作为 `confirm/` 的第三种模式扩展（现有两种模式保留）。

**落点**：`cmd/cli.rs`。

## vdev 三模块矩阵重构（M）

**目标**：`transport/vdev/{brom,preloader,da}.rs` 拆分，配置外置 `vdev_profiles.json`，统一 `VirtualDevice` trait。

**风险**：现有 `vdev` 状态机被 380+ 测试依赖，一次性拆分会破坏基线。按工程铁律采用渐进式：先抽 trait，再逐个后端迁移，每步单独 commit + 全量回归。本轮只记录、不动手。

## 已完成的专项与查证结论

- **CVE 编号纠正**：CVE-2022-20435 实为 Android 系统服务漏洞；真正对应的是 **CVE-2022-20069**（Preloader USB 整数溢出 OOB write），保留 `cve_20435.*` 兼容别名（见 `docs/cve-2022-20069.md`）。
- **Carbonara 加固地址**：`da2address` 取自 loader region 而非硬编码 `0x40000000`；该启发式只降为 `Confidence::Low`（见 `docs/carbonara_probe_logic.md`）。
- **DA extension boot_to**：sim 此前绕过 `boot_to`，无法复现实机报错；Phase 2.1 补全链路并修复 status1 误判（见 `docs/simulation.md`）。

## Phase T（2026-11-22）：Trae 旧版对照解码与择优移植

用户提供早期用 Trae 独立重构、从未 PR 的工程（6 分卷 → `MtkClient-rs_Trae.zip`，
已解压至 `/workspace/Trae重构版-对照/`，含完整 .git）。对照结论：两条线**互补而非包含**——
Trae 版强在漏洞利用实现深度（真实 payload + 反汇编器 + XML 链路），当前版强在架构分层与
绝对防御。按"一次一 Phase、一步一 Commit、仿真先行、避免双轨"完成四期移植：

| Phase | 内容 | 关键决策 |
|---|---|---|
| T-A `b9a5587` | ARM32/Thumb2/AArch64 静态反汇编器（1607 行规模，17 单测） | 按公开指令编码**独立重写**；Trae 原文件带 AGPL-3.0，本仓 GPL-3.0 不兼容，故只取技术事实、不复制源码文本 |
| T-B `7297a31` | V6 封装解析、3 个真实 payload blob、DA2 补丁集、`HeapBait::plan()` | blob 是预编译机器码、无法重写，作为资源保留并在文档头**明确标注 penumbra/Chimera AGPL 背景**；商业分发前需用户评估许可证 |
| T-C `d241480` | heapb8 五阶段执行链 + EXP 命令 + `--exploit` 参数 | 依托现有 XmlProtocol 原语；用脚本化 MockPort **仿真先行**验证时序不死锁；设备侧堆溢出效果明确标注需真机验证，绝不伪造 POC |
| T-D `7a88fa6` | Android sparse 镜像流式展开 | 按 AOSP libsparse 公开格式独立重写；按"避免双轨"跳过与当前版重复的 sdata/avb/pmt/explorer-erofs |

测试 411 → **448**（+37），clippy `-D warnings` 干净，Windows x64 交叉编译通过。

### ⚠️ 未完成的诚实边界（下一步优先级）

1. **heapb8 编排已接线但成功路径需真机（E1 部分完成）**：`--exploit heapb8` 已真正被
   `AppConfig` 消费，`heapb8 <da1> <da2>` 离线命令 + `orchestrate()` 决策链已可用；
   但 `plan()` 成功路径依赖真实 DA2（字符串 xref/寄存器值），无真机样本只能验证防御拒绝
   与编排决策。`XmlSession::run_heapbait()` 的设备侧下发仍需在有设备环境触发。
2. **heapb8 设备效果需真机验证**：XML 帧级时序已仿真，但堆整形/越界写是设备侧行为，
   只能由用户在 MT6768 等真机上对拍。这符合"不伪造 POC"铁律。
3. **sparse 写入链路未接线**：`partition::sparse` 可展开镜像，但"写分区时自动检测 sparse
   并展开"尚未接入 `ops::write`。
4. **explorer erofs 支持未移植**：Trae 版有 656 行 erofs 解析器，与当前 shell 架构冲突，
   风险高，暂缓；如需要应单独开 Phase 并先在仿真验证。
5. **许可证合规**：`blobs/*.bin` 带 AGPL 背景，若闭源/商业分发需用户法律评估。


## Phase 3/4/U/E（2026-11-23 第二轮：不依赖真机的能力补齐）

用户要求"不碰 fs、无实机照样把其他活干完"。按一次一 Phase / 一步一 Commit / 仿真先行完成五期：

| Phase | 提交 | 内容 | 关键决策 |
|---|---|---|---|
| 3.1 | `3653991` | 进程级固定容量环形日志（默认 20000 条≈5MB）+ `--dump-trace` JSONL 导出 | LogEntry + 手写严格 JSON 转义（零 serde）；RAII guard 覆盖正常退出；辅助可观测性不得影响主流程 |
| 3.2 | `c9e5683` | `--replay <file>` 离线轨迹分析：级别统计/序号缺口/错误定位/过滤 | 复用 3.1 的序列化；不重放设备动作（那是仿真器职责） |
| 4.3 | `3695f76` | `--serial` 串口列举（VID:PID/MTK 标识）+ `helpall` 扩展选项速查 | 映射/格式化纯函数可单测；覆盖 help 原先缺失的 trace/exploit/sim 等参数 |
| U1 | `7e696d5` | `genkey` 离线化 + `--seed` 可复现（对齐上游 generatekeys） | 修复"纯离线逻辑被错误绑在设备流程"；按不编造数据铁律放弃凭空造 devices 芯片全表 |
| E1 | `a44cf6a` | `--exploit` 真正进 AppConfig；离线 `heapb8 <da1> <da2>` + orchestrate 决策链；v6-heapb8 vdev 预设 | 加固 DA2/空 DA/exploit 不匹配一律结构化拒绝；成功路径需真机 DA2，Registry 保持 InProgress |

测试 448 → **478**（+30），clippy `-D warnings` 干净，Windows x64 交叉编译通过。

### vdev 三模块矩阵（M）评估结论：暂缓

勘察发现 `transport/vdev/` **已经是多文件结构**（chaos/storage/protocol/profile/image/port，
共 2413 行），并非架构文档早先描述的"单文件状态机"。真正的 brom/preloader/da 三阶段协议
拆分会触及 380+ 依赖测试，属高风险的纯组织性重构；在无真机验证兜底的当前时点，**收益小于
风险**，按"绝对防御 + 不过度重构"原则暂缓，待有真机回归能力后再做。

### 剩余待办（fs 冻结期间的真实边界）

- **P0 真机对拍（用户侧）**：MT6768/eMMC 重跑，确认 boot_to 报错消失、9 位安全标志正确。
- **P1 heapb8 成功路径**：用真机 DA2 样本跑 `heapb8 <da1> <da2>`，验证分析器动态定位；
  真机执行 `XmlSession::run_heapbait` 后把 Registry 状态升 Adapted。
- **P2 消双轨债务**：DA 引导纳入 Planner；抽 `Exploit` trait 统一 apply 接口。
- **fs 相关（用户整合大 fs crate 中，本项目冻结）**：sparse 写入链路、lunpack/lpack、
  explorer erofs —— 待用户的 fs 大 crate 完成后统一接线。

## Phase C/E/T（2026-11-23 Round 11：CLI 分层与稳定性 review）

用户要求：参考已实践验证的工具（mtkclient / penumbra / GeekFlashCore），从头整理代码、
注释英文化、CLI 分层（面向小白+开发者、简短好记、符合社区共识）、不删功能只做 review
+ 测试点 + 虚拟化模拟；不再提问、稳步 commit。查证结论：mtkclient 用 `add_subparsers`
+ base parser 继承、短命令 `r/w/e/printgpt` 是社区共识；penumbra/heapb8 五阶段与本仓
实现一致；GeekFlashCore 的 auto 默认/manual 覆盖与"损坏 GPT 不降级"呼应绝对防御。

| Phase | 提交 | 内容 | 关键决策 |
|---|---|---|---|
| C1 | `a687b0c` | CLI 命令规范层 `cmd/spec.rs`（canonical + 别名 + 分组 + 风险 + 受众） | 单一事实来源，短名对齐 mtkclient、长别名面向小白；纯数据不改行为 |
| C2 | `244c095` | 别名归一化接入 `AppConfig::from_cli` + `dispatch_cmd` | 覆盖 main/handle/validate 主路径与 multi/run 子命令；未知命令原样保留报精确错 |
| C3 | `2f54ee2` | `help <group>` 分层帮助 + `commands [--group][--json]` 开发者接口 | 复用 spec 防帮助漂移；修复 help/helpall 仅匹配 argv[1] 导致 `--no_elevate help X` 挂起的真 bug |
| E1-a~e | `7b363c2`..`5e65a05` | 537 行中文代码注释全部英文化（analysis/heapbait/trace/da/session/transport/cmd/partition/dynpart/planner/registry/main） | 按内容精确匹配只改注释 token；面向用户的中文 help/i18n 字符串保留 |
| T1 | `0068d0f` | 命令路由覆盖不变量 + 绝对防御边界测试 | spec 每个命令必须可达（offline/validate/dispatch）；唯一允许重叠是历史 genkey |
| T2 | `26c52db` | `DeviceProfile::ALL_PRESETS` 单一数据源 + 仿真预设提示同步 | 修复 `--sim` 提示漏列 boot_to 故障预设(seccfg/CVE/daext)的漂移 bug |

测试 478 → **498**（+20：spec 10 + help 3 + 路由/边界 7 + 仿真预设 2，注释英文化无新增测试）。
clippy `-D warnings` 干净、fmt 干净、Windows x64 交叉编译通过。

### 本轮诚实边界（未变）
- 无真机：heapb8 成功路径、boot_to 修复、9 位安全标志仍需 MT6768/eMMC 实机对拍。
- fs 依旧冻结：sparse 写入链路、lunpack/lpack、erofs 等用户大 fs crate 完成后统一接线。
- CLI 别名只是命令名归一化，不改任何参数语义/执行行为；原有短命令 100% 兼容。

## Phase U2（2026-12-03）：userdata 离线解密门1 接线 + 门2 stub 契约

用户指示："fs_toolkit-rs 未实现的部分如果需要就打 stub，其他继续推进"。按一次一 Phase / 仿真先行 / 绝对防御推进：

| 项 | 落地 | 内容 | 关键决策 |
|---|---|---|---|
| U2-a | `src/crypto/xts_io.rs` | **门1 块层 XTS 透明读适配器** `XtsBlockReader` / `decrypt_range`：任意 `(offset,len)` 按扇区对齐读密文→逐扇区 AES-256-XTS 解密（tweak=物理扇区号）→裁回精确范围；`base_sector` 支持整盘镜像分区起点 | 纯 `read_fn` 包装，直接适配 explorer 回调；sector_size 参数化（默认 dm-crypt 512，可 4096），绝不猜测；10 测试（oracle/非对齐跨扇区/多扇区 tweak/4096/合成加密 ext4 superblock 端到端/绝对防御） |
| U2-b | `src/fskit/fscrypt_resolver.rs` | **门2 stub 契约** `FscryptResolver` + `UnimplementedFscryptResolver`：声明 `raw_filename` / `file_nonce` / `decrypt_filename` / `decrypt_contents` | fs_toolkit-rs 的目录名走 `from_utf8_lossy`、未暴露密文 raw name；CE/DE key 需 KeyProvider。guard-first 后一律 `Unsupported`，绝不伪造明文/密钥；4 token 入 `FSCRYPT_CAPABILITIES` 单一数据源，覆盖测试 |
| U2-c | `src/ops/fsshell.rs` + `main.rs` + `cmd/dispatch.rs` | **离线解密浏览命令** `fs_shell userdata <info\|ls\|cat> <img> --key <hex64> [path]`：main 在 USB 初始化前拦截（设备无关），`XtsBlockReader` 包装定位读后交 explorer ext4 解析 | 仅门1 解密；门2 明文在输出中明确标注未接入。4 端到端测试（info/ls/wrong-key-拒绝/参数防御）；解析集中一处 `cmd_fs_shell_decrypt` |

测试 616 单测 + 5 集成全绿，clippy `-D warnings` 零 allow、fmt 干净、Windows x64 交叉编译通过。

### U2 诚实边界
- **门1 已可离线端到端验证**：用合成加密 ext4 镜像经 CLI 实测——错误 key 触发 magic 不匹配硬错误，正确 key 解出明文 superblock/目录结构。
- **门2 仍是 stub**：文件名/内容为 fscrypt 密文，需 (a) fs_toolkit-rs 暴露 raw name 钩子、(b) KeyProvider 供给真机 CE/DE master key；无真机不出明文 POC。
- **真机 userdata 镜像未验证**：本轮为算法/管道验证，用户需在 MT6768 真机 dump 的加密 userdata 上用已解出的 metadata key 跑 `fs_shell userdata info <img> --key <hex>` 确认。

## Phase G（2026-12-04）：缺口清单的非 fs 项收口

用户指示："除了文件系统相关（在 GitHub 端 fs_toolkit-rs 补），其他都开始"。
按此完成 `docs/GAP_INVENTORY.md` 中全部 A 类 + 真机项预备，fs 相关（G1/G4/G5/G6）按指示跳过。

| 项 | 提交 | 内容 | 关键决策 |
|---|---|---|---|
| G3 | `37f518d` | 补齐 4 个 payload（`brom_defuse`/`extloader_v5`/`da_x`/`da_xml`），7 个 blob 全部 SHA256 入库；`blobs/mod.rs` 资源清单 + `orchestrate()` 完整性前置守卫 | 资源清单 ≠ exploit 清单：LineCode/DA 资源齐备但无 host 实现，绝不注册为可规划 exploit；37 heapbait 测试绿 |
| G8 | 环境 | 通过 rsproxy 给 nightly 装 `x86_64-pc-windows-msvc` target，`cargo check` 通过 | 前一轮未能复验的环境限制已解除 |
| G9 | `ed0d474` | `NOTICE-THIRD-PARTY.md` 逐 blob 标注 SPDX/版权人/出处；`licenses/PAYLOADS-AGPL-3.0.txt` 全文 | 明确 AGPL/GPL 单向不兼容的分发风险，算法代码独立重写、仅 blob 保留为资源 |
| G2/G7 | `433d4de` | `docs/REAL_DEVICE_CHECKLIST.md`：采集输入、离线命令、成功/防御判定标准 | 不伪造 POC；门2 明文标注为 fs_toolkit-rs 范畴 |

测试 616 → **626 单测** + 5 集成（+9 blobs 清单 +1 编排守卫），clippy `-D warnings` 零 allow、fmt 干净、Windows x64 交叉编译通过。

### 本轮诚实边界
- fs 相关四项（门2 raw name / sparse 写入链路 / lunpack-lpack / erofs）按用户指示不在本仓推进。
- G2/G7 需真机数据（加密 userdata 镜像 + metadata key / 真实 DA1-DA2），已备好手册，等用户采集。

## Phase U3（2026-12-04）：按 MTK_USERDATA_DECRYPT_SPEC 实现 fs_shell userdata 门2

用户提供 `MTK_USERDATA_DECRYPT_SPEC.md`（bootrom 版 / udecrypt.c 实测），要求按其实现
`fs_shell userdata`。先做三处冲突实证（见 `docs/SPEC_CROSSCHECK.md`），再落地门2。

| 项 | 内容 | 关键决策 |
|---|---|---|
| 实证 | CTS 变体 / dm data unit / policy xattr index | 旧结论 `CbcCs1`=CS3 **错误**（2026-12-05 推翻）：CS1 块对齐不交换，内核 CS3 无条件交换最后两块；已改 `CbcCs3` 并用 OpenSSL EVP `ctsMode=CS3` 重验 5/5；data unit 4096；xattr `"c"`/index9 |
| `crypto/fscrypt_policy.rs` | v1/v2 policy 解析 + `"c"` xattr(inline/external) | 14 测试；version/长度/魔法强校验 |
| `crypto/fscrypt_io.rs` | identifier 选 key + IV(flags) + filename CTS 去 padding + content XTS | 14 测试含完整门2 调用链 oracle |
| `partition/explorer/ext4.rs` | `parse_dir` 保留 `name_raw` + `read_inode_fscrypt_policy` | 明文零回归；2 测试 |
| `ops/fsshell.rs` | `fs_shell userdata ... --fbe-key <hex64> [--sector-size <n>]` | CLI 默认 data unit 4096（规范），旧 fixture 走 512 零回归 |
| 文档 | `FSTOOLKIT_TODO.md` 顶部更新 + `SPEC_CROSSCHECK.md` | 门2 已在本仓闭环，fs_toolkit-rs 清单降级为可选对接 |

`fscrypt_resolver.rs` 的 fskit stub 保留（它是给外部 fs_toolkit-rs 后端的契约）；
真实门2 走 `crypto::fscrypt_io` + 本仓 explorer，已在 fs_shell 接线。

### 本轮诚实边界（已被 Phase U4 更新，保留作历史）
- FBE master key 仍需用户提供（`--fbe-key <hex64>`，CE/DE 64B）。
- IV_INO_LBLK_32 / DIRECT_KEY / Adiantum / HCTR2 曾明确拒绝。
- 内容解密曾按 extent 顺序推断 lblk（碎片化文件待真机验证）。

## Phase U4（2026-12-05）：按用户逐条决定推进「确定项」

用户逐条裁决 A/B 两组问题，纠正两个前提。本轮落地全部**不依赖真机**的确定项：

| 项 | 决定 | 实现 |
|---|---|---|
| 前提1 | FBE key 是一条自动解链（metadata→块层→vold→FBE），手动参数仅 override | 记录为待办；自动链依赖真机 keymaster blob 格式/路径，属不确定项，未实现 |
| 前提2 | CTS 是 CBC-CS3（RFC3962，无条件交换最后两块），不是 CS1 | `CbcCs1`→`CbcCs3`；用 OpenSSL 3.0 EVP `ctsMode=CS3` 生成 9 组权威向量（16..80）重验；修正 3 处文档错误结论 |
| B1 | extent tree 按 `ee_block` 精确匹配 lblk；hole/unwritten 补零 | `parse_extent_tree`→`parse_extent_map`（带 lblk/unwritten）；`read_inode_data_units` 按逻辑块组装；修正 index 节点 pblk 解析；fsshell Cat 改用真实 lblk |
| B2 | 0x08/0x10 支持，0x04/Adiantum/HCTR2 硬报错 | 按内核 `keysetup.c`：per-mode key（context 4/6，info=mode\|\|fs_uuid）+ inode hash（context 7）+ SipHash-2-4（siphasher 1.0.4）；IV 三分支；需从超块读 `s_uuid` |
| B3 | xattr 三类兜底 + 大 inode | 128B inode 无 ibody→Ok(None) 走外部 block；`e_value_inum!=0` 硬报错；value 边界校验 |
| A3 | `verify-key` 分层结论 | 5 层校验（块层 magic/uuid/CRC32C 信息项、根 inode、FBE policy id、名字可打印率、内容），输出「块层 key 错/FBE key 错/flags 不支持/数据损坏/OK」 |
| B5 | REPL | `fs_shell userdata repl <img> --key` 交互 shell：pwd/cd/ls/cat/stat/find/verify/verify-key/get/help/exit；保留非交互 info/ls/cat/verify/verify-key |
| B6 | `verify` 结构一致性 | superblock/根目录/dirent 链/extent 边界/policy id/名字可打印率；非全量 e2fsck |
| B7 | 按需解密，不做过度优化 | 保持 1MB 批量 pread 路径 + 4K 单元循环；不做 mmap/异步/多线程 |

### 门禁
- 677 单测 + 5 集成全绿；clippy `-D warnings` 干净；fmt 干净；Windows x64 交叉编译通过。

### 仍不确定（依赖真机，未实现）
- 自动解链：keymaster blob 具体格式 + `/metadata` 与 vold key 路径（需真机或 mtkclient 参考实现）。
- 真机 policy flags 实际值（决定走 context 2 还是 4/6）。
- 长文件名真机对拍样本（CS3 已用 OpenSSL EVP 权威向量验证，待真机闭环）。
- REPL 的 `stat`/`find`/`get` 目前复用 `ls`/`cat`（明文路径解析有效；fscrypt 密文目录的明文名路径匹配待真机完善）。

## Phase R5（2026-12-07）：云端核对 + FsError 依赖归位重构

用户指示"继续核对并进行 mtkclient-rs 下一次重构"。本轮先核对云端，再做一次纯工程侧重构。

### 核对结论（逐项查证，不盲信）
- **mtkclient-rs 远端**：本地原 `8716f93` 落后远端 3 提交，已 `git merge --ff-only` 同步到 `8a747af`：
  `a2cddf3`（payload blobs + lint）、`4c192c5`（注释英文化）、`8a747af`（大模块拆分至 <=500 行 + rustdoc 链接）。
- **fs_toolkit-rs 远端**：新增 `5fee88fa`（ext4 fscrypt raw names + by-inode API + 修 3 个 ext4 布局 bug）与
  `fe9d3d09`（拒绝 `e_value_inum != 0`）。后者与上次我们给它的 patch 一条一致。
- **本地同款 bug 复核**：v1 context 解析 `descriptor=[4..12]` / `nonce=[12..28]`（version=0）与 xattr `e_value_inum!=0`
  硬拒绝在本地 `crypto/fscrypt_policy` 均已正确，无需回补。
- **过时前提纠正**：`fskit/fscrypt_resolver.rs` 旧注释称"上游用 from_utf8_lossy 丢失 raw name、无 hook"已过时——
  远端 `5fee88fa` 已提供 `Entry::raw_name()` / `FsReader::raw_name(ino)` / `fscrypt_context_by_inode` /
  `fs_uuid()` / `xattr_by_inode` / `read_inode_data_units(ino)`。注释改述为"stub 仅因本仓未把 fs_toolkit-rs
  作为构建依赖而保持 Unsupported"，接线是一次性前向转发。

### 重构内容（依赖收敛）
| 项 | 变更 | 决策 |
|---|---|---|
| `FsError` 归位 | 定义从 `fskit::error` 迁到中性 `crate::error::FsError`（新 `src/error/fs.rs`）；`fskit::error` 退为兼容 re-export | 消除"crypto/partition 依赖文件系统工具包命名空间"的依赖倒置；三条路径（canonical/fskit re-export/mod re-export）同一类型，加测试锁定 |
| 引用统一 | crypto 19 文件 + fskit 6 文件的 `FsError` import 改指 `crate::error`；文档依赖方向同步 | 纯机械替换；`crate::fskit::error::FsError` 仅保留在兼容性测试中 |
| `guard` 保留 | 仍留 `fskit::guard`，内部 import 改指 `crate::error::FsError` | 迁往 `error` 会引入 `error → crypto::hash` 反向依赖，收益小于风险，保持内聚 |

### 门禁
- 678 单测 + 5 集成全绿（较基线 +1：三路径同一类型测试）；clippy `-D warnings` 干净；fmt 干净；
  Windows x64（`x86_64-pc-windows-msvc`）交叉编译通过；`check_line_limits.py` 0 违规。

### 诚实边界（未变）
- gate-2 真 key 自动解链、真机 policy flags、长文件名对拍仍需真机数据，本轮不涉及。
- fs_toolkit-rs 的 by-inode API 已就位，本仓是否引入为构建依赖属产品决策，未在本次纯重构中擅自接线。

## Phase R6（2026-12-07）：文件系统底层委托 fs_toolkit-rs — stub 契约

用户指示"文件系统相关底层都交给 fs_toolkit-rs，打个 stub 并列出需要改的点"。

| 项 | 内容 | 决策 |
|---|---|---|
| `fskit/fs_backend.rs` | 新增 `FsBackend` trait + `UnimplementedFsBackend` stub，16 项底层能力（探测/列举/遍历/stat/read/xattr/by-inode 全套/写侧/格式化/vendor_boot/验签） | 先 guard 后 Unsupported，绝不伪造；零调用点沿用契约层 `#![allow(dead_code)]` |
| `fskit/types.rs` | 新增 `FsKind`/`FsEntry`/`DataUnit` + `FS_BACKEND_CAPABILITIES` 清单 | 不变量测试确保 token 与方法一一对应、跨清单不冲突 |
| 需求清单 | `docs/FS_TOOLKIT_RS_BACKEND_REQUIREMENTS.md` | 逐项映射 fs_toolkit-rs HEAD API：14 项已具备、2 项需对齐（build bytes 入口、vboot 序列化）、0 项需新做 |

**分工**：fs_toolkit-rs 只给原始磁盘字节，密码学留本仓；本仓已自研的 sparse/lp/gpt/boot/compress/crypto 不推翻。

## Phase N1（2026-12-07）：新功能 `imgcheck` 刷前镜像预检

用户要求"加优质实用新功能"。选了与刷机主流程强相关、纯离线可验证的镜像预检。

| 项 | 内容 | 决策 |
|---|---|---|
| `core/imgcheck.rs` | `check_header` 纯函数：分类 sparse/boot/gpt/ext4/erofs/f2fs/raw + 结构校验 | zero-IO，magic 不识别按 raw 不猜测；坏头硬报错；6 单测 |
| `cmd/imgcheck.rs` | `imgcheck <file>... [--json] [--hash] [--header-bytes N]` | 只读头（默认 64KB）+ 可选流式 SHA256，不整包载入；表格/JSON 双输出；6 单测 |
| 接线 | spec registry + validate OFFLINE_TOKENS + startup 离线分流 + zh/en 帮助 | 路由覆盖测试通过；别名 `checkimg` |
| 端到端实测 | 合成 sparse/boot/raw/bad-sparse 跑 CLI | 三类识别正确、JSON+hash 合法、坏头硬失败"禁止刷写" |

### 门禁
- 695 单测 + 5 集成全绿（较 R5 +17）；clippy `-D warnings`、fmt、rustdoc 链接、Windows x64 交叉编译、`check_line_limits` 全部通过。

## Phase R7（2026-12-07）：exploit 广度深度 + planner 严格重构 + CLI 专业化/小白友好

用户指示三方向：①工具专业化但默认参数/常用命令对小白简单且能智能配置；②优化并扩展 exploit 广度、重点加深；③严格重构 planner 系统。均基于核对后的真实事实，不臆造漏洞。

### 核对驱动的事实（查证后才动手）
- 上游 mtkclient 真实 exploit 共 7 个（amonet/carbonara/hashimoto/heapbait/kamakiri/kamakiri2/kamakiripl）+ 2 个 CVE，本仓 registry 全覆盖。carbonara 5 条 patch pattern 与上游 master `carbonara.py` 逐字节一致（probe 权威）。
- 查证 CVE-2025-20658（heapb8/Chimera，DA permission bypass，Patch ALPS09474894，18 颗芯片）与 CVE-2022-20069（Preloader OOB，Patch ALPS06160425）权威信息。
- 发现 3 个真实 bug：dispatch/state.rs 提示 `--exploit cve-20069` 但 CLI 白名单只收 3 值；`Mode::Preloader` 错误排除 DA-stage exploit；BFS 去重只看 cost 不看 risk（可能剪掉更安全路径）。
- chain 命令写死 `carbonara_applicable=true`/`security_enabled=false`，等于伪造探测结果。

### 三个 Phase（一步一 Commit）
| Phase | Commit | 内容 |
|---|---|---|
| exploit 广度深度 | `77fada7` | 新增 `registry/cve.rs`（3 条 CVE + 权威芯片清单）、`registry/diagnose.rs`（4 个重点 exploit 的结构化证据诊断）、`cmd/exploit.rs`（list/probe/cve 离线命令） |
| planner 严格重构 | `af0b42f` | 修 `Mode::Preloader` DA-stage bug；BFS 去重纳入 risk（dominance）；`ExclusionLog` 去重保序替代无界 Vec；`PlannerConfig` 配置化 max_depth/max_solutions/risk_tie_band 并在 `plan` 输出暴露；chain 命令改从真实 DA1 字节探测 carbonara |
| CLI 专业化/小白 | `0743b91` | `--mode` 默认 brom→auto（智能探测已实现）；`--exploit` 接受全 registry+CVE 别名（修 cve-20069 无法指定）；`--mode` 白名单校验+归一化；新增 `guide` 傻瓜向导（7 主题）；移除 plan/sim 的 `std::env::args()` hack |

### 门禁
- 720 单测 + 5 集成全绿（较 R6 +25）；clippy `-D warnings`、fmt、rustdoc 链接、Windows x64 交叉编译、`check_line_limits` 全部通过。
- 端到端实测：exploit list/probe/cve、guide 全主题、`--exploit cve-20069`、非法 mode 拒绝、plan 搜索预算输出均符合预期。

### 诚实边界
- 新增 CVE/诊断只读，不执行漏洞、不伪造可用结论；缺 DA 时探测保持 unknown。
- 本仓仍未把 fs_toolkit-rs 接为构建依赖（文件系统底层委托契约见 R6）；真机端到端 exploit 成功率仍需实测。

## Phase R8（2026-12-07）：统一多规划器框架 + 三维权重稳定性优先决策

用户指示："提炼每个 exploit 的触发权重/过程权重/结果权重；根据综合设备信息 + 每步耗时，每步智能选哪个 exploit 的哪一部分延续、选最优、稳定性优先；这一部分是 ExploitPlanner；再分化出其他 planner（文件系统读写擦、OS 智能适应、任何可智能多元化的东西）"。

### 设计（抽象出统一框架，再挂具体实现）
| 模块 | 职责 | 决策 |
|---|---|---|
| `planning/weights.rs` | 三维权重 `TriWeights{trigger,process,result}` + 稳定性评分（触发50%/过程35%/结果15% + 时间压力惩罚） | 结果增益只作次要素，稳定性主导；纯整数确定性 |
| `planning/frame.rs` | `Frame`（综合设备状态 + 已获能力 + 缺口 + 累计耗时 + 已推进阶段）+ 共享 `choose` | 硬排除不可行候选后按稳定性排序，tie 用 process→est_ms→key 全确定性 |
| `planning/mod.rs` | `StrategyPlanner` trait + `drive` 逐步推进 + `render` | 每步基于当前 frame 重新派生候选，真正体现"逐步延续" |
| `planning/exploit.rs` | `ExploitPlanner`：每个 exploit 拆 probe→trigger→apply 三阶段 | 触发权重←probe/芯片/模式门；过程←risk/阶段；结果←produces∩gap；只有 apply 授予能力 |
| `planning/fs.rs` | `FsPlanner`：读/写/擦编排 | 只读低风险优先；擦除自动永不可行；契约 stub 下全部 `[排除]`，不伪造 |
| `planning/os.rs` | `OsAdaptPlanner`：主机 OS（libusb/udev/COM）+ 目标 OS（Android/Linux）适配 | 只读决策，identify 优先；未知目标路径标不可行 |
| `cmd/strategy.rs` | `strategy <exploit|fs|os|all> [op]` 离线展示候选权重表 + 逐步最优决策 | 别名 strategies/autoplan；5 处接线齐全 |

### 门禁与实测
- 746 单测 + 5 集成全绿（较 R7 +26）；clippy `-D warnings`、fmt、rustdoc 链接、Windows x64 交叉编译、行数限制全部通过。
- 端到端实测：exploit 三步推进 probe→trigger→apply（1350ms）、fs 契约下诚实无可行步骤、os 稳定性优先选 identify，均符合预期。

### 诚实边界
- 框架只做决策，不执行漏洞/不碰设备/不伪造能力；DA 相关 probe 在此 planner 无 DA 字节时降级 Unknown（需证据）。
- FsPlanner 依赖 fs_toolkit-rs 后端接线（当前 ContractOnly），擦除必须显式请求 + 安全确认，自动规划永不选择。

## Phase R9-M0（2026-12-09）：确定性悲观规划器（风险敏感 SSP，M0 基线落地）

经过多轮模型推演（五公理两推论、外部理论背书、三份规格文档），把 R8 的"拍脑袋三维权重"替换为数学闭环的风险敏感 SSP。M0 是确定性悲观基线：无信念、P_s 取声明先验静态下界、写类不进自动规划。多轮纸面审查抓出并修复的关键前提：β<1 非自动成立（升级为 feasible 硬门槛）、成功自环强过滤、P_s≥P_MIN 工程 proper、proper policy 可达集充要条件、四量同域（P_s^center/lower、c_fail^center/upper 全在 H≥H_bad 截断分布上）、能力格偏序闭包。

### 落地
| 文件 | 职责 |
|---|---|
| `exploit/registry/entries.rs` | `ExploitMeta.base_rate` 声明先验字段（三条红线 rustdoc + M1+ 接口注）；9 项填值：3 个 Adapted 保守值（0.60/0.55/0.30），6 个非 Adapted 为 0.0 |
| `exploit/registry/mod.rs` | `validate_priors()` 构造期结构校验（AS5-pre）：Adapted 必声明 base_rate∈[BASE_MIN,1]，非 Adapted 必为 0.0 |
| `planning/m0/state.rs` | 14 位能力位集 + **偏序闭包**（SafetyBypassed⇒DaAuthBypass 等）；strict-growth / goal / gap 全用闭包语义 |
| `planning/m0/belief.rs` | 正则化不完全 Beta（Lentz 连分数）+ 二分分位 → `P_s^lower_static=Q_0.05[Beta(κr,κ(1−r))]`；scipy 基准校验 |
| `planning/m0/primitive.rs` | 原语 + `feasible(s)` 五门槛（A1/C1 + 白名单 + produces⊄s + P_MIN + β<1−ε）；β=∞ 自动剔除不可逆 |
| `planning/m0/solver.rs` | 逆拓扑 SSP 求解（闭式 α/(1−β)，分母 eps 保护）+ 双 BFS proper policy + R∩C 诱导子图剪边 |
| `planning/m0/verify.rs` | G1–G5 / AS1–AS6 可执行验收审计 |
| `cmd/strategy.rs` | `strategy m0 [op]` 规划 + `--verify` 验收审计，只读 |
| `formal/`（本仓库顶层） | **Lean 4 机器验证**：R9-M0 冻结公理模型的 27 条定理（L1 能力格 / L2 图 DP / L3 代数闭式）；纯 Std 不接 mathlib，与 `src/planning/m0/` 是"声明模型 ↔ 判定实现"关系，详见 `formal/README.md` |

### 门禁与实测
- 768 单测 + 5 集成全绿（较 R8 +22）；clippy `-D warnings`、fmt、rustdoc 链接、Windows x64 交叉编译、行数限制全部通过；6 个新文件 1363 行，均 <500。
- 端到端实测：`strategy m0 --chip 0x6768` 一步规划 kamakiri2 达成 DaAuthBypass（β=0.0061）；`--verify` 8 项验收全 PASS。
- 实测抓出并修复真 bug：偏序格用裸位交集导致 SafetyBypassed 原语被 β 门槛误剔——改为偏序闭包展开，状态仍单调、DAG 仍成立。

### 诚实边界
- `formal/` 只形式化**模型**，不证明 f64 实现无 bug（后者由 768 单测 + 5 集成兜底）；L4 数值实现（Beta 分位数）与 L5 真机成功率不进 Lean，base_rate 进 Lean 也只是假设。形式验证验模型不验物理。
- M0 只决策不执行、不碰设备、不伪造能力；写/擦类不在可行域（走手动通道 + 授权门）。
- `base_rate` 是声明先验非真实概率（rustdoc 红线），M1 起仅作 g(H) 初始/重置耦合，不参与每步均值耦合。
- M1（Beta 信念 + 遗忘 + TPR/FPR）、M2（风险效用）、M3（VOI/LLM 解释）未实现；方向二契约层三协议（抽检/重认证/授权时序）待安全评审签字，阈值（R_min/δ/CL/base_min）属评审域。
- 未接 fs_toolkit-rs 为构建依赖；真机端到端成功率仍需实测。
