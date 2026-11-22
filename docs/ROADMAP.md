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
| 2.2 | 整体框架骨架与 stub | 🟡 本轮 | `docs/ROADMAP.md`, `src/trace/`, `src/dynpart/` | — |
| 2.3a | planner 风险感知 + 无解建议 + 漏洞元数据 | ✅ 完成 | `exploit/registry/`, `exploit/planner/`, `core/plan.rs` | 见下 |
| 2.4 | 补齐 9 位安全标志 + 未知位绝对防御 | ✅ 完成 | `core/safety.rs`, `ops/printgpt.rs` | `53c4373` |
| 2.5 | heapbait 纯算法层（按原理实现） | 🟡 本轮 | `exploit/heapbait/`, `docs/heapbait_algorithm.md` | — |
| 2.3b | lunpack / lpack 动态分区命令 | ⬜ 待办 | `src/dynpart/`, `cmd/dynpart.rs` | — |
| 3.1 | 5MB 环形日志缓冲 | ⬜ 待办 | `src/trace/ring.rs` | — |
| 3.2 | fail_trace + `--replay` | ⬜ 待办 | `src/trace/fail_trace.rs` | — |
| 4.3 | `--serial` / `helpall` | ⬜ 待办 | `cmd/cli.rs` | — |
| M | vdev 三模块矩阵（brom/preloader/da） | ⬜ 待办 | `transport/vdev/{brom,preloader,da}.rs` | — |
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
