# mtkclient-rs 工业级演进总蓝图（落地追踪）

> 工程铁律（不可违反）：
> 1. **一次一 Phase，一步一 Commit**；
> 2. **仿真先行**——高危动作必须先在 SimSession 通过测试才准进真机；
> 3. **绝对防御**——大小 / 哈希 / CRC / 长度不符一律报错中止，严禁静默截断或猜测；
> 4. **保持解耦**——TUI 只调 Executor，不直接碰 Session / DA；
> 5. **默认参数最稳**，兼顾小白与开发者；日志与多语言翻译同步加强；
> 6. **用户说法需查证**——不盲信任何外部材料（含 CVE 编号、地址常量）。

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
| 2.3 | lunpack / lpack 动态分区命令 | ⬜ 待办 | `src/dynpart/`, `cmd/dynpart.rs` | — |
| 3.1 | 5MB 环形日志缓冲 | ⬜ 待办 | `src/trace/ring.rs` | — |
| 3.2 | fail_trace + `--replay` | ⬜ 待办 | `src/trace/fail_trace.rs` | — |
| 4.1 | ratatui TUI（只调 Executor） | ⬜ 待办 | `src/tui/` | — |
| 4.2 | SN 后 4 位弹窗确认 | ⬜ 待办 | `src/tui/` + `confirm/` | — |
| 4.3 | `--serial` / `helpall` | ⬜ 待办 | `cmd/cli.rs` | — |
| M | vdev 三模块矩阵（brom/preloader/da） | ⬜ 待办 | `transport/vdev/{brom,preloader,da}.rs` | — |
| S1 | carbonara-hardened 场景 | ✅ 完成 | `exploit/registry/` | `c2219fd` |
| S2 | CVE-2022-20069 场景 | ✅ 完成 | `exploit/registry/` | `8d6be40` |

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

## Phase 4：TUI 与运维增强

**目标**：ratatui 交互界面（SN 后 4 位确认高危操作）、`--serial`、`helpall`。

**解耦铁律**：TUI **只调用 Executor 的公开 API**，不得直接持有 `Session` / `DAXFlash` / USB 句柄。

**骨架落点**：
- `src/tui/mod.rs` — 运行入口与 `App` 状态（Phase 4 才启用，暂不引入 ratatui 依赖）。
- `confirm/` 已有两种确认模式，SN 后 4 位确认作为第三种模式扩展点。

**验收**：TUI 模块编译期不引用 `transport` / `usb` / `da` 内部类型（用 `cargo tree` / grep 校验依赖方向）。

## vdev 三模块矩阵重构（M）

**目标**：`transport/vdev/{brom,preloader,da}.rs` 拆分，配置外置 `vdev_profiles.json`，统一 `VirtualDevice` trait。

**风险**：现有 `vdev` 状态机被 380+ 测试依赖，一次性拆分会破坏基线。按工程铁律采用渐进式：先抽 trait，再逐个后端迁移，每步单独 commit + 全量回归。本轮只记录、不动手。

## 已完成的专项与查证结论

- **CVE 编号纠正**：CVE-2022-20435 实为 Android 系统服务漏洞；真正对应的是 **CVE-2022-20069**（Preloader USB 整数溢出 OOB write），保留 `cve_20435.*` 兼容别名（见 `docs/cve-2022-20069.md`）。
- **Carbonara 加固地址**：`da2address` 取自 loader region 而非硬编码 `0x40000000`；该启发式只降为 `Confidence::Low`（见 `docs/carbonara_probe_logic.md`）。
- **DA extension boot_to**：sim 此前绕过 `boot_to`，无法复现实机报错；Phase 2.1 补全链路并修复 status1 误判（见 `docs/simulation.md`）。
