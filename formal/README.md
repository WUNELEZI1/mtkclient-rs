# mtkclient-rs · 形式化验证（Lean 4）

本目录收录两个**相互独立**的 Lean 4 子工程，各自用机器检查一个数学/性质模型：

| 子工程 | 对应 Rust 模块 | 证明对象 | 定理数 |
|---|---|---|---|
| `M0Formal/` | `src/planning/m0/` | R9-M0 规划器的冻结公理模型（风险敏感 SSP） | 27 |
| `udecrypt/` | `src/crypto/fscrypt*`, `src/partition/explorer/ext4`, `src/ops/fsshell` | userdata 离线解密的密码学模式构造与分层组合 | 43 |

> **模型 ↔ 解释**：这里证明的是数学模型的定理，不证明 Rust 实现无 bug。
> 实现正确性由 Rust 侧 **768 单测 + 5 集成测试**兜底；形式验证**验模型，不验物理**。
> 两个子工程都**不接 mathlib**、无 `sorry`、无自定义公理。

## 为什么在 `formal/`，不在 `src/`

这是三条硬约束决定的，不是随手放的：

1. **`src/` 是 cargo 源码树**。行宽门禁 `scripts/check_line_limits.py` 只扫描 `src/**/*.rs`，构建由 cargo 接管。Lean 有自己的 lake 构建链和 `lean-toolchain` 版本钉，塞进 `src/` 是语义错位，也容易被误读为 Rust 的编译依赖。
2. **两者是"模型 ↔ 实现"的解释关系，不是同一份代码**。`formal/` 与 `src/` 平级，表达"这是可机器验证的规格附件"；放 `docs/` 则会被当成纯文字说明——但这里有 `lakefile.toml`、能 `lake build`，是工程不是文档。
3. **工具链与构建产物不入库**。580MB 工具链靠 `lean-toolchain` 声明版本 + 下方国内源步骤按需拉取；`.lake/build` 已在 `.gitignore` 中排除。

一条铁律：**Rust 是判定过程，Lean 是声明模型**。改了 `src/planning/m0/` 的语义模型，必须同步改这里并重跑；反之这里不约束 f64 数值实现。

## 目录结构

```
mtkclient-rs/
├── src/planning/m0/          Rust 实现（判定过程：state/primitive/solver/belief/verify）
├── src/crypto/fscrypt*       Rust 实现（gate-2：XTS/CTS/HKDF/IV）
├── src/partition/explorer/   Rust 实现（ext4 extent/dirent 读取）
└── formal/                   本工程（声明模型：机器检查的规格）
    ├── README.md             本文件（索引）
    ├── lean-toolchain        4.36.0（两个子工程共用；elan 触发按需下载）
    ├── M0Formal.lean / lakefile.toml / check_signatures.lean
    ├── M0Formal/             子工程 A：R9-M0 规划器模型（27 定理）
    │   ├── Capability.lean   L1 能力格（9 定理）
    │   ├── Graph.lean        L2 图/DP（11 定理）
    │   └── SSP.lean          L3 代数求解（7 定理）
    └── udecrypt/             子工程 B：userdata 解密模型（43 定理）
        ├── UDecrypt.lean     入口
        ├── README.md         建模边界与逐模块说明
        └── UDecrypt/
            ├── Basic.lean    XOR 群、长度前缀编码求逆
            ├── Cipher.lean   XTS / CBC-ESSIV / 流 / HBSH / CBC-CS3
            ├── IV.lean       四种 flag 的 IV 构造与单射性
            ├── KDF.lean      HKDF 上下文、key identifier、上下文分离假设
            ├── Ext4.lean     extent 查找、dirent 增删查
            └── Pipeline.lean 分层组合与端到端还原
```

## 分层边界（严格，与 R9 规格一致）

| 层 | 内容 | Lean 处理 |
|---|---|---|
| **L1 序结构** | 能力偏序闭包、`apply` 只增位、严格增长 ⇒ DAG、无无限增链 | 完全形式化（9 定理） |
| **L2 图/DP** | 核心引理 proper policy 两侧、双 BFS 契约、R∩C 诱导子图出口、死状态剔除、确定性 | 完全形式化（11 定理） |
| **L3 代数求解** | β 门槛分母非零、闭式唯一解与回代、逆拓扑后继已解、goal=∅ 退化 | 完全形式化（7 定理） |
| L4 数值实现 | Beta 分位数（Lentz 连分数 + 二分）、f64 舍入、EPS 比较 | **不形式化**，公理输入 |
| L5 物理/经验 | `base_rate` 真值、真机成功率 | **不可形式化**，声明先验 |

## 定理清单（27 条，全部机器验证）

### L1 能力格 `M0Formal/Capability.lean`
- `closure_idem` — 偏序闭包幂等（A2）
- `closure_sup_closed` — 闭包保并（**偏序闭包 vs 裸位集**的修正点）
- `apply_ge` / `apply_ge_prod` — apply 只增能力位（能力单调）
- `grows_iff_not_le_apply` — grows ⇔ 非自环（**成功自环强过滤**）
- `grows_strict` — 严格增长 ⇒ measure 严格增（DAG 前提）
- `meetsGoal_mono` / `meetsGoal_apply` — 目标满足单调
- `no_infinite_growth` — 无无限严格增链（求解终止）

### L2 图/DP `M0Formal/Graph.lean`
- `Path.trans` / `Path.cons_head` — 路径组合
- `coreach_iff_path` / `path_implies_coreach` — **核心引理两侧**（G5，proper policy 充要性）
- `Reachability.trivial_goal_start_coreach` — goal 恒真退化（AS1）
- `Reachability.solvable_iff_start_coreach` — ∅∈C ⇔ 可解（AS2）
- `Reachability.exit_in_domain` — R∩C 诱导子图有出口（AS3，方向三出口证明）
- `Reachability.dead_successors` — 死状态后继也死（R\C 剔除）
- `Reachability.determinism` — 同输入同结果（AS4）
- `RetryModel.pMin_ne_zero` / `RetryModel.path_expectation_bound` — 期望步数结构前提（|Cap|/P_MIN 骨架）

### L3 代数求解 `M0Formal/SSP.lean`
- `bellman_closed_form_unique` — W=α+βW ⇒ W=α/(1−β)（闭式唯一性）
- `closed_form_back_substitute` — (1−β)·α/(1−β)=α（闭式回代）
- `beta_lt_one_denominator_ne_zero` / `beta_gate_denominator` — β<1 ⇒ 分母非零（G3）
- `alpha_nonneg_of_nonneg` — α 非负
- `reverse_topo_successor_before` — 逆拓扑后继先解
- `empty_goal_value` — goal=∅ 值退化（AS1）

## 与 Rust 的逐条映射

| Lean 定理 | Rust 位置 | 断言/公理 |
|---|---|---|
| `closure_idem`, `closure_sup_closed` | `m0/state.rs::closure` | A2 |
| `apply_ge`, `apply_ge_prod`, `grows_strict` | `m0/state.rs::grows_by`, `solver.rs::topo_layers` | A-纯 |
| `grows_iff_not_le_apply` | `m0/primitive.rs` 成功自环过滤 | A-纯 |
| `coreach_iff_path`, `Path.trans` | `m0/solver.rs::reachability` | G5 核心引理 |
| `exit_in_domain`, `dead_successors` | `m0/solver.rs` R∩C 诱导子图剪边 | AS3 |
| `determinism` | `m0/solver.rs` 双 BFS | AS4 |
| `bellman_closed_form_unique`, `closed_form_back_substitute` | `m0/solver.rs::solve` α/(1−β) | β 门槛 |
| `beta_*_denominator` | `m0/primitive.rs::passes_beta_gate`, EPS | G3 |
| `reverse_topo_successor_before` | `m0/solver.rs::topo_layers` | 逆拓扑 |
| `trivial_goal_start_coreach`, `empty_goal_value` | `m0/solver.rs` goal=∅ | AS1 |

G1/G2/G4（registry 结构、注入源）属于 Rust 实现断言，**不进 Lean**。

## 工具链安装（国内源，可复现）

GitHub 直连在国内多不通，`gh-proxy.com` 代理可用。本沙箱已用此路径落地工具链：

```sh
# 1) 下载 Lean 4.36.0 Linux 工具链（约 580MB）
curl -L --retry 2 -o lean-4.36.0-linux.tar.zst \
  "https://gh-proxy.com/https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst"

# 2) 系统无 zstd 且 apt 源不稳定时，用 pip 的 zstandard 流式解压
pip3 install zstandard
mkdir -p /workspace/lean4-toolchain/install
python3 -c "
import zstandard as zstd, tarfile, io
d = zstd.ZstdDecompressor()
with open('lean-4.36.0-linux.tar.zst','rb') as f, d.stream_reader(f) as r:
    with tarfile.open(fileobj=io.BufferedReader(r), mode='r|') as t:
        while True:
            m = t.next()
            if m is None: break
            t.extract(m, '/workspace/lean4-toolchain/install')
"
```

也可安装 [elan](https://github.com/leanprover/elan) 后进入本目录，`lean-toolchain` 会自动触发对应版本下载。

## 构建与验证

两个子工程各自独立 `lake build`：

```sh
export PATH=/workspace/lean4-toolchain/install/lean-4.36.0-linux/bin:$PATH
cd /workspace/mtkclient-rs/formal
lake build                    # M0Formal：Build completed successfully (10 jobs)
cd udecrypt && lake build     # UDecrypt：Build completed successfully (16 jobs)
```

M0 逐条签名核验（从零编译后）：

```sh
cd formal
LEAN_PATH=.lake/build/lib/lean lean check_signatures.lean   # #check 全部 27 条定理
```

udecrypt 的公理核验见 `formal/udecrypt/README.md`（`#print axioms` 仅标准公理）。

## 诚实边界

- **不接 mathlib**：标准库缺 `linarith`/`ring`/`field_simp`，全部用 Rat 原生等式定理 + 等式项重写完成；这反而让证明更透明（每步可机检）。
- 概率 retry 的**几何级数求和**留给数学库；本工程形式化其**结构前提**（Path 存在性、R/C 双 BFS、期望上界单调骨架），不硬编码数值。
- 形式化只证明"**声明可行域里有 proper policy**"，不证明物理可行或真机成功。`base_rate` 是声明先验，进 Lean 也只是假设——红线不因形式化而消失。
