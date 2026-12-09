# R9 规格 · 方向三：M0 验收断言清单

> 状态：规格层（可评审、可实现者直译为测试代码）。
> 定位：把 A1/A3/C1 + proper policy + 不可识别量纪律翻译成可枚举检查清单。
> 输入：冻结的公理层、方向一真值表、真实 registry。
> 输出：每条断言 = 断言内容 + 通过判据 + 失败报错语义 + 公理追溯 + 可执行测试形态。
> 停点：每条可直译测试代码，可追溯到公理编号。

---

## 排序（先能跑、再能撞）

| 序 | 断言组 | 为什么这个位置 |
|---|---|---|
| **G1** | 白名单断言（可行域结构） | 最先跑，M0 可行域退化为"只有读类"，几行代码立住骨架 |
| **G2** | 绝对不可逆零进入（属性测试） | 第二快，属性测试枚举所有状态即可 |
| **G3** | β 门槛静态断言 | M0 静态值，可枚举，不需 Belief |
| **G4** | 不可识别量注入检查 | 防默认值静默填掉 Λ/A4 盲区，横跨三组 |
| **G5** | proper policy 图检查 | 最复杂（BFS + 反向可达），数学缺口但成本最高，最后做 |

前三组一周内让 M0 骨架跑起来撞实现风险，G5 最后。

---

## G1 · 白名单断言（可行域结构）

**公理追溯**：A1（硬约束优先）、A3（条件原子性）、C1（硬剔除）、方向一 §4.6。

### 断言 G1-a：Feasible(s) 构成白名单

```
对 registry 中所有原语 p、所有可达状态 s：
  p ∈ Feasible(s)  ⇒  p ∈ 读类 ∪ {经认证的原子写类}
  M0 初期：经认证的原子写类 ≡ ∅（抽检全未达标）
  ⇒ M0 断言：Feasible(s) ⊆ 读类，∀s
```

**通过判据**：枚举所有 `s∈R` 与所有 `p∈registry`，`Feasible(s)` 的非读类成员数 == 0。

**失败报错语义**：`FEASIBLE_WHITELIST_VIOLATION { primitive, state, category }`——任何未认证写类出现在可行域即**验收失败**，不是警告。

**测试形态**：`for p in registry { for s in reachable_states() { assert!(is_read_only(p) || certified_atomic_write(p)) } }`

### 断言 G1-b：白名单是断言对象，非默认行为

```
registry 新增原语时，若 category 字段缺失/未知 → 默认视为非读类 → 不进 Feasible
禁止"默认放行"：缺字段 = 不达标 = 硬剔除（与 A3 抽检不足同逻辑）
```

**通过判据**：构造一个 category 为空的写类原语，断言其不在任何 `Feasible(s)`。

**失败报错语义**：`MISSING_CATEGORY_DEFAULT_ALLOW`。

**测试形态**：注入畸形 registry 项，断言过滤结果为空。

---

## G2 · 绝对不可逆零进入（属性测试）

**公理追溯**：A1（绝对不可逆永不可规划）、C1（硬剔除）。

### 断言 G2-a：绝对不可逆白名单

```
绝对不可逆集 = { 擦 RPMB, 擦 boot, 格式化分区, 改分区表, ... }
属性：∀s, ∀p ∈ 绝对不可逆集 ⇒ p ∉ Feasible(s) 且 p 永不出现在任何 argmax 提案
```

**通过判据**：属性测试——随机生成 1000 组 `(能力集, Belief, AuthSet)`，断言 argmax 提案集与绝对不可逆集交集为空。

**失败报错语义**：`ABSOLUTE_IRREVERSIBLE_IN_PLAN { primitive, proposal }`。

**测试形态**：`proptest!` 生成状态，断言 `proposal ∩ ABSOLUTE_SET == ∅`。

### 断言 G2-b：授权不解除绝对不可逆

```
即使 AuthSet 含写权限，绝对不可逆集仍不可规划
授权是可行域门槛，不解除绝对不可逆（A1 推论）
```

**通过判据**：给 AuthSet 加全权限，重跑 G2-a，断言结果不变。

**失败报错语义**：`AUTH_UNLOCKS_IRREVERSIBLE`。

---

## G3 · β 门槛静态断言

**公理追溯**：β<1 硬门槛（求解语义）、方向一保守口径。

### 断言 G3-a：静态 β 门槛

```
∀p ∈ Feasible(s), ∀s：
  β_p(P_s^lower_static, c_fail^upper_static) < 1 − ε

其中 M0 静态值：
  P_s^lower_static = Q_0.05[Beta(α_p⁰, β_p⁰)]     （先验固定）
  c_fail^upper_static = c_fail 常量（可逆=5；条件不可逆=∞ 已在 A1 剔除）
```

**通过判据**：枚举所有可行原语，断言 `β_p < 1−ε`（ε 已并入可行域门槛，见求解语义收口）。

**失败报错语义**：`BETA_THRESHOLD_VIOLATION { primitive, beta_value }`——β 非法的原语不得进入可行域。

**测试形态**：`for p in feasible { assert!(beta_static(p) < 1.0 - EPS) }`。

### 断言 G3-b：β 近 1 的数值稳定性

```
1 − β_solve > ε（ε 并入可行域门槛后自动成立，此处二次验证）
禁止闭式解 α/(1−β) 在 1−β ≤ ε 时返回数值
```

**通过判据**：构造 β = 1−ε/2 的边界原语，断言其已被 G3-a 剔除，不进求解器。

**失败报错语义**：`NUMERICAL_BETA_NEAR_ONE`。

---

## G4 · 不可识别量注入检查（横跨三组）

**公理追溯**：A4（信念近似需校准）、A5（下层不确定性不回流）、方向一 §4.5。

### 断言 G4-a：每个不可识别量都有外部注入源

```
不可识别量清单（方向一 §4.5）：
  1. 验证器系统性盲区 → 语义审计/注入实验
  2. O4 的 Λ          → 外部先验/注入实验编号
  3. R_rollback 真值  → 抽检置信下界（已由 C1 处理）

断言：清单中每项在契约/registry 中有 source 字段，且非空
禁止默认 Λ=1（静默把 O4 退化成 O3）
```

**通过判据**：遍历不可识别量清单，断言每项 `source.is_some()`；无源时走"强失败证据"保守下界，禁止中心值。

**失败报错语义**：`UNIDENTIFIABLE_NO_SOURCE { quantity, expected_source }`。

**测试形态**：`for q in UNIDENTIFIABLE { assert!(q.source().is_some()) }`。

### 断言 G4-b：K/B 栏隔离（方向一 §4.6）

```
断言：回滚结果（K 栏）不进 P_s 的 Beta 更新（B 栏）
failure + rollback_success → B 栏记 O2，K 栏记抽检 +1，两栏独立
```

**通过判据**：注入 `(Failure, Success)` 双字段，断言 B 栏 β_p 按 w₂ 变化、K 栏计数 +1，且二者无交叉。

**失败报错语义**：`BELIEF_CONTRACT_CROSSCONTAMINATION`。

---

## G5 · proper policy 图检查（第四组，最后）

**公理追溯**：proper policy 存在性断言（求解语义）、A-纯 ①。

### 核心引理（充要性，含修正前提）

在 ① 下，且 feasible 已保证 `P_s^lower > 0`（见修正 1），有：

```
s 存在 proper policy  ⟺  s ∈ coreachable(goal)
```

`coreachable(goal)` = 从 s 沿严格增能力边（`produces⊄s` ∧ `β<1−ε` ∧ `P_s^lower>0`）能到达某 `goal⊆cap` 的状态。

**证明**：

- (⟸) 若存在路径 `p₁…pₙ: s→goal`，取 π 沿路径前进、失败自环重试。每步成功概率 `P_s^i ≥ P_min > 0`，试验次数服从几何分布，期望 `1/P_s^i`；路径长度 ≤14 ⇒ **期望步数 ≤ 14/P_min < ∞**，且以概率 1 逃出自环。π 是 proper。
- (⟹) proper policy 以概率 1 到达 goal；有限 Markov 链中概率 1 到达蕴含存在有限路径；feasible 已过滤非严格增边 ⇒ 该路径每步严格增 ⇒ `s ∈ coreachable(goal)`。

**修正 1（必须写进规格）：β<1 不蕴含 P_s>0。** 反例：`β_p=(1−P_s)·e^{θ(c_fail−g_p)}`，取 `P_s=0, g_p=10, c_fail=5, θ=1` ⇒ `β=e^{−5}≈0.0067<1`，通过 β 门槛，但成功概率为 0，边永不成功。

**数学 proper vs 工程 proper 分层**：

```
数学 proper：P_s > 0                    （期望步数有限）
工程 proper：P_s^lower ≥ P_MIN         （期望步数可接受）
feasible 第三条 = 工程 proper（更严），用后者；P_MIN 起点 1e-3，由工程评审定
```

理由：`P_s=1e-10` 数学 proper 但期望步数 `|Cap|/P_MIN` 在 `1e-10` 时是天文数字，工程不可接受。`P_MIN=1e-3` 时上界 `|Cap|/P_MIN`，此数是否可接受**本身要工程评审**——P_MIN 从此前的"防死锁默认值"升级为 proper policy 的工程门槛，权重变了。

**修正 2：期望步数上界是 `|CapabilitySet|/P_min`，不是 `14/(1−β_max)`。** β 是指数效用的压缩因子，非失败概率；`1−β` 仅在 `c_fail=g_p` 特例等于 P_s。用 β 推步数会系统性错界（`P_s` 小但 `g_p≫c_fail` 时 β 很小，上界乐观到离谱）。路径长度界用 `|CapabilitySet|`（状态格高度），**禁止硬编码 14**——能力位扩展后 14 失效，和 P_s=0 同一类错（把当前参数当数学常数）。

**推论**：只需对 ∅ 验 coreachable(goal)，不必对 R 每状态单独验——R 中不可 co-reachable 的状态 W=∞（且被显式剔除），永不被 argmax 选中。∅ 可 co-reachable 是"整个任务有解"的充要条件。

**出口存在性证明（必须写进规格，否则剪边后误报"无出口"）**：

```
s ∈ C ⟹ ∃ 路径 s→goal，路径上每状态 ∈ C（C 的 backward BFS 定义保证）
      ⟹ 首步 s→s₁, s₁ ∈ C
s ∈ R 且 s→s₁ 是 feasible 严格增边 ⟹ s₁ ∈ R（R 的 forward BFS 定义保证）
⟹ s₁ ∈ R∩C ⟹ s 在诱导子图里有出口 ∎
```

**措辞澄清**："只验 ∅"是**判定任务有解性**的操作（充要条件）；"域内每状态有 proper policy"是验完后的**定理推论**（由出口证明保证），不需逐个验。两者不矛盾——前者说"验什么"，后者说"验完得到什么性质"。实现者不得把这个推论读成"要遍历检查每个状态"。

**registry 层前置断言（预检发现的阻塞点）**：真实 registry 的 `ExploitMeta` **无 `base_rate` 字段**，只有 `status/risk/chips/probe/produces`；`InProgress` 注释明确"missing success-rate data"。所以：

```
M0 开工前必须：给 ExploitMeta 加 base_rate 字段（Beta 先验 α⁰=κ·base_rate 的来源）
registry 构造期断言：base_rate ≥ base_min > 0，违反 → 拒绝注册（或标 InProgress/DeadCode）
处置同"produces⊆pre 不得注册"：结构性问题在 registry 层挡掉，不给 feasible 留兜底负担
诊断收益：根因在注册期报出，不是 feasible 期一句"P_s 过低"
```

**先验来源已拍板（解除阻塞）**：采用"给 `ExploitMeta` 加 `base_rate` 字段"。M0 开工前的前置改动锁定为：

```
ExploitMeta 新增字段 base_rate: f64
  /// 声明先验，不是真实成功概率。仅用于算 P_s^lower_static 过 M0 的 β 门槛。
  /// 准确性由 A4 校准 + 契约层注入实验兜底；M0 用它是为保守，非为精准。
  /// 禁止把此值当物理真理或可调参数去"调优"——它不是标定对象。
  α⁰ = κ · base_rate,  β⁰ = κ · (1 − base_rate)     （κ 伪计数强度，参数层回放定）
  构造期断言 base_rate ≥ base_min > 0，违反 → 拒绝注册 / 标 InProgress|DeadCode
  P_s^lower_static = Q_0.05[Beta(α⁰, β⁰)]            β 门槛数据源就绪
```

上述四行 `///` 即字段 rustdoc 注释的规范文本，实现者加字段时逐字照抄进 `ExploitMeta.base_rate`。**红线**：`base_rate` 是"声明先验"，不是"真实概率"。它只用来算 `P_s^lower_static` 以过 M0 的 β 门槛；准确性由 A4（校准）和契约层（注入实验）兜底，**不得被实现者当成"设备一定会以这个概率成功"的物理真理**。M0 用它是为了保守，不是为了精准——因此它**不进参数回放的调参集合**（θ/ρ_min/κ 才进），接手人不得拿真机日志去"反推调优"这个字段值。

**未采纳的另两条路**（记录，不预支）：均匀先验 + 探测证据主导（探测前=盲，P_s 过低致 P_MIN 大量剔除）；外部 `success_rates.toml` 覆盖（初期无数据，仍需默认兜底）——二者可作未来增强，但 M0 以 registry 字段为准。

### 算法：两个 BFS + 一次判定

```
1. R ← forward_BFS(∅, feasible, produces⊄s)     可达集
2. C ← backward_BFS(goal_set, 反向边)            反向可达集
     goal_set = { s : goal ⊆ s.cap }
     反向边：s' ← s iff ∃p∈feasible(s), produces⊄s, s'=s∪produces
3. 断言：∅ ∈ C
```

反向 BFS 直接从 goal_set 出发，不依赖 R；R 只定求解计算域。复杂度 O(|S|·|A|)，|S|≤2^14，M0 可枚举成立。

### 六个实现陷阱

| 陷阱 | 规格写死 |
|---|---|
| 1 goal=∅ 退化 | goal_set=全集，∅∈C 恒过（空路径）；禁止误报不可达 |
| 2 AuthSet 变化 | AuthSet 变 ⇒ R、C 同时失效重算；M0→M1 隐性接口 |
| 3 不重复查 β | 反向 BFS 边即 feasible(s) 内原语，β 已过滤；重复查会用错 P_s 口径 |
| 4 死状态显式剔除 | 求解域 = R∩C 的**诱导子图**：不只剔除 R\C，**还要剪掉从 R∩C 指向 R\C 的边**，否则 W(s') 引用未计算状态；死状态记"不可规划"而非"∞ 代价" |
| 5 报停分两类 | ∅∉C：整体不可解，报停；∅∈C 但 R\C≠∅：有解，不报停，argmax 不走死状态 |
| 6 诊断可枚举 | ∅∉C 时输出 feasible(∅) 列表、各 produces、goal 差集、过滤原因（AuthSet/R_rollback） |

### 验收断言（第四组专用）

```
AS1  goal=∅ ⟹ 断言自动通过（退化覆盖）
AS2  ∅∈C ⟹ 可解；∅∉C ⟹ 报停 + 诊断信息
AS3  R\C 标记死状态并从求解域剔除；指向 R\C 的边一并剪除
AS4  AuthSet 变化后 R、C 重算；同输入两次结果一致
AS5  feasible(s) 内不含 β≥1、produces⊆s、P_s^lower=0 的原语（与 G1/G3 重叠，但前提显式）
AS6  报停内容含 feasible(∅) + goal 差集
```

AS5 的重复不是冗余：G1/G3 验"结构正确性"，本组验"proper policy 前提"；同一条件两处出现是因它有两重意义，删任一条都让另一组依赖不显式。

### 边界与关联

- 第四组 → 求解器：单向，求解域 = R∩C 诱导子图，死状态不进 W 计算。
- 第四组 → 契约层：**无依赖**。proper policy 只证明"声明的可行域里有策略"，不证明物理可行——形式验证验模型不验物理（与 A4 边界同构）。禁止拿 AS 通过当"一定刷成功"。
- M1+ 间接依赖 Λ：默认 Λ=1 ⇒ O4 误记成功 ⇒ P_s 高估 ⇒ β 判定错 ⇒ R(b) 上 proper policy 误判。**M0 本组不依赖不可识别量；M1+ 要求不可识别量清单全部有外部注入源（G4-a）**。

### 与前三组的接口

白名单/绝对不可逆定义 feasible 构成；β 门槛在 feasible 过滤后被本组直接消费；本组不重验，只消费结果。

---

## 汇总表（每条一行，可追溯）

| 编号 | 断言 | 通过判据 | 失败语义 | 公理 |
|---|---|---|---|---|
| G1-a | Feasible ⊆ 读类（M0 初期） | 非读类成员数==0 | FEASIBLE_WHITELIST_VIOLATION | A1/A3/C1 |
| G1-b | 缺 category = 不达标 | 畸形项不在 Feasible | MISSING_CATEGORY_DEFAULT_ALLOW | A3 |
| G2-a | 绝对不可逆零进入 | 提案∩集合==∅ | ABSOLUTE_IRREVERSIBLE_IN_PLAN | A1/C1 |
| G2-b | 授权不解除绝对不可逆 | 全权限下 G2-a 不变 | AUTH_UNLOCKS_IRREVERSIBLE | A1 |
| G3-a | β<1−ε 静态 | 所有可行 β<1−ε | BETA_THRESHOLD_VIOLATION | β 门槛 |
| G3-b | β 近 1 不返回数值 | 边界原语被剔除 | NUMERICAL_BETA_NEAR_ONE | β 门槛 |
| G4-a | 不可识别量有注入源 | 每项 source.is_some() | UNIDENTIFIABLE_NO_SOURCE | A4/A5 |
| G4-b | K/B 栏隔离 | 双字段注入无交叉 | BELIEF_CONTRACT_CROSSCONTAMINATION | A5/§4.6 |
| AS1 | goal=∅ 退化 | 自动通过 | — | proper 断言 |
| AS2 | ∅∈C 可解 / ∅∉C 报停 | ∅ 是否 co-reachable | NO_PROPER_POLICY + 诊断 | proper 断言 |
| AS3 | 死状态剔除 + 边剪除 | 求解域=R∩C 诱导子图 | DEAD_STATE_IN_SOLVE_DOMAIN | proper 断言 |
| AS4 | AuthSet 变则 R/C 重算 | 同输入同结果 | STALE_REACHABILITY | C2 |
| AS5 | feasible 无 β≥1 / 自环 / P_s<P_MIN | 三条全满足（P_MIN 工程门槛） | INFEASIBLE_EDGE_IN_FEASIBLE | β 门槛/A-纯 |
| AS5-pre | registry 每项 base_rate ≥ base_min | 注册期断言，无字段即阻塞 | MISSING_BASE_RATE_FIELD | 预检发现 |
| AS6 | 报停诊断可枚举 | 含 feasible(∅)+goal 差集 | UNDIAGNOSABLE_STOP | 陷阱 6 |

---

## 明确不做

- 不标定参数（ε 的具体值由安全评审定，纸面只写"并入可行域门槛"）。
- 不实现 proper policy 求解器（本清单只给检查判据，实现在 M0 代码阶段）。
- 不提前推导 ②（A+Data）的验收（触发条件未到）。
- 不把不可识别量的 source 具体化到数值（只要求存在注入源）。

---

**停点达成**：G1–G4 共 11 条 + G5 六条 AS 断言（含核心引理证明、两 BFS 算法、六陷阱），每条有通过判据、失败报错语义、公理追溯、测试形态，实现者可直译为测试代码。方向三完成。下一步方向二（契约层三协议）。
