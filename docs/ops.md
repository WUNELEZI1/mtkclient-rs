# ops 层契约（读 / 写 / 擦 / seccfg / vbmeta / unlock / fs_shell）

`src/ops/` 里的每个操作只做两件事：**声明需要哪些能力**、**能力齐了之后做什么**。
"怎么拿到这些能力"（要不要先打 exploit、要不要先开存储）由 Planner 决定，`ops` 不关心。

```rust
pub trait Op {
    fn name(&self) -> &'static str;
    fn required_caps(&self) -> CapabilitySet;
    fn run(&self, ctx: &mut OpCtx<'_>) -> Result<OpReport, String>;
}
```

## 一、能力声明一览

| op | 命令 | `required_caps` | 关键约束 |
|---|---|---|---|
| `read` | `r <part> <out>` | `StorageRead \| GptParsed` | 1 MiB 分块 → 写 `<out>.part` → 原子 rename |
| `write` | `w <part> <img>` | `StorageWrite \| GptParsed` | 大小校验**不截断**；重点分区确认；checkpoint；回读校验 |
| `erase` | `e <part>` | `StorageWrite \| GptParsed` | 重点分区确认；擦后抽样验证；幂等 |
| `seccfg` | `seccfg lock\|unlock` | `StorageRead\|StorageWrite\|GptParsed` | 写后回读断言 0x0C / 0x10 |
| `vbmeta` | `vbmeta [flags]` | `StorageWrite \| GptParsed` | 先定槽位，定不了就中止 |
| `unlock` | `unlock` | `StorageRead\|StorageWrite\|GptParsed` | seccfg unlock → vbmeta(flags=3) |
| `fs_shell` | `fs_shell boot\|proinfo <cmd>` | 只读 `StorageRead`；写入类额外 `StorageWrite` | 当前实现为只读视图 |
| `printgpt` | `printgpt` | `StorageRead \| GptParsed` | 产出 scatter.txt / gpt_debug.bin |

> 注意 `StorageWrite` 在能力偏序里蕴含 `StorageRead`（要写必先能读），
> 所以写类 op 的 `required_caps` 不必重复列 `StorageRead`。

## 二、危险确认策略

确认只有**两种模式**，由 `--yes` 切换（不再有 token 机制）：

| 模式 | 行为 | 用途 |
|---|---|---|
| **不加 `--yes`** | 先向 stderr 打印风险提示（含 `[audit]` 行：`时间 / action / sn / fp`），再交互式问 `继续执行？[y/N]`；回答 `y`/`yes` 才继续，其余一律取消 | 人直接在终端操作 |
| **加 `--yes`** | 直接放行，**不打印任何警告** | 给脚本 / 其他程序调用，调用方自己负责确认后果，输出保持干净 |

危险等级（`Danger`）**只影响警告文案的措辞**，不改变交互方式：

| 动作 | `Danger` 级别 | 警告措辞 |
|---|---|---|
| 写/擦**不可恢复分区**（preloader / seccfg / nvram / nvdata / nvcfg / persist / proinfo / protect1-2 / frp） | `Irreversible` | "为**不可逆**操作" |
| 写/擦其余重点分区（boot / lk / tee / dtbo / misc / para / super / userdata / `vbmeta*` …） | `High` | "为**高风险**操作" |
| seccfg lock/unlock、vbmeta 改写 | `High` | 同上 |
| 普通数据分区写/擦 | 无 | 不打断（擦除仍会确认一次，因为擦掉读不回来） |

- 重点分区判定见 `ops::is_critical_partition()`；不可恢复子集见 `ops::is_irreversible_partition()`，
  危险等级由 `ops::danger_for_partition()` 统一给出（写/擦共用，避免两处判定漂移）。
- 名字末尾是 `a`/`b` 的分区名（`userdata` / `nvdata` / `para` / `data`）**不会**被当成槽后缀剥掉——
  只剥 `_a` / `_b`。这一点有回归测试（`critical_partition_names_with_trailing_a_or_b`）。
- 非交互环境（stdin 不是终端、被管道喂入）且**未加 `--yes`** 时，无法提问，确认器直接报错
  并提示"请交互式运行回答 y，或加 `--yes` 跳过交互"——**绝不默认继续**。

## 三、写入路径的四道闸

1. **大小校验**：`image > 分区` 直接报错，**绝不截断**（截断写 = 悄悄破坏）。
2. **确认**：重点分区二次确认（见上）。
3. **checkpoint**：每 8 MiB 落一次盘，掉线后可续。
4. **回读校验**：写完回读全量比对；续传场景**强制校验**，校验不过则作废断点重写。

### checkpoint 文件格式（`<镜像路径>.resume`，纯文本 `key=value`）

```
version=2
part=boot_b
addr=0x2400000
total=20971520
written=8388608
file_size=20971520
file_mtime=1794719823
gpt_crc=0x1A2B3C4D
chunk_size=67108864
crc=0:8388608:0x9E3779B9
```

五项指纹（`part` / `addr` / `total` / `file_size`+`file_mtime` / `gpt_crc`）任一不符就不续传。
写入用"临时文件 + 原子 rename"，避免断电留下半个 checkpoint；**成功后删除**。

**分块 CRC（每 64 MiB 一块）**：`crc=offset:len:crc32` 逐块记录源数据（含尾部补零）的
CRC32，必须无空洞地覆盖 `[0, written)`。续传前先回读设备逐块比对：

| 情况 | 行为 |
|---|---|
| 无 `.resume` | 从头写 |
| 指纹不符（换了文件/分区） | 视为别的任务的断点，从头写 |
| 文件损坏 / CRC 清单有空洞 | **报错中止**，提示删除断点后重写（不静默当成无断点） |
| `gpt_crc` 不符（分区表变了） | **报错中止**，地址可能已失效 |
| 前缀块 CRC 不符（设备数据坏了） | **报错中止**，绝不在坏数据后继续写 |

这三类"报错中止"是 **Phase 1.2 的绝对防御底线**：续传一旦不可信，宁可让用户删断点重写，
也不能把坏数据留在分区里还让用户以为在续传。

### 断点自愈（Phase 1.5.3）

写入进度本身已由 checkpoint 兜住（每 8 MiB + 异常时落盘）。本阶段补的是两端的"提示"能力：

- **Panic Hook**：进程异常 panic（非 Ctrl+C 的崩溃）时，把**最后一次已成功保存的** checkpoint
  补存一次并打印续传提示。只注册已落盘成功的快照，panic 时不碰任何 `RefCell`/logger，
  失败也不二次 panic；原 panic 行为完全保留。
- **启动扫描**：每次启动（非 `--quiet`）扫描当前目录的 `.resume`（写）与读取断点，列出可续传项
  和"重跑同一条命令"的提示。**只提示、绝不自动续传**——续传仍要求用户重新执行原命令并通过
  五项指纹 + 分块 CRC 校验（见上表）。

### 写入后的 AVB 体检（Phase 1.3）

写 `boot` / `init_boot` / `vendor_boot` / `recovery` / `system` / `vendor` / `product` /
`dtbo` 等 **参与 AVB 校验**的分区后，会强制检查一次设备验证状态（写 `vbmeta*` 本身不检查，
因为那往往正是关验证的动作）。

判定顺序（拿得到就用，前者权威）：

| 来源 | 判定为"验证已关闭"的条件 |
|---|---|
| 同槽位 `vbmeta_a/_b` → `vbmeta_system_*` → `vbmeta` | `flags & (HASHTREE_DISABLED \| VERIFICATION_DISABLED) != 0` |
| `seccfg`（读不到合法 vbmeta 时兜底） | `lock_state == 3`（已解锁）且 `dm_verity_state == 0` |
| 都拿不到 | `Unknown`：只记警告，不阻断 |

验证仍开启时向 **stderr** 打红字警告（不阻断写入）：

```
警告: 已写入 boot_a，但设备 AVB 验证仍开启（vbmeta_a flags=0x0；vbmeta 未置位 …）
      未关闭验证时刷入修改过的镜像，开机可能校验失败、无法启动。
      建议先执行 `mtkclient-rs vbmeta disable-verification`（或解锁 BL）再刷。
```

> 只警告不阻断是刻意的：用户可能就是要写一个**官方原版**镜像，此时验证开着完全正常。
> 工具该做的是"把后果说清楚"，而不是替用户决定。

## 四、seccfg V4 的偏移语义（易错点）

| 偏移 | 字段 | unlock 写 | lock 写 |
|---|---|---|---|
| `0x0C` | `lock_state` | `3`（unlocked） | `1`（locked） |
| `0x10` | `dm_verity_state` | `0` | `0` |

上游 `critical=True` 时 unlock 会往 `0x10` 写 `1`（= `DM_VERITY_GENERAL_ERROR`），
这是为了让下次开机**验签失败进 dm-verity 错误态**而不是静默。本仓库保持 `0`：
在无真机对拍条件下，写 `1` 属于把设备推进错误态的高风险动作。该行为有测试锁死
（`seccfg_unlock_writes_dm_verity_zero`）。

## 五、vbmeta 槽位三级降级

```
bootctrl（misc 里读） → GPT 元数据里的 slot 后缀 → 报错中止（不猜）
```

- 槽位确定后，只处理**活动槽**的分区（`vbmeta` / `vbmeta_system` / `vbmeta_vendor` 及其 `_a`/`_b`）。
- 非活动槽或未找到的分区记 `[SKIP] <分区> : <原因>`，不写。
- 槽位不可判定时**一个字节都不写**，直接失败退出（`vbmeta_aborts_without_writing_when_slot_unknown`）。

## 六、擦除的幂等性

`e` 先 `FORMAT`（`CONTINUE → ack → COMPLETE` 三段），再抽样读前 4 KiB，断言全 `0xFF` 或全 `0x00`。
中断后重跑同一条命令不会报错、也不会把分区搞成"半擦"状态——擦除本身是幂等的，
非幂等的是"擦到一半又写了半截数据"，那属于写入路径，由 checkpoint 兜住。

## 七、扩展一个新 op 的成本

1. `src/ops/<name>.rs` 实现 `Op`（约 60~150 行）；
2. `src/ops/mod.rs` 里 `pub mod <name>;`；
3. `cmd` 层一行 `run_op(MyOp { .. })?`。

Planner / Executor / Session **都不用改**。能力声明由
`exec/ops_flow.rs::operations_declare_the_capabilities_they_use` 锁住（只读 op 不得声明写、
写 op 不得多要 RPMB/XML 这类无关能力）；声明漏了会在规划阶段直接暴露成
`gap=[storage_write]` —— 少声明拿不到能力，多声明会被测试拦住。

## 八、与上游 mtkclient 的差异（逐条核对过源码）

核对基准：`bkerler/mtkclient@main`，`mtkclient/Library/DA/xflash/{xflash_lib,xflash_param}.py`、
`mtkclient/Library/Hardware/seccfg.py`。

| 项 | 上游 | 本仓库 | 为什么不同 |
|---|---|---|---|
| 命令常量 | `WRITE_DATA=0x010004` / `FORMAT=0x010003` / `READ_DATA=0x010005` / `CC_OPTIONAL_DOWNLOAD_ACT=0x080005` | 完全一致（`transport::wire`，有与旧协议层的一致性测试） | — |
| 写参数块 | `pack("<IIQQ") + NandExtension(8×u32)` = 56 B | 同 | — |
| 数据分块 | `[0u32][sum(data)&0xFFFF][data]`，按 0x200 切，每包一次 status | 同 | — |
| 写收尾 | 全部包发完后 `status()`，非 0 报错；成功则 `CC_OPTIONAL_DOWNLOAD_ACT` | 同 | — |
| FORMAT | `xsend`→status→56B 参数→循环 `CONTINUE` 时 sleep(status()/1000) 再 `ack()`→COMPLETE | 同 | — |
| 包长 | `GET_PACKET_LENGTH=0x040007`，回 `<II>`；**没有** SET 命令 | 以 DA 自报为准，`MTK_FORCE_PKT_LEN` 仅作显式覆盖 | 曾误把 `0x040008`（实为 `GET_RANDOM_ID`）当 SET 用，已删 |
| eMMC 信息 | `0 type / 4 block / 8 boot1 … 32 gp1 … **64 user_size**` | 同（`user_size` 在 **0x40**） | 早期两边都写 0x20，"自洽但与真机不符" |
| 镜像大于分区 | `length = min(fsize, plength)` —— **静默截断** | 直接拒绝，不写 | 截断 = 悄悄写坏，宁可报错让用户处理 |
| seccfg `0x10` | `critical=True` 时 unlock 写 `1`（DM_VERITY_GENERAL_ERROR），`lock` 写 `0` | 一律写 `0` | 无真机对拍时，把设备推进 dm-verity 错误态风险过高 |
| dumpbrom | 按 2 MiB 逐 dword 读，**不解析头部长度** | 同（默认 2 MiB，可显式指定，尾部 0xFF 裁剪并告警） | 头部长度字段无可靠公开出处 |
| 擦除后校验 | 无 | 抽样读前 4 KiB 断言全 `0xFF`/`0x00` | 廉价地抓"命令成功但没真擦" |
