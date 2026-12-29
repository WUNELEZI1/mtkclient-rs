# MTKClient-RS

[![CI](https://github.com/WUNELEZI1/mtkclient-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/WUNELEZI1/mtkclient-rs/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-nightly-orange.svg)](rust-toolchain.toml)

> 一款基于 Rust 开发的 MediaTek（联发科）芯片底层刷机与设备通信工具，纯原生编译、单文件运行、零运行时依赖。

**语言 / Язык / Language:** [English](README.md) · [Русский](README_RU.md) · [中文](README_ZH.md)

---

## 简介

**MTKClient-RS** 是一款用 Rust 编写的 MediaTek 芯片底层工具，支持对设备分区进行读取、写入、擦除，以及 Preloader/Bootloader 解锁、动态分区浏览、Preloader 提取等操作。程序为纯原生编译，**单个 `.exe` 即可运行，无需安装 Python / .NET / Visual C++ 运行库 / libusb DLL**。

程序通过 USB（WinUSB）与设备的 BROM 或 Preloader 模式通信，支持 DA（Download Agent）会话跨命令复用与断点续传，可大幅缩短大分区读写耗时。

> 本工具面向设备所有者：用于学习、研究、维修与备份。见[安全与法律声明](#安全与法律声明)。

## 特性

- **分区读写擦**：`r` / `w` / `e` 对任意分区读取、刷写、擦除。
- **GPT 管理**：`printgpt` 打印完整 GPT 并生成 `scatter.txt`；`r gpt` 读取原始 GPT 数据。
- **Bootloader 解锁**：`zyb seccfg unlock/lock` 通过 seccfg 分区 HACC 硬件加密解锁/锁定 Bootloader（支持 V3/V4）；`zyb oem unlock/lock`、`frp` 处理 FRP/OEM 状态。
- **AVB / vbmeta**：`zyb vbmeta` 修补 vbmeta 以禁用/启用 AVB 校验。
- **重启路由**：`reboot` 支持 `system / fastboot / recovery / fastbootd / meta`，并可指定 `--via`（para/misc/da/xml/preloader）。
- **交互式文件系统**：`fs_shell` 直接在设备端浏览 super 内 ext4 文件系统（`ls` / `cd` / `cat` / `cp` / `tree` / `info`），无需先读镜像到本地。
- **Preloader 提取**：`dumppreloader` 通过 BROM Exploit 发送 payload 提取 Preloader。
- **内存读写**：`peek` / `poke` 直接读写 eMMC 内存。
- **会话复用 & 断点续传**：DA 会话跨命令复用（`.state`）；大分区读写被 `Ctrl+C` 中断后可从断点继续。
- **驱动自动安装**：首次运行通过 `wdi-rs` 自动生成/签名/安装 WinUSB 驱动，无需 Zadig。
- **动态芯片加载**：通过 `data/sdata.json` 运行时解析芯片与 payload，不硬编码机型。
- **确定性规划器**：R9-M0 规划器采用风险敏感 MDP，其 Lean 机器验证模型见 [`formal/`](formal/README.md)。
- **可选支持包（默认关闭）**：`telemetry on` 后记录脱敏命令结果并在本地 ECIES 密封，`telemetry bundle` 生成本地文件，由用户手动作为邮件附件发送到 `wunelezi114514@gmail.com`；没有服务器上传、GitHub 上传或任何自动联网，详见 [SECURITY.md](SECURITY.md#optional-telemetry-privacy-model)。

## 架构

```mermaid
flowchart LR
    CLI[cmd / CLI] --> Exec[exec: Planner + Executor]
    Exec --> Ops[ops: capability-driven operations]
    Exec --> Core[core: Plan / Capability / Device]
    Ops --> Session[session: Real / Sim]
    Session --> Engine[da::engine: BROM / DA state machine]
    Engine --> Transport[transport: WinUSB / Serial / Virtual]
    Ops --> Fs[fs: ext4 / f2fs]
    Ops --> Sec[security: seccfg / AVB]
    CLI --> I18n[i18n: 6 languages]
```

分层依赖方向：`core ← transport ← da ← exec/ops ← cmd`。所有操作都能通过 `--sim` 走同一套执行器离线回归。


文件系统与容器层——ext4 / f2fs / erofs 读写、Android sparse、GPT、vendor_boot、OTA payload、
super/LP metadata、boot ramdisk/CPIO、压缩编解码、ext4 空镜像格式化、离线 fscrypt 栈、AES/HKDF/SHA/X25519、OS CSPRNG，以及 MTK 分区/二进制解析（proinfo、seccfg、LK、preloader、DA）——由配套项目
**[fs_toolkit-rs](https://github.com/WUNELEZI1/fs_toolkit-rs)** 提供（零第三方依赖，MIT）。
`Cargo.toml` 中按 commit 锁定；首次构建会拉取，之后复用 Cargo 缓存。

## 支持芯片

| 芯片 | 平台 | 状态 |
|------|------|------|
| MT6768 | Helio G85 / G88 | ✅ 已支持 |
| MT6769 | Helio G85 / G88 系列 | ✅ 已支持 |
| MT6771 | Helio P60 / P70 | ✅ 已支持 |
| MT8183 / MT8385 / MT8666 | Helio P60/P70/G80 系 | ✅ 已支持 |

此外通过 `sdata.json` 动态芯片表支持 **6 种** MediaTek 芯片，具体以 `data/sdata.json` 的 `support_chip` 字段为准。

## 下载与安装

1. 从 [Releases](../../releases) 下载最新版压缩包并解压到任意目录。
2. 设备关机，按住 **音量上与下键** 插入 USB 进入 **BROM 模式**（或什么都不按进入 Preloader 模式）。
3. 以 **管理员身份** 打开终端（推荐 PowerShell）。
4. 首次运行会自动安装 WinUSB 驱动；若失败可用 `drivers/installer_x64.exe` 手动安装。

## 快速开始

```powershell
# 查看分区表（同时生成 scatter.txt）
.\mtkclient-rs.exe printgpt

# 读取 boot_a 到本地镜像
.\mtkclient-rs.exe r boot_a boot_a.img

# 写回 boot_a
.\mtkclient-rs.exe w boot_a boot_a.img

# 擦除 lk_b
.\mtkclient-rs.exe e lk_b

# 重启到 fastboot
.\mtkclient-rs.exe reboot fastboot

# 解锁 Bootloader（seccfg HACC）
.\mtkclient-rs.exe zyb seccfg unlock

# 浏览 super 内文件系统
.\mtkclient-rs.exe fs_shell
```

## 命令参考

| 命令 | 说明 |
|------|------|
| `r <分区> [输出]` | 读取分区到本地镜像 |
| `w <分区> <输入>` | 将本地镜像写入分区 |
| `e <分区>` | 擦除分区 |
| `printgpt` | 打印 GPT 分区表，生成 `scatter.txt` |
| `r gpt` | 读取原始 GPT 数据（MBR+GPT 头+条目）|
| `reboot [模式] --via <方式>` | 重启设备（system/fastboot/recovery/fastbootd/meta）|
| `zyb seccfg unlock/lock` | 通过 HACC 解锁/锁定 Bootloader |
| `zyb oem unlock/lock` / `frp` | FRP/OEM 解锁与回锁 |
| `zyb vbmeta` | 修补 vbmeta 禁用/启用 AVB |
| `zyb erase_data` / `wipe_data` | 擦除 userdata 等，等效恢复出厂 |
| `zyb get_build_prop` | 直接从设备分区读取 `build.prop` |
| `slot show/a/b` | 显示/切换 A/B 槽位 |
| `multi` | 一次 DA 会话执行多条命令 |
| `adb` | DA 模式下启用 ADB 调试 |
| `fs_shell` | 交互式浏览 super 内 ext4 文件系统 |
| `dumppreloader` | 通过 BROM Exploit 提取 Preloader |
| `peek` / `poke` | 读写 eMMC 内存 |
| `r boot1/boot2/rpmb` | 读取特殊分区 |
| `r/w system/vendor/product/system_ext` | 读写 super 内动态分区（自动匹配槽位）|

通用参数：`--mode brom|preloader|auto` 指定连接模式；`--da_x_speed <n>` 设置 DA 速度等级；`--data-dir <路径>` 指定数据目录。

## 数据目录结构

程序依赖 `data/` 下的运行时资源（payload、DA、芯片映射表），需与可执行文件同级：

```text
mtkclient-rs.exe
data/
├── generic/
│   └── payload_xxx.bin        # 通用 payload
├── {chip}/                    # 各芯片专用 payload，如 mt6768/mt6768_payload.bin
│   └── mtxxx.bin
├── MTK_DA_V5.bin              # DA 下载代理（核心组件，不可删除）
└── sdata.json                 # 动态芯片映射表（support_chip / payloads）
```

> `data/` 为运行时活配置，不在源码仓库中；部署或切换 `--release` 构建时请自行放置。

## 从源码构建

```bash
# 需要 Rust nightly 工具链（见 rust-toolchain.toml）
git clone https://github.com/WUNELEZI1/mtkclient-rs.git
cd mtkclient-rs
cargo build --release

# 产物位于 target/release/mtkclient-rs.exe
# 将 data/ 目录放到 exe 同级目录
```

API 文档：`cargo doc --no-deps --open`（输出在 `target/doc/mtkclient_rs/`）。

## 发布校验

每个 tag 发布附带：

- `SHA256SUMS.txt`：所有产物的 SHA-256；
- `sbom.cdx.json`：CycloneDX 1.5 SBOM；
- 配置签名证书时，`mtkclient-rs.exe` 带 Authenticode 签名。

用 `sha256sum -c SHA256SUMS.txt` 校验。更多见 [SECURITY.md](SECURITY.md)、[CONTRIBUTING.md](CONTRIBUTING.md)。

## 安全与法律声明

- 本工具仅供 **设备所有者本人** 学习、研究、维修与备份之用。
- 写入、擦除、解锁等操作 **不可逆**，操作前务必备份重要数据并确认镜像正确。
- 操作过程中 **切勿断开 USB**。
- 请遵守所在国家/地区法律法规，勿用于任何未授权设备。

## 许可证

[GPL-3.0-or-later](LICENSE) · 原作者：sky & cfk99
