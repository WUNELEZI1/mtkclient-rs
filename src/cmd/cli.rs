use clap::Parser;

/// User-selected BROM/DA exploit (`--exploit`).
///
/// The CLI parses this (`Cli::exploit`); `ExploitKind` is consumed by later dispatch decisions,
/// until then it stays a well-tested public parse API, so dead_code is explicitly allowed (honest annotation).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExploitKind {
    /// Default BROM-stage exploit (kamakiri2).
    Kamakiri2,
    /// DA2 hash spoofing (Carbonara).
    Carbonara,
    /// V6/XML DA heap overflow (heapbait / heapb8).
    HeapB8,
}

#[allow(dead_code)]
impl ExploitKind {
    /// Normalized parse: keep ASCII alphanumerics, lowercase, compatible with common aliases.
    pub fn from_cli(s: &str) -> Option<Self> {
        let key: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        match key.as_str() {
            "kamakiri2" | "kamakiri" | "kamakiri1" | "kami" => Some(Self::Kamakiri2),
            "carbonara" | "carbon" => Some(Self::Carbonara),
            "heapb8" | "heapbait" | "heap8" | "heap" => Some(Self::HeapB8),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Kamakiri2 => "kamakiri2",
            Self::Carbonara => "carbonara",
            Self::HeapB8 => "heapb8",
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "mtkclient-rs")]
#[command(about = "MTK 设备底层刷机工具 - 支持 87 种芯片 | Windows 10/11 x64", long_about = None)]
#[command(version = env!("CARGO_PKG_VERSION"))]
pub struct Cli {
    #[arg(long = "da2", help = "指定 DA2 文件路径")]
    pub da2_path: Option<String>,

    #[arg(long = "preloader", help = "指定 preloader 文件路径")]
    pub preloader_path: Option<String>,

    #[arg(long = "da", help = "指定 DA loader 文件路径")]
    pub loader_path: Option<String>,

    #[arg(long = "parttype", help = "指定分区类型")]
    pub parttype: Option<String>,

    #[arg(long = "offset", help = "指定偏移地址")]
    pub offset: Option<u64>,

    #[arg(long = "length", help = "指定长度")]
    pub length: Option<u64>,

    #[arg(long = "sector", help = "指定扇区号")]
    pub sector: Option<u32>,

    #[arg(long = "sectors", help = "指定扇区数")]
    pub sectors: Option<u32>,

    #[arg(long = "verify", help = "写入后校验")]
    pub verify: bool,

    #[arg(
        long = "log",
        default_value_t = 1,
        help = "日志级别：1=INFO（默认），2=DEBUG（调试信息），3=TRACE（完整原始 hex dump）"
    )]
    pub log_level: u8,

    #[arg(
        long = "quiet",
        default_value_t = false,
        help = "静默模式（跳过所有 info 输出，只输出错误和最终结果）"
    )]
    pub quiet: bool,

    #[arg(
        long = "quiet_dump",
        default_value_t = false,
        help = "静默 dump 模式（不打印进度条和 USB 读取日志）"
    )]
    pub quiet_dump: bool,

    #[arg(
        long = "usb_log",
        default_value_t = false,
        help = "启用 USB 通信追踪日志（输出到 usb_debug.log）"
    )]
    pub usb_log: bool,

    #[arg(
        long = "log_file",
        value_name = "FILE",
        help = "把全部日志同步 tee 到指定文件（追加模式；与 --usb_log 独立）"
    )]
    pub log_file: Option<String>,

    #[arg(
        long = "trace_capacity",
        value_name = "N",
        help = "进程内环形日志容量（条数，默认 20000 ≈ 5MB）。容量固定，覆盖最旧记录，序号连续"
    )]
    pub trace_capacity: Option<usize>,

    #[arg(
        long = "dump_trace",
        value_name = "FILE",
        help = "运行结束后把进程内环形日志导出为 JSONL 文件（失败诊断/回放用）"
    )]
    pub dump_trace: Option<String>,

    #[arg(
        long = "patch_da",
        default_value_t = true,
        help = "是否 patch DA（默认开启）"
    )]
    pub patch_da: bool,

    #[arg(
        long = "no_elevate",
        default_value_t = false,
        help = "跳过管理员提权检查（已手动以管理员身份运行时使用）"
    )]
    pub no_elevate: bool,

    #[arg(
        long = "mode",
        default_value = "brom",
        help = "工作模式：brom（默认，完整BROM流程）、preloader（Preloader VCOM，跳过bypass）、auto（自动检测，预留）"
    )]
    pub mode: String,

    #[arg(
        long = "exploit",
        value_name = "KIND",
        value_parser = ["kamakiri2", "carbonara", "heapb8"],
        help = "漏洞利用方式：kamakiri2（默认）| carbonara（DA2 hash 覆写）| heapb8（V6/XML 堆溢出，需 XML 链路）"
    )]
    pub exploit: Option<String>,

    #[arg(
        long = "da_x_speed",
        default_value_t = 3,
        value_parser = clap::value_parser!(u8).range(1..=3),
        help = "DA 加载速度：1=完整协议、2=快速跳过可选查询、3=极速（默认，跳过所有可选查询）"
    )]
    pub da_x_speed: u8,

    #[arg(
        long = "skip",
        help = "rl 命令跳过的分区名（逗号分隔），例如 --skip userdata,metadata,super"
    )]
    pub skip_partitions: Option<String>,

    #[arg(
        help = "要执行的命令",
        long_help = "可用命令:\n\
  分区操作:\n\
    printgpt                    打印 GPT 分区表 + eMMC 信息 + super 动态分区树\n\
    r <part> <file>             读取分区到文件（自动识别动态分区）\n\
      r boot boot.img           读取 boot 分区\n\
      r boot1 boot1.bin         读取 eMMC boot1（特殊分区）\n\
      r system system.img       自动从 super 读取动态分区\n\
      r super --dp system_b system_b.img  读取 super 内指定动态分区\n\
      r gpt <dir>               读取 GPT 原始数据到目录
      w gpt <file>              写回 GPT 原始数据（r gpt 的逆操作，eMMC）\n\
    rl <dir> [--skip <...>]     读取全部分区到目录（逗号分隔跳过列表）\n\
    w <part> <file>             写入文件到分区（自动识别动态分区）\n\
    wl <dir>                    从目录恢复全部分区（匹配 .bin/.img）\n\
    e <part>                    擦除分区\n\
  信息查询:\n\
    zyb get_build_prop [part]   读取 build.prop（默认 system 分区）\n\
    slot show|a|b               显示/切换 A/B 槽位\n\
  安全与解锁:\n\
    zyb seccfg unlock           解锁 Bootloader（seccfg V3/V4 + 自动禁用 vbmeta）\n\
    zyb seccfg lock             锁定 Bootloader（seccfg V3/V4）\n\
    zyb seccfg info [文件]      查看 seccfg 状态（hwtype/锁状态/镜像列表）\n\
    zyb oem unlock              FRP OEM 解锁（修改 frp 分区标志位）\n\
    zyb oem lock                FRP OEM 回锁\n\
    zyb vbmeta <0-3>            修补 vbmeta（0=关闭验证 1=启用 2/3=保留）\n\
    zyb erase_data              清除用户数据 + metadata（恢复出厂设置）\n\
    frp                         FRP OEM 解锁（zyb oem unlock 的别名）\n\
  重启控制:\n\
    reboot [mode] [--via way]   重启设备（默认 system）\n\
      reboot fastboot           重启到 Bootloader（lk fastboot，仅 BROM 模式）\n\
      reboot recovery           重启到 Recovery\n\
      reboot fastbootd          重启到 fastbootd（userspace fastboot）\n\
      reboot meta               重启到 META 模式\n\
      --via misc|para|da|xml|preloader   重启途径（默认 misc）\n\
  其他:\n\
    dumppreloader               从 RAM 提取 Preloader（BROM Exploit）\n\
    adb                         在 DA 模式下开启 ADB 并重启\n\
    peek <addr> [size]          读取设备内存（默认 4 字节），输出 hex dump\n\
    poke <addr> <hex>           写入数据到设备内存\n\
    fs_shell                    交互式浏览 super 分区文件系统\n\
    multi \"<cmd1>;<cmd2>...\"   一次 DA 会话执行多个命令\n\
    plan <op>                   离线查看规划（≥2 条路径 + 选择理由，不连接设备）
    heapb8 <da1> <da2>          离线构建 heapb8 利用计划（--addr/--uart/--hw-code）
    replay <file.jsonl>         离线分析 --dump-trace 导出的 JSONL 轨迹
    serial                      列举本机 COM/串口设备
    genkey [N] [--seed N]       离线生成 RPMB 密钥（上游 generatekeys）
    cryptinfo <mode> <file>     离线加密分诊（fstab/boot/ramdisk/userdata）
    helpall                     打印全部命令 + 扩展选项速查表
    run <script.json>           从 JSON 脚本文件批量执行命令"
    )]
    pub command: Option<String>,

    #[arg(
        long = "data-dir",
        help = "指定数据目录（由 GUI 传入；默认使用程序所在目录下的 data/，含 payload/ 与 bin/ 子目录）"
    )]
    pub data_dir: Option<String>,

    #[arg(
        long = "yes",
        default_value_t = false,
        help = "危险操作（写/擦重点分区、seccfg、vbmeta）直接放行：跳过交互与警告。供脚本/程序调用；交互式使用时请用 y/N 确认"
    )]
    pub yes: bool,

    #[arg(
        long = "sim",
        visible_alias = "port",
        value_name = "SPEC",
        help = "离线仿真：内置预设名（v5-clean/v5-sla/v5-daa/v6/v6-heapb8/ufs-ab/flaky/unplug/no-emmc-info/v5-eol-warning/v5-eol-urgent）或 .sim 画像文件\
                ；也接受 --port mock://<SPEC> 写法"
    )]
    pub sim: Option<String>,

    #[arg(
        long = "sim-state",
        value_name = "FILE",
        help = "仿真设备 flash 状态文件：跨进程保留写入/擦除结果（演示断点续传、模拟拔插重连）"
    )]
    pub sim_state: Option<String>,

    #[arg(
        long = "sim-chaos",
        default_value_t = false,
        help = "混沌仿真：随机丢包 / 静默 / 瞬时超时 / 位翻转，逼出读写与续传的抗干扰缺陷（默认关闭，默认最稳）"
    )]
    pub sim_chaos: bool,

    #[arg(
        long = "sim-chaos-seed",
        value_name = "N",
        help = "混沌仿真的随机种子（固定种子可复现同一次故障序列；缺省用内置固定种子）"
    )]
    pub sim_chaos_seed: Option<u64>,

    #[arg(
        long = "max-retries",
        value_name = "N",
        default_value_t = 3,
        help = "瞬时超时的有界重试次数（仅读方向；断开/静默一律立刻失败）。默认 3"
    )]
    pub max_retries: u32,

    #[arg(allow_hyphen_values = true, help = "命令参数")]
    pub args: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::ExploitKind;

    #[test]
    fn exploit_kind_normalizes_aliases() {
        assert_eq!(ExploitKind::from_cli("heapb8"), Some(ExploitKind::HeapB8));
        assert_eq!(ExploitKind::from_cli("Heap-B8"), Some(ExploitKind::HeapB8));
        assert_eq!(
            ExploitKind::from_cli("heap_bait"),
            Some(ExploitKind::HeapB8)
        );
        assert_eq!(
            ExploitKind::from_cli("KAMAKIRI2"),
            Some(ExploitKind::Kamakiri2)
        );
        assert_eq!(ExploitKind::from_cli("kami"), Some(ExploitKind::Kamakiri2));
        assert_eq!(
            ExploitKind::from_cli("carbon"),
            Some(ExploitKind::Carbonara)
        );
        assert_eq!(ExploitKind::from_cli("unknown"), None);
    }

    #[test]
    fn exploit_kind_names() {
        assert_eq!(ExploitKind::Kamakiri2.name(), "kamakiri2");
        assert_eq!(ExploitKind::Carbonara.name(), "carbonara");
        assert_eq!(ExploitKind::HeapB8.name(), "heapb8");
    }
}
