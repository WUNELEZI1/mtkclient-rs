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

pub struct Cli {
    /// 指定 DA2 文件路径
    pub da2_path: Option<String>,
    /// 指定 preloader 文件路径
    pub preloader_path: Option<String>,
    /// 指定 DA loader 文件路径
    pub loader_path: Option<String>,
    /// 指定分区类型
    pub parttype: Option<String>,
    /// 指定偏移地址
    pub offset: Option<u64>,
    /// 指定长度
    pub length: Option<u64>,
    /// 指定扇区号
    pub sector: Option<u32>,
    /// 指定扇区数
    pub sectors: Option<u32>,
    /// 写入后校验
    pub verify: bool,
    /// 日志级别：1=INFO（默认），2=DEBUG（调试信息），3=TRACE（完整原始 hex dump）
    pub log_level: u8,
    /// 静默模式（跳过所有 info 输出，只输出错误和最终结果）
    pub quiet: bool,
    /// 静默 dump 模式（不打印进度条和 USB 读取日志）
    pub quiet_dump: bool,
    /// 启用 USB 通信追踪日志（输出到 usb_debug.log）
    pub usb_log: bool,
    /// 把全部日志同步 tee 到指定文件（追加模式；与 --usb_log 独立）
    pub log_file: Option<String>,
    /// 进程内环形日志容量（条数，默认 20000 ≈ 5MB）。容量固定，覆盖最旧记录，序号连续
    pub trace_capacity: Option<usize>,
    /// 运行结束后把进程内环形日志导出为 JSONL 文件（失败诊断/回放用）
    pub dump_trace: Option<String>,
    /// 是否 patch DA（默认开启）
    pub patch_da: bool,
    /// 跳过管理员提权检查（已手动以管理员身份运行时使用）
    pub no_elevate: bool,
    /// 工作模式：brom（默认，完整BROM流程）、preloader（Preloader VCOM，跳过bypass）、auto（自动检测，预留）
    pub mode: String,
    /// 漏洞利用方式：kamakiri2（默认）| carbonara（DA2 hash 覆写）| heapb8（V6/XML 堆溢出，需 XML 链路）
    pub exploit: Option<String>,
    /// DA 加载速度：1=完整协议、2=快速跳过可选查询、3=极速（默认，跳过所有可选查询）
    pub da_x_speed: u8,
    /// rl 命令跳过的分区名（逗号分隔），例如 --skip userdata,metadata,super
    pub skip_partitions: Option<String>,
    /// 要执行的命令
    pub command: Option<String>,
    /// 指定数据目录（由 GUI 传入；默认使用程序所在目录下的 data/，含 payload/ 与 bin/ 子目录）
    pub data_dir: Option<String>,
    /// 危险操作（写/擦重点分区、seccfg、vbmeta）直接放行：跳过交互与警告。供脚本/程序调用；交互式使用时请用 y/N 确认
    pub yes: bool,
    /// 离线仿真：内置预设名（v5-clean/v5-sla/v5-daa/v6/v6-heapb8/ufs-ab/flaky/unplug/no-emmc-info/v5-eol-warning/v5-eol-urgent）或 .sim 画像文件 ；也接受 --port mock://<SPEC> 写法
    pub sim: Option<String>,
    /// 仿真设备 flash 状态文件：跨进程保留写入/擦除结果（演示断点续传、模拟拔插重连）
    pub sim_state: Option<String>,
    /// 混沌仿真：随机丢包 / 静默 / 瞬时超时 / 位翻转，逼出读写与续传的抗干扰缺陷（默认关闭，默认最稳）
    pub sim_chaos: bool,
    /// 混沌仿真的随机种子（固定种子可复现同一次故障序列；缺省用内置固定种子）
    pub sim_chaos_seed: Option<u64>,
    /// 瞬时超时的有界重试次数（仅读方向；断开/静默一律立刻失败）。默认 3
    pub max_retries: u32,
    /// 命令参数
    pub args: Vec<String>,
}

impl Cli {
    /// Defaults mirror the old `#[arg(default_value_t = ...)]` attributes.
    pub fn default() -> Self {
        Self {
            da2_path: None,
            preloader_path: None,
            loader_path: None,
            parttype: None,
            offset: None,
            length: None,
            sector: None,
            sectors: None,
            verify: false,
            log_level: 1,
            quiet: false,
            quiet_dump: false,
            usb_log: false,
            log_file: None,
            trace_capacity: None,
            dump_trace: None,
            patch_da: true,
            no_elevate: false,
            mode: "brom".to_string(),
            exploit: None,
            da_x_speed: 3,
            skip_partitions: None,
            command: None,
            data_dir: None,
            yes: false,
            sim: None,
            sim_state: None,
            sim_chaos: false,
            sim_chaos_seed: None,
            max_retries: 3,
            args: Vec::new(),
        }
    }

    /// Parse an argv slice (argv[0] included), replacing `clap::Parser::parse_from`.
    pub fn parse_from(argv: Vec<String>) -> Self {
        match super::argparse::parse_from(argv) {
            Ok(cli) => cli,
            Err(e) => {
                eprintln!("参数错误: {e}");
                std::process::exit(2);
            }
        }
    }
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
