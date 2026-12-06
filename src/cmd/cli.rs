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
    /// Path of the DA2 file.
    pub da2_path: Option<String>,
    /// Path of the preloader file.
    pub preloader_path: Option<String>,
    /// Path of the DA loader file.
    pub loader_path: Option<String>,
    /// Partition type to operate on.
    pub parttype: Option<String>,
    /// Offset address.
    pub offset: Option<u64>,
    /// Length.
    pub length: Option<u64>,
    /// Sector number.
    pub sector: Option<u32>,
    /// Number of sectors.
    pub sectors: Option<u32>,
    /// Verify after writing.
    pub verify: bool,
    /// Log level: 1 = INFO (default), 2 = DEBUG (diagnostic detail), 3 = TRACE (full raw hex dump).
    pub log_level: u8,
    /// Quiet mode: skip every info output, print only errors and the final result.
    pub quiet: bool,
    /// Quiet dump mode: do not print the progress bar or the USB read logs.
    pub quiet_dump: bool,
    /// Enable USB traffic tracing (written to usb_debug.log).
    pub usb_log: bool,
    /// Tee all logs synchronously into the given file (append mode; independent of `--usb_log`).
    pub log_file: Option<String>,
    /// In-process ring-log capacity in records (default 20000, roughly 5 MB). The capacity is
    /// fixed: the oldest records are overwritten and sequence numbers stay contiguous.
    pub trace_capacity: Option<usize>,
    /// After the run, export the in-process ring log to a JSONL file (failure diagnosis / replay).
    pub dump_trace: Option<String>,
    /// Whether to patch the DA (enabled by default).
    pub patch_da: bool,
    /// Skip the administrator elevation check (for runs already elevated manually).
    pub no_elevate: bool,
    /// Work mode: brom (default, full BROM flow), preloader (Preloader VCOM, skips bypass),
    /// auto (auto-detection, reserved for future use).
    pub mode: String,
    /// Exploit: kamakiri2 (default) | carbonara (DA2 hash overwrite) | heapb8 (V6/XML heap
    /// overflow, requires the XML path).
    pub exploit: Option<String>,
    /// DA load speed: 1 = full protocol, 2 = fast (skip the optional queries), 3 = maximum
    /// speed (default, skips all optional queries).
    pub da_x_speed: u8,
    /// Partition names skipped by the `rl` command (comma-separated), e.g.
    /// `--skip userdata,metadata,super`.
    pub skip_partitions: Option<String>,
    /// Command to execute.
    pub command: Option<String>,
    /// Data directory (supplied by the GUI; by default the `data/` directory next to the
    /// program, which holds the `payload/` and `bin/` subdirectories).
    pub data_dir: Option<String>,
    /// Let dangerous operations (writing/erasing critical partitions, seccfg, vbmeta) through
    /// directly: skips the prompts and warnings. Meant for scripted/programmatic callers;
    /// interactive use should confirm with y/N.
    pub yes: bool,
    /// Offline simulation: a built-in preset name (v5-clean/v5-sla/v5-daa/v6/v6-heapb8/ufs-ab/
    /// flaky/unplug/no-emmc-info/v5-eol-warning/v5-eol-urgent) or a `.sim` profile file; the
    /// `--port mock://<SPEC>` form is also accepted.
    pub sim: Option<String>,
    /// Simulated device flash-state file: keeps write/erase results across processes
    /// (demonstrates resume after interruption and simulated unplug/reconnect).
    pub sim_state: Option<String>,
    /// Chaos simulation: random packet loss / silence / transient timeouts / bit flips, to
    /// surface interference-resistance defects in reads, writes and resume (disabled by
    /// default, which is the most stable setting).
    pub sim_chaos: bool,
    /// Random seed for chaos simulation (a fixed seed replays the same fault sequence; a
    /// built-in fixed seed is used when omitted).
    pub sim_chaos_seed: Option<u64>,
    /// Bounded retry count for transient timeouts (read direction only; disconnects and
    /// silences always fail immediately). Defaults to 3.
    pub max_retries: u32,
    /// Command arguments.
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

    /// Parse an argv slice (`argv[0]` included), replacing `clap::Parser::parse_from`.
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
