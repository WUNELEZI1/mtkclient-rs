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
    /// V6/XML DA heap overflow (heapbait / heapb8, CVE-2025-20658).
    HeapB8,
    /// First-gen Kamakiri (legacy chips only, dead-code path).
    Kamakiri1,
    /// Preloader-mode kamakiri (WIP).
    KamakiriPl,
    /// CVE-2022-20069 (Preloader USB integer overflow).
    Cve20069,
    /// CVE-2023-20696 (offline certificate forgery).
    Cve202320696,
    /// Amonet (GCPU path, legacy, dead-code).
    Amonet,
    /// Hashimoto (CQDMA path, legacy, dead-code).
    Hashimoto,
}

#[allow(dead_code)]
impl ExploitKind {
    /// Normalized parse: keep ASCII alphanumerics, lowercase, compatible with common aliases.
    ///
    /// Accepts every technique in the exploit registry plus CVE identifiers, so
    /// `--exploit cve-20069` (advertised in `dispatch/state.rs`) actually works.
    pub fn from_cli(s: &str) -> Option<Self> {
        let key: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        match key.as_str() {
            "kamakiri2" | "kamakiri" | "kami" | "linecode" => Some(Self::Kamakiri2),
            "carbonara" | "carbon" => Some(Self::Carbonara),
            "heapb8" | "heapbait" | "heap8" | "heap" | "cve202520658" | "chimera" => {
                Some(Self::HeapB8)
            }
            "kamakiri1" | "kami1" => Some(Self::Kamakiri1),
            "kamakiripl" | "kamikiripl" | "kpl" => Some(Self::KamakiriPl),
            "cve20069" | "cve202220069" | "cve20435" | "cve202220435" => Some(Self::Cve20069),
            "cve202320696" | "pwnage24" | "certforge" => Some(Self::Cve202320696),
            "amonet" => Some(Self::Amonet),
            "hashimoto" => Some(Self::Hashimoto),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Kamakiri2 => "kamakiri2",
            Self::Carbonara => "carbonara",
            Self::HeapB8 => "heapb8",
            Self::Kamakiri1 => "kamakiri",
            Self::KamakiriPl => "kamakiripl",
            Self::Cve20069 => "cve-20069",
            Self::Cve202320696 => "cve-2023-20696",
            Self::Amonet => "amonet",
            Self::Hashimoto => "hashimoto",
        }
    }

    /// Whether this technique is execution-ready (Adapted status) rather than
    /// a documented dead-code / WIP path. Used to warn users on explicit select.
    pub const fn is_adapted(self) -> bool {
        matches!(self, Self::Kamakiri2 | Self::Carbonara | Self::Cve20069)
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
    /// Work mode: `auto` (default — auto-detect BROM then Preloader), `brom`
    /// (forced BROM flow), `preloader` (Preloader VCOM). Auto is fully
    /// implemented in `ConnectionManager::smart_init`.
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
            // Smart default: auto-probe BROM (PID 0x0003) then fall back to
            // Preloader (0x2000). Beginners no longer need to know which mode
            // their chip is in; V6/patched-BROM devices work out of the box.
            mode: "auto".to_string(),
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
    ///
    /// On Android a bad argument must not kill the hosting app, so the JNI path
    /// uses [`Cli::try_parse_from`] instead.
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub fn parse_from(argv: Vec<String>) -> Self {
        match Self::try_parse_from(argv) {
            Ok(cli) => cli,
            Err(e) => {
                eprintln!("Argument error: {e}");
                std::process::exit(2);
            }
        }
    }

    /// Non-exiting variant of [`Cli::parse_from`].
    pub fn try_parse_from(argv: Vec<String>) -> Result<Self, String> {
        super::argparse::parse_from(argv).map_err(|e| format!("Argument error: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::ExploitKind;

    #[test]
    fn try_parse_from_reports_errors_without_exiting() {
        // The JNI path must get an Err instead of process::exit on bad input.
        use crate::cmd::cli::Cli;

        let err = Cli::try_parse_from(vec![
            "mtkclient-rs".into(),
            "--definitely-not-a-flag".into(),
        ]);
        assert!(err.is_err());
        let ok = Cli::try_parse_from(vec!["mtkclient-rs".into(), "printgpt".into()]);
        assert!(ok.is_ok());
    }

    #[test]
    fn exploit_kind_accepts_full_registry_and_cves() {
        // Every registry technique + CVE must be selectable — fixes the bug where
        // `--exploit cve-20069` was advertised but rejected by the parser.
        assert_eq!(
            ExploitKind::from_cli("cve-20069"),
            Some(ExploitKind::Cve20069)
        );
        assert_eq!(
            ExploitKind::from_cli("CVE-2022-20069"),
            Some(ExploitKind::Cve20069)
        );
        assert_eq!(
            ExploitKind::from_cli("cve-2023-20696"),
            Some(ExploitKind::Cve202320696)
        );
        assert_eq!(
            ExploitKind::from_cli("cve-2025-20658"),
            Some(ExploitKind::HeapB8)
        );
        assert_eq!(
            ExploitKind::from_cli("kamakiripl"),
            Some(ExploitKind::KamakiriPl)
        );
        assert_eq!(ExploitKind::from_cli("amonet"), Some(ExploitKind::Amonet));
        assert_eq!(
            ExploitKind::from_cli("hashimoto"),
            Some(ExploitKind::Hashimoto)
        );
        // kamakiri1 is its own legacy path, not an alias of kamakiri2.
        assert_eq!(
            ExploitKind::from_cli("kamakiri1"),
            Some(ExploitKind::Kamakiri1)
        );
        assert!(ExploitKind::Kamakiri2.is_adapted());
        assert!(!ExploitKind::Amonet.is_adapted());
        assert!(ExploitKind::Cve20069.is_adapted());
    }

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
