//! `printgpt`: print the GPT partition table.
//!
//! This is the first op that goes entirely through the Orchestrator: it only declares
//! `StorageRead | GptParsed` and no longer decides "bypass first or DA first" itself.

use log::{debug, info};

use super::{Op, OpCtx, OpOutcome};
use crate::core::capability::{Capability, CapabilitySet};

/// Print the GPT partition table.
pub struct PrintGptOp;

impl PrintGptOp {
    pub fn required() -> CapabilitySet {
        CapabilitySet::EMPTY
            .with(Capability::StorageRead)
            .with(Capability::GptParsed)
    }
}

impl Op for PrintGptOp {
    fn name(&self) -> &'static str {
        "printgpt"
    }

    fn required_caps(&self) -> CapabilitySet {
        Self::required()
    }

    fn run(&self, ctx: &mut OpCtx<'_>) -> Result<OpOutcome, String> {
        let info = ctx.session.device_info()?;

        println!();
        println!("──────── 设备信息 ────────");
        let emmc_desc = format!("  ({})", info.emmc_type);
        println!(
            "  芯片: {}  hw=0x{:04X}  da=0x{:04X}  {}{}",
            if info.name.is_empty() {
                "unknown"
            } else {
                &info.name
            },
            info.hw_code,
            info.da_code,
            info.protocol,
            emmc_desc
        );
        if let Some(slot) = info.slot {
            println!("  活动槽   : {}", slot);
        }
        if !info.cid.is_empty() {
            let cid: String = info.cid.iter().map(|b| format!("{:02X}", b)).collect();
            println!("  CID      : {}", cid);
        }
        println!(
            "  Boot1: 0x{:08X} ({:.2} MB)   Boot2: 0x{:08X} ({:.2} MB)",
            info.boot1,
            info.boot1 as f64 / 1_048_576.0,
            info.boot2,
            info.boot2 as f64 / 1_048_576.0
        );
        println!(
            "  用户区: 0x{:08X} ({:.2} MB)   块大小: {}",
            info.user,
            info.user as f64 / 1_048_576.0,
            info.block
        );
        // Phase 1.5.1: unified security summary from the single DeviceInfo.security field.
        println!("{}", format_security_line(info.security));
        // Phase 1.5.2: flash health summary (advisory; adds a warning on aging).
        println!("{}", format_health_line(info.health));

        let gpt = ctx
            .session
            .gpt()
            .ok_or_else(|| "GPT 未解析（能力 GptParsed 未真正获得）".to_string())?
            .to_vec();
        let parsed = crate::partition::GptInfo::parse(&gpt)?;
        let count = parsed.partitions().len();

        // super dynamic partitions: read metadata on real devices; None on the simulator
        let sup = ctx.session.super_metadata();
        // Render through the partition-layer facade so output matches the legacy `printgpt` command
        crate::partition::render::print_gpt_table_public(
            &gpt,
            info.boot1,
            info.boot2,
            sup.as_ref(),
        );
        info!("GPT 读取成功：{} 个分区", count);

        let mut outcome = OpOutcome {
            summary: format!("GPT 已解析，{} 个分区", count),
            artifacts: Vec::new(),
            facts: vec![("partitions".into(), count.to_string())],
        };

        if ctx.write_artifacts {
            match crate::partition::generate_scatter_from_gpt(&gpt, "scatter.txt") {
                Ok(parts) => {
                    debug!("scatter.txt 已生成 ({} 分区)", parts.len());
                    outcome.artifacts.push("scatter.txt".into());
                }
                Err(e) => debug!("scatter 生成失败: {}", e),
            }
            if ctx.log_level >= 3 {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let file = format!("gpt_debug_{}.bin", ts);
                if std::fs::write(&file, &gpt).is_ok() {
                    outcome.artifacts.push(file);
                }
            }
        }

        Ok(outcome)
    }
}

/// Phase 1.5.1: render the unified device security summary.
///
/// Kept as a pure function so the exact wording is assertable in tests (the whole point of a
/// "single display entry" is that real and simulated backends produce the same text).
fn format_security_line(security: crate::core::safety::SafetyFlags) -> String {
    let names = security.names();
    let unknown = security.unknown_bits();
    if !security.any() {
        return "  安全状态: 无保护（所有已知安全位全关）".to_string();
    }
    // Absolute defence: never present an unrecognised security bit as "no protection".
    let mut parts = names;
    if unknown != 0 {
        parts.push("unknown");
    }
    let unknown_note = if unknown != 0 {
        format!(" ⚠ 未知安全位 0x{:X}（按需 bypass 保守处理）", unknown)
    } else {
        String::new()
    };
    let bypass = if security.requires_da_bypass() {
        " — 加载 DA 前需 bypass"
    } else {
        ""
    };
    format!(
        "  安全状态: 0x{:03X} [{}]{}{}",
        security.raw(),
        parts.join(" "),
        bypass,
        unknown_note
    )
}

/// Phase 1.5.2: render the flash health summary (advisory only, never gates an op).
///
/// Pure function so the exact wording is assertable. The bricking-risk warning is only
/// emitted for warning/critical grades — an `Unknown` snapshot is explicitly labelled
/// as "not assessed" and never misrepresented as healthy.
fn format_health_line(health: crate::core::flash_health::FlashHealth) -> String {
    use crate::core::flash_health::HealthGrade;

    let life = |v: Option<u8>| match v {
        Some(b) => format!("0x{:02X}", b),
        None => "--".to_string(),
    };
    let detail = format!(
        "eol={} life_a={} life_b={}",
        health.pre_eol.label(),
        life(health.life_a),
        life(health.life_b)
    );
    if health.grade == HealthGrade::Unknown {
        format!(
            "  闪存健康: 未知（{}；未读取到标准健康字节，不判定为健康）",
            detail
        )
    } else if health.needs_warning() {
        format!(
            "  闪存健康: {}（{}） ⚠ 硬件老化，有变砖风险",
            health.grade.label(),
            detail
        )
    } else {
        format!("  闪存健康: 正常（{}）", detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::flash_health::{EolInfo, FlashHealth, HealthGrade};
    use crate::core::safety::SafetyFlags;

    #[test]
    fn security_line_no_protection() {
        let s = format_security_line(SafetyFlags::NONE);
        assert!(s.contains("无保护"), "实际: {}", s);
    }

    #[test]
    fn security_line_shows_sla_daa_and_bypass_hint() {
        let f = SafetyFlags::from_raw(SafetyFlags::SLA | SafetyFlags::DAA);
        let s = format_security_line(f);
        assert!(s.contains("sla"), "实际: {}", s);
        assert!(s.contains("daa"), "实际: {}", s);
        assert!(s.contains("0x006"), "实际: {}", s);
        assert!(s.contains("需 bypass"), "实际: {}", s);
    }

    #[test]
    fn security_line_sbc_alone_has_no_bypass_hint() {
        let s = format_security_line(SafetyFlags::from_raw(SafetyFlags::SBC));
        assert!(s.contains("sbc"), "实际: {}", s);
        assert!(!s.contains("需 bypass"), "实际: {}", s);
    }

    #[test]
    fn security_line_unknown_bit_never_claims_no_protection() {
        let s = format_security_line(SafetyFlags::from_raw(0x200));
        assert!(!s.contains("无保护"), "实际: {}", s);
        assert!(s.contains("unknown"), "实际: {}", s);
        assert!(s.contains("0x200"), "实际: {}", s);
    }

    #[test]
    fn security_line_shows_newly_supported_bits() {
        let f = SafetyFlags::from_raw(SafetyFlags::EPP_PARAM | SafetyFlags::SCTRL_CERT);
        let s = format_security_line(f);
        assert!(s.contains("epp_param"), "实际: {}", s);
        assert!(s.contains("sctrl_cert"), "实际: {}", s);
    }

    #[test]
    fn health_line_unknown_never_claims_healthy() {
        let s = format_health_line(FlashHealth::default());
        assert!(s.contains("未知"), "实际: {}", s);
        assert!(!s.contains("正常"), "实际: {}", s);
        assert!(!s.contains("变砖"), "实际: {}", s);
    }

    #[test]
    fn health_line_healthy_has_no_warning() {
        let h = FlashHealth::from_fields(EolInfo::Normal, Some(0x01), Some(0x01));
        assert_eq!(h.grade, HealthGrade::Healthy);
        let s = format_health_line(h);
        assert!(s.contains("正常"), "实际: {}", s);
        assert!(!s.contains("变砖"), "实际: {}", s);
    }

    #[test]
    fn health_line_aging_emits_bricking_warning() {
        let h = FlashHealth::from_fields(EolInfo::Warning, Some(0x05), Some(0x05));
        let s = format_health_line(h);
        assert!(s.contains("变砖"), "实际: {}", s);
        assert!(s.contains("老化警告"), "实际: {}", s);
    }

    #[test]
    fn health_line_critical_emits_bricking_warning() {
        let h = FlashHealth::from_fields(EolInfo::Urgent, Some(0x0B), Some(0x0A));
        let s = format_health_line(h);
        assert!(s.contains("变砖"), "实际: {}", s);
        assert!(s.contains("严重老化"), "实际: {}", s);
    }
}
