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

        let out_line = crate::partition::render::out_line;
        out_line("");
        out_line("──────── Device info ────────");
        let emmc_desc = format!("  ({})", info.emmc_type);
        out_line(&format!(
            "  Chip: {}  hw=0x{:04X}  da=0x{:04X}  {}{}",
            if info.name.is_empty() {
                "unknown"
            } else {
                &info.name
            },
            info.hw_code,
            info.da_code,
            info.protocol,
            emmc_desc
        ));
        if let Some(slot) = info.slot {
            out_line(&format!("  Active slot   : {}", slot));
        }
        if !info.cid.is_empty() {
            let cid: String = info.cid.iter().map(|b| format!("{:02X}", b)).collect();
            out_line(&format!("  CID      : {}", cid));
        }
        out_line(&format!(
            "  Boot1: 0x{:08X} ({:.2} MB)   Boot2: 0x{:08X} ({:.2} MB)",
            info.boot1,
            info.boot1 as f64 / 1_048_576.0,
            info.boot2,
            info.boot2 as f64 / 1_048_576.0
        ));
        out_line(&format!(
            "  User area: 0x{:08X} ({:.2} MB)   block size: {}",
            info.user,
            info.user as f64 / 1_048_576.0,
            info.block
        ));
        // Phase 1.5.1: unified security summary from the single DeviceInfo.security field.
        out_line(&format_security_line(info.security));
        // Phase 1.5.2: flash health summary (advisory; adds a warning on aging).
        out_line(&format_health_line(info.health));

        let gpt = ctx
            .session
            .gpt()
            .ok_or_else(|| {
                "GPT not parsed (capability GptParsed not actually acquired)".to_string()
            })?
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
        info!("GPT read succeeded: {} partitions", count);

        let mut outcome = OpOutcome {
            summary: format!("GPT parsed, {} partitions", count),
            artifacts: Vec::new(),
            facts: vec![("partitions".into(), count.to_string())],
        };

        if ctx.write_artifacts {
            match crate::partition::generate_scatter_from_gpt(&gpt, "scatter.txt") {
                Ok(parts) => {
                    debug!("scatter.txt generated ({} partitions)", parts.len());
                    outcome.artifacts.push("scatter.txt".into());
                }
                Err(e) => debug!("scatter generation failed: {}", e),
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
        return "  Security state: unprotected (all known security bits off)".to_string();
    }
    // Absolute defence: never present an unrecognised security bit as "no protection".
    let mut parts = names;
    if unknown != 0 {
        parts.push("unknown");
    }
    let unknown_note = if unknown != 0 {
        format!(
            " Warning: unknown security bit 0x{:X} (handled conservatively with bypass as needed)",
            unknown
        )
    } else {
        String::new()
    };
    let bypass = if security.requires_da_bypass() {
        " - bypass required before loading DA"
    } else {
        ""
    };
    format!(
        "  Security state: 0x{:03X} [{}]{}{}",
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
            "  Flash health: unknown ({}; no standard health byte read, not judged healthy)",
            detail
        )
    } else if health.needs_warning() {
        format!(
            "  Flash health: {} ({}) - hardware wear; bricking risk",
            health.grade.label(),
            detail
        )
    } else {
        format!("  Flash health: normal ({})", detail)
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
        assert!(s.contains("unprotected"), "actual: {}", s);
    }

    #[test]
    fn security_line_shows_sla_daa_and_bypass_hint() {
        let f = SafetyFlags::from_raw(SafetyFlags::SLA | SafetyFlags::DAA);
        let s = format_security_line(f);
        assert!(s.contains("sla"), "actual: {}", s);
        assert!(s.contains("daa"), "actual: {}", s);
        assert!(s.contains("0x006"), "actual: {}", s);
        assert!(s.contains("bypass required"), "actual: {}", s);
    }

    #[test]
    fn security_line_sbc_alone_has_no_bypass_hint() {
        let s = format_security_line(SafetyFlags::from_raw(SafetyFlags::SBC));
        assert!(s.contains("sbc"), "actual: {}", s);
        assert!(!s.contains("bypass required"), "actual: {}", s);
    }

    #[test]
    fn security_line_unknown_bit_never_claims_no_protection() {
        let s = format_security_line(SafetyFlags::from_raw(0x200));
        assert!(!s.contains("unprotected"), "actual: {}", s);
        assert!(s.contains("unknown"), "actual: {}", s);
        assert!(s.contains("0x200"), "actual: {}", s);
    }

    #[test]
    fn security_line_shows_newly_supported_bits() {
        let f = SafetyFlags::from_raw(SafetyFlags::EPP_PARAM | SafetyFlags::SCTRL_CERT);
        let s = format_security_line(f);
        assert!(s.contains("epp_param"), "actual: {}", s);
        assert!(s.contains("sctrl_cert"), "actual: {}", s);
    }

    #[test]
    fn health_line_unknown_never_claims_healthy() {
        let s = format_health_line(FlashHealth::default());
        assert!(s.contains("unknown"), "actual: {}", s);
        assert!(!s.contains("normal"), "actual: {}", s);
        assert!(!s.contains("bricking risk"), "actual: {}", s);
    }

    #[test]
    fn health_line_healthy_has_no_warning() {
        let h = FlashHealth::from_fields(EolInfo::Normal, Some(0x01), Some(0x01));
        assert_eq!(h.grade, HealthGrade::Healthy);
        let s = format_health_line(h);
        assert!(s.contains("normal"), "actual: {}", s);
        assert!(!s.contains("bricking risk"), "actual: {}", s);
    }

    #[test]
    fn health_line_aging_emits_bricking_warning() {
        let h = FlashHealth::from_fields(EolInfo::Warning, Some(0x05), Some(0x05));
        let s = format_health_line(h);
        assert!(s.contains("bricking risk"), "actual: {}", s);
        assert!(s.contains("Wear warning"), "actual: {}", s);
    }

    #[test]
    fn health_line_critical_emits_bricking_warning() {
        let h = FlashHealth::from_fields(EolInfo::Urgent, Some(0x0B), Some(0x0A));
        let s = format_health_line(h);
        assert!(s.contains("bricking risk"), "actual: {}", s);
        assert!(s.contains("Severe wear"), "actual: {}", s);
    }
}
