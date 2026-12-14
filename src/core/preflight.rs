//! Pre-flash health check (pre-flight report).
//!
//! A **pure, zero-IO** aggregator that turns several already-available inputs
//! into one auditable report and a conservative decision:
//!
//! - flash health (EXT_CSD 267–269, via [`crate::core::flash_health`]);
//! - partition alignment (write offset/size must be block-aligned);
//! - capacity match (image must fit the target partition — never truncate);
//! - image structural sanity (via [`crate::core::imgcheck`]).
//!
//! Absolute-defence rules (D1, correctness first):
//! - `Unknown` is **not** healthy. Missing health data is reported explicitly
//!   and never silently upgraded. The real backend's EXT_CSD channel is not
//!   wired yet, so real-device health stays `Unknown` (see `session::real`).
//! - `Critical` (severe wear, image too large, corrupt header, misalignment)
//!   produces [`PreflightDecision::Refuse`] unless the caller passes `force`.
//! - `Warning` produces [`PreflightDecision::ProceedWithWarning`]; the caller
//!   must still ask for confirmation.
//! - This module **never fabricates** a device capability or a health value:
//!   it only decides from the inputs it is given.
//!
//! Wiring the real EXT_CSD read channel is a separate, hardware-dependent step;
//! this framework is fully verifiable in simulation meanwhile.

use super::flash_health::{FlashHealth, HealthGrade};
use super::imgcheck::ImageCheck;

/// One check line in the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightItem {
    pub name: &'static str,
    pub status: ItemStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemStatus {
    Ok,
    Warning,
    Critical,
    /// The check could not be performed / data unavailable — not "OK".
    Unknown,
}

impl ItemStatus {
    pub const fn label(self) -> &'static str {
        match self {
            ItemStatus::Ok => "OK",
            ItemStatus::Warning => "WARNING",
            ItemStatus::Critical => "CRITICAL",
            ItemStatus::Unknown => "UNKNOWN",
        }
    }
}

/// What the caller should do with the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightDecision {
    /// All checks OK (or only advisory Unknown health with no hard failure).
    Proceed,
    /// Proceed only after an explicit confirmation.
    ProceedWithWarning,
    /// Do not write — a hard failure was detected.
    Refuse,
}

/// Inputs supplied by the caller (device/session layer). All are optional so
/// the framework can be exercised before the real EXT_CSD channel exists.
#[derive(Debug, Clone)]
pub struct PreflightInput {
    /// Flash health; defaults to `Unknown` (never assumed healthy).
    pub health: FlashHealth,
    /// Image structural check; `None` when not checked.
    pub image: Option<ImageCheck>,
    /// Image byte length.
    pub image_size: u64,
    /// Target partition byte capacity.
    pub partition_size: u64,
    /// Write start offset within the partition.
    pub write_offset: u64,
    /// Block size used by the DA for writes (e.g. 512).
    pub block_size: u64,
    /// Whether the caller explicitly forced past a Critical verdict.
    pub force: bool,
}

impl Default for PreflightInput {
    fn default() -> Self {
        Self {
            health: FlashHealth::default(),
            image: None,
            image_size: 0,
            partition_size: 0,
            write_offset: 0,
            block_size: 512,
            force: false,
        }
    }
}

/// The assembled pre-flight report.
#[derive(Debug, Clone)]
pub struct PreflightReport {
    pub items: Vec<PreflightItem>,
    pub decision: PreflightDecision,
    /// Worst health grade observed (handy for logs / the `preflight` command).
    pub health_grade: HealthGrade,
    /// Whether the caller forced past a Critical verdict (shown in the report).
    pub forced: bool,
}

impl PreflightReport {
    /// Overall worst status across all items.
    pub fn worst_status(&self) -> ItemStatus {
        let rank = |s: ItemStatus| match s {
            ItemStatus::Ok => 0,
            ItemStatus::Unknown => 1,
            ItemStatus::Warning => 2,
            ItemStatus::Critical => 3,
        };
        self.items
            .iter()
            .map(|i| i.status)
            .max_by_key(|&s| rank(s))
            .unwrap_or(ItemStatus::Unknown)
    }

    /// Render a compact, auditable report.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("Pre-flight check:\n");
        for item in &self.items {
            out.push_str(&format!(
                "  [{:<8}] {}: {}\n",
                item.status.label(),
                item.name,
                item.detail
            ));
        }
        out.push_str(&format!(
            "  Health grade: {} | overall: {}\n",
            self.health_grade.label(),
            self.worst_status().label()
        ));
        out.push_str(&format!(
            "  Decision: {}{}\n",
            match self.decision {
                PreflightDecision::Proceed => "PROCEED",
                PreflightDecision::ProceedWithWarning =>
                    "PROCEED WITH WARNING (confirmation required)",
                PreflightDecision::Refuse => "REFUSE (do not write)",
            },
            if self.forced { " [forced]" } else { "" }
        ));
        out
    }
}

/// Build a pre-flight report from the supplied inputs. Pure: no IO, no device.
pub fn preflight(input: &PreflightInput) -> PreflightReport {
    let mut items = Vec::new();

    // 1. Flash health — Unknown is never silently healthy.
    let health_status = match input.health.grade {
        HealthGrade::Healthy => ItemStatus::Ok,
        HealthGrade::Warning => ItemStatus::Warning,
        HealthGrade::Critical => ItemStatus::Critical,
        HealthGrade::Unknown => ItemStatus::Unknown,
    };
    items.push(PreflightItem {
        name: "flash-health",
        status: health_status,
        detail: format!(
            "grade={} pre_eol={} life_a={:?} life_b={:?}{}",
            input.health.grade.label(),
            input.health.pre_eol.label(),
            input.health.life_a,
            input.health.life_b,
            if health_status == ItemStatus::Unknown {
                " (unknown is NOT healthy; EXT_CSD channel may be unwired)"
            } else {
                ""
            }
        ),
    });

    // 2. Capacity match — a too-large image is a hard failure (no truncation).
    let capacity_status = if input.image_size == 0 {
        ItemStatus::Unknown
    } else if input.image_size <= input.partition_size {
        ItemStatus::Ok
    } else {
        ItemStatus::Critical
    };
    items.push(PreflightItem {
        name: "capacity",
        status: capacity_status,
        detail: format!(
            "image {} bytes / partition {} bytes{}",
            input.image_size,
            input.partition_size,
            if capacity_status == ItemStatus::Critical {
                " (image exceeds partition; refusing, no truncation)"
            } else {
                ""
            }
        ),
    });

    // 3. Alignment — DA writes whole blocks; unaligned start/size is dangerous.
    let bs = input.block_size.max(1);
    let aligned = input.write_offset.is_multiple_of(bs) && input.image_size.is_multiple_of(bs);
    let align_status = if input.image_size == 0 {
        ItemStatus::Unknown
    } else if aligned {
        ItemStatus::Ok
    } else {
        ItemStatus::Critical
    };
    items.push(PreflightItem {
        name: "alignment",
        status: align_status,
        detail: format!(
            "offset=0x{:X} size={} block_size={}{}",
            input.write_offset,
            input.image_size,
            bs,
            if align_status == ItemStatus::Critical {
                " (not block-aligned)"
            } else {
                ""
            }
        ),
    });

    // 4. Image structural sanity.
    if let Some(check) = &input.image {
        let status = if check.header_error.is_some() {
            ItemStatus::Critical
        } else {
            ItemStatus::Ok
        };
        items.push(PreflightItem {
            name: "image-header",
            status,
            detail: format!("kind={} {}", check.kind.as_str(), check.detail),
        });
    } else {
        items.push(PreflightItem {
            name: "image-header",
            status: ItemStatus::Unknown,
            detail: "image not checked (no header supplied)".to_string(),
        });
    }

    // Decision: any Critical → Refuse (unless forced, which downgrades to warning);
    // else any Warning → ProceedWithWarning; else Proceed. Unknown alone never refuses.
    let worst = items
        .iter()
        .map(|i| i.status)
        .max_by_key(|&s| match s {
            ItemStatus::Ok => 0,
            ItemStatus::Unknown => 1,
            ItemStatus::Warning => 2,
            ItemStatus::Critical => 3,
        })
        .unwrap_or(ItemStatus::Unknown);
    let decision = match worst {
        ItemStatus::Critical if !input.force => PreflightDecision::Refuse,
        ItemStatus::Critical /* forced */ | ItemStatus::Warning => {
            PreflightDecision::ProceedWithWarning
        }
        _ => PreflightDecision::Proceed,
    };

    PreflightReport {
        items,
        decision,
        health_grade: input.health.grade,
        forced: input.force,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::flash_health::EolInfo;
    use crate::core::imgcheck::ImageKind;

    fn healthy() -> FlashHealth {
        let mut v = vec![0u8; 512];
        v[267] = 0x01;
        v[268] = 0x01;
        v[269] = 0x01;
        FlashHealth::from_ext_csd(&v)
    }

    fn base_input() -> PreflightInput {
        PreflightInput {
            health: healthy(),
            image: Some(ImageCheck {
                kind: ImageKind::Sparse,
                header_error: None,
                detail: "ok".to_string(),
            }),
            image_size: 4096,
            partition_size: 8192,
            write_offset: 0,
            block_size: 512,
            force: false,
        }
    }

    #[test]
    fn all_ok_proceeds() {
        let r = preflight(&base_input());
        assert_eq!(r.decision, PreflightDecision::Proceed);
        assert_eq!(r.worst_status(), ItemStatus::Ok);
        assert!(r.render().contains("PROCEED"));
    }

    #[test]
    fn unknown_health_does_not_mean_healthy() {
        let mut input = base_input();
        input.health = FlashHealth::default(); // Unknown
        let r = preflight(&input);
        let h = r.items.iter().find(|i| i.name == "flash-health").unwrap();
        assert_eq!(h.status, ItemStatus::Unknown);
        assert!(h.detail.contains("unknown is NOT healthy"));
        // Unknown alone does not refuse, but it is not "OK" either.
        assert_eq!(r.decision, PreflightDecision::Proceed);
        assert_eq!(r.worst_status(), ItemStatus::Unknown);
    }

    #[test]
    fn critical_health_refuses() {
        let mut input = base_input();
        input.health = FlashHealth {
            pre_eol: EolInfo::Urgent,
            life_a: Some(0x05),
            life_b: Some(0x05),
            grade: HealthGrade::Critical,
        };
        assert_eq!(preflight(&input).decision, PreflightDecision::Refuse);
    }

    #[test]
    fn oversized_image_refuses() {
        let mut input = base_input();
        input.image_size = 16384; // > partition 8192
        let r = preflight(&input);
        assert_eq!(r.decision, PreflightDecision::Refuse);
        let cap = r.items.iter().find(|i| i.name == "capacity").unwrap();
        assert_eq!(cap.status, ItemStatus::Critical);
    }

    #[test]
    fn misaligned_write_refuses() {
        let mut input = base_input();
        input.write_offset = 256; // not 512-aligned
        assert_eq!(preflight(&input).decision, PreflightDecision::Refuse);
    }

    #[test]
    fn corrupt_image_header_refuses() {
        let mut input = base_input();
        input.image = Some(ImageCheck {
            kind: ImageKind::Boot,
            header_error: Some("bad magic".to_string()),
            detail: "truncated".to_string(),
        });
        assert_eq!(preflight(&input).decision, PreflightDecision::Refuse);
    }

    #[test]
    fn warning_requires_confirmation() {
        let mut input = base_input();
        input.health = FlashHealth {
            pre_eol: EolInfo::Warning,
            life_a: Some(0x02),
            life_b: Some(0x02),
            grade: HealthGrade::Warning,
        };
        assert_eq!(
            preflight(&input).decision,
            PreflightDecision::ProceedWithWarning
        );
    }

    #[test]
    fn force_downgrades_critical_to_warning() {
        let mut input = base_input();
        input.health = FlashHealth {
            pre_eol: EolInfo::Urgent,
            life_a: Some(0x0B),
            life_b: Some(0x05),
            grade: HealthGrade::Critical,
        };
        input.force = true;
        let r = preflight(&input);
        assert_eq!(r.decision, PreflightDecision::ProceedWithWarning);
        assert!(r.render().contains("[forced]"));
    }

    #[test]
    fn missing_image_check_is_unknown_not_ok() {
        let mut input = base_input();
        input.image = None;
        let r = preflight(&input);
        let h = r.items.iter().find(|i| i.name == "image-header").unwrap();
        assert_eq!(h.status, ItemStatus::Unknown);
    }
}
