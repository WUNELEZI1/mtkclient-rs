//! Flash health from the eMMC Extended CSD register (JEDEC JESD84-B51).
//!
//! This is a **zero-IO pure parser** in the `core` layer. It decodes only the three
//! standardized health bytes and never guesses:
//!
//! | EXT_CSD byte | field | encoding |
//! |---|---|---|
//! | 267 | PRE_EOL_INFO | `0x00` undefined, `0x01` normal (<80% reserved blocks used), `0x02` warning (80%), `0x03` urgent (90%) |
//! | 268 | DEVICE_LIFE_TIME_EST_TYP_A | `0x00` undefined, `0x01`..`0x0A` = 0–10%..90–100% used, `0x0B` exceeded, others reserved |
//! | 269 | DEVICE_LIFE_TIME_EST_TYP_B | same scale as TYP_A |
//!
//! Notes on interpretation (deliberately conservative, per the "absolute defense" rule):
//! - At 100% reserved-block consumption the eMMC turns read-only — so `Urgent` is a
//!   **bricking-risk warning**, never a silent "everything is fine".
//! - TYP_A/TYP_B map to base / enhanced (pSLC) cell configurations; sources disagree on
//!   which is "SLC vs MLC", so this module reports them neutrally as `life_a` / `life_b`
//!   and does not attach a misleading cell-type label.
//! - Out-of-range / reserved values and short payloads are reported as `Unknown`, never
//!   clamped to a "healthy" default. The caller must not treat `Unknown` as healthy.
//! - Parsing is **read-only and advisory**: it only affects warnings, never blocks an op.

/// Reserved-block (pre-end-of-life) state from EXT_CSD byte 267.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EolInfo {
    /// 0x00 — device does not report the field.
    Undefined,
    /// 0x01 — fewer than 80% of reserved blocks consumed.
    Normal,
    /// 0x02 — 80% of reserved blocks consumed.
    Warning,
    /// 0x03 — 90% consumed; at 100% the device becomes read-only (bricking risk).
    Urgent,
    /// Any other reserved value — do not guess.
    Unknown,
}

impl EolInfo {
    /// Decode a single PRE_EOL_INFO byte without guessing.
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x00 => EolInfo::Undefined,
            0x01 => EolInfo::Normal,
            0x02 => EolInfo::Warning,
            0x03 => EolInfo::Urgent,
            _ => EolInfo::Unknown,
        }
    }

    /// Human-readable label for logs / display.
    pub const fn label(self) -> &'static str {
        match self {
            EolInfo::Undefined => "Undefined",
            EolInfo::Normal => "Normal",
            EolInfo::Warning => "Warning (80%)",
            EolInfo::Urgent => "Urgent (90%)",
            EolInfo::Unknown => "Reserved (unknown)",
        }
    }
}

/// Overall flash health verdict. Advisory only — never gates an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthGrade {
    /// No abnormal indicator found.
    Healthy,
    /// At least one warning-level indicator (80% reserved blocks / 70%+ life used).
    Warning,
    /// Urgent reserved-block consumption or life estimate exceeded — bricking risk.
    Critical,
    /// Health data unavailable or reserved — the caller must not assume healthy.
    Unknown,
}

impl HealthGrade {
    pub const fn label(self) -> &'static str {
        match self {
            HealthGrade::Healthy => "Normal",
            HealthGrade::Warning => "Wear warning",
            HealthGrade::Critical => "Severe wear",
            HealthGrade::Unknown => "Unknown",
        }
    }
}

/// Decoded flash health snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashHealth {
    pub pre_eol: EolInfo,
    /// Raw TYP_A byte (`0x00`..`0x0B`), or `None` when undefined/reserved.
    pub life_a: Option<u8>,
    /// Raw TYP_B byte (`0x00`..`0x0B`), or `None` when undefined/reserved.
    pub life_b: Option<u8>,
    pub grade: HealthGrade,
}

impl Default for FlashHealth {
    /// Default is deliberately `Unknown`, **not** healthy — absence of data is not evidence of health.
    fn default() -> Self {
        FlashHealth {
            pre_eol: EolInfo::Undefined,
            life_a: None,
            life_b: None,
            grade: HealthGrade::Unknown,
        }
    }
}

impl FlashHealth {
    /// Minimum length to cover byte 269 (index 269 → need 270 bytes).
    pub const MIN_EXT_CSD_LEN: usize = 270;

    /// Decode life-estimate byte: `0x01`..`0x0B` valid, `0x00` undefined, others reserved → None.
    const fn decode_life(b: u8) -> Option<u8> {
        match b {
            0x01..=0x0B => Some(b),
            _ => None,
        }
    }

    /// Parse the three health bytes out of a 512-byte EXT_CSD payload.
    ///
    /// Absolute defense: a payload shorter than [`Self::MIN_EXT_CSD_LEN`] yields `Unknown`
    /// (never a fabricated "healthy"); reserved values yield `None`/`Unknown` per field.
    pub fn from_ext_csd(data: &[u8]) -> Self {
        if data.len() < Self::MIN_EXT_CSD_LEN {
            return FlashHealth::default();
        }
        let pre_eol = EolInfo::from_byte(data[267]);
        let life_a = Self::decode_life(data[268]);
        let life_b = Self::decode_life(data[269]);
        let grade = Self::grade(pre_eol, life_a, life_b);
        FlashHealth {
            pre_eol,
            life_a,
            life_b,
            grade,
        }
    }

    /// Build a snapshot directly from decoded fields (test helper only — production always
    /// parses a full EXT_CSD block via [`Self::from_ext_csd`]).
    #[cfg(test)]
    pub const fn from_fields(pre_eol: EolInfo, life_a: Option<u8>, life_b: Option<u8>) -> Self {
        let grade = Self::grade(pre_eol, life_a, life_b);
        FlashHealth {
            pre_eol,
            life_a,
            life_b,
            grade,
        }
    }

    /// Grading rule (conservative):
    /// - reserved-block state `Urgent`, or any life estimate `0x0B` (exceeded) → `Critical`;
    /// - reserved-block state `Warning`, or any life estimate `0x08`..`0x0A` (≥70% used) → `Warning`;
    /// - all fields defined and below thresholds → `Healthy`;
    /// - otherwise (undefined/reserved everywhere) → `Unknown`.
    const fn grade(pre_eol: EolInfo, life_a: Option<u8>, life_b: Option<u8>) -> HealthGrade {
        use EolInfo::*;
        // Critical takes priority.
        if matches!(pre_eol, Urgent) {
            return HealthGrade::Critical;
        }
        if matches!(life_a, Some(0x0B)) || matches!(life_b, Some(0x0B)) {
            return HealthGrade::Critical;
        }
        if matches!(pre_eol, Warning) {
            return HealthGrade::Warning;
        }
        if matches!(life_a, Some(0x08..=0x0A)) || matches!(life_b, Some(0x08..=0x0A)) {
            return HealthGrade::Warning;
        }
        // Healthy only when at least one health signal is present and none was abnormal.
        let any_defined =
            !matches!(pre_eol, Undefined | Unknown) || life_a.is_some() || life_b.is_some();
        if any_defined {
            HealthGrade::Healthy
        } else {
            HealthGrade::Unknown
        }
    }

    /// Whether the caller should emit the "hardware aging / bricking risk" warning.
    pub const fn needs_warning(self) -> bool {
        matches!(self.grade, HealthGrade::Warning | HealthGrade::Critical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext_csd(pre_eol: u8, a: u8, b: u8) -> Vec<u8> {
        let mut v = vec![0u8; 512];
        v[267] = pre_eol;
        v[268] = a;
        v[269] = b;
        v
    }

    #[test]
    fn healthy_device() {
        let h = FlashHealth::from_ext_csd(&ext_csd(0x01, 0x01, 0x01));
        assert_eq!(h.grade, HealthGrade::Healthy);
        assert!(!h.needs_warning());
        assert_eq!(h.life_a, Some(0x01));
        assert_eq!(h.life_b, Some(0x01));
    }

    #[test]
    fn pre_eol_warning_is_flagged() {
        let h = FlashHealth::from_ext_csd(&ext_csd(0x02, 0x02, 0x02));
        assert_eq!(h.pre_eol, EolInfo::Warning);
        assert_eq!(h.grade, HealthGrade::Warning);
        assert!(h.needs_warning());
    }

    #[test]
    fn pre_eol_urgent_is_critical() {
        let h = FlashHealth::from_ext_csd(&ext_csd(0x03, 0x05, 0x05));
        assert_eq!(h.pre_eol, EolInfo::Urgent);
        assert_eq!(h.grade, HealthGrade::Critical);
        assert!(h.needs_warning());
    }

    #[test]
    fn life_exceeded_is_critical() {
        let h = FlashHealth::from_ext_csd(&ext_csd(0x01, 0x0B, 0x01));
        assert_eq!(h.life_a, Some(0x0B));
        assert_eq!(h.grade, HealthGrade::Critical);
    }

    #[test]
    fn life_at_70_percent_is_warning() {
        let h = FlashHealth::from_ext_csd(&ext_csd(0x01, 0x08, 0x01));
        assert_eq!(h.grade, HealthGrade::Warning);
    }

    #[test]
    fn short_payload_is_unknown_not_healthy() {
        let h = FlashHealth::from_ext_csd(&[0u8; 100]);
        assert_eq!(h.grade, HealthGrade::Unknown);
        assert!(!h.needs_warning());
    }

    #[test]
    fn reserved_values_are_unknown_not_guessed() {
        // 0xFF is a reserved value for life; 0x07 for PRE_EOL.
        let h = FlashHealth::from_ext_csd(&ext_csd(0x07, 0xFF, 0x00));
        assert_eq!(h.pre_eol, EolInfo::Unknown);
        assert_eq!(h.life_a, None);
        assert_eq!(h.life_b, None);
        assert_eq!(h.grade, HealthGrade::Unknown);
    }

    #[test]
    fn critical_priority_over_warning() {
        // life exceeded (critical) must win over pre_eol warning.
        let h = FlashHealth::from_ext_csd(&ext_csd(0x02, 0x0B, 0x01));
        assert_eq!(h.grade, HealthGrade::Critical);
    }
}
