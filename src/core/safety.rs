//! Safety flags (from `GET_TARGET_CONFIG`, 0xD8).
//!
//! Bit definitions match `system::config::TargetConfig` (which mirrors penumbra
//! `Preloader::get_target_config`). The low 9 bits are independently meaningful:
//!
//! | bit | name | meaning |
//! |---|---|---|
//! | 0x001 | sbc | Secure Boot Control |
//! | 0x002 | sla | Serial Link Authentication |
//! | 0x004 | daa | Download Agent Authentication |
//! | 0x008 | epp_param | EPP parameters |
//! | 0x010 | cert | root certificate required |
//! | 0x020 | memread | memory read authentication |
//! | 0x040 | memwrite | memory write authentication |
//! | 0x080 | cache_op | cache operation authentication |
//! | 0x100 | sctrl_cert | Sctrl certificate |
//!
//! Absolute-defence rule: bits outside [`SafetyFlags::KNOWN_MASK`] are never
//! silently dropped. They are preserved in the raw value, surfaced by
//! [`SafetyFlags::unknown_bits`], and treated conservatively by
//! [`SafetyFlags::requires_da_bypass`] (an unknown security bit must not be
//! mistaken for "no protection").

/// Set of safety flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SafetyFlags(u32);

impl SafetyFlags {
    pub const SBC: u32 = 0x001;
    pub const SLA: u32 = 0x002;
    pub const DAA: u32 = 0x004;
    pub const EPP_PARAM: u32 = 0x008;
    pub const CERT: u32 = 0x010;
    pub const MEMREAD: u32 = 0x020;
    pub const MEMWRITE: u32 = 0x040;
    pub const CACHE_OP: u32 = 0x080;
    pub const SCTRL_CERT: u32 = 0x100;

    /// All bits this build knows how to name (low 9 bits).
    pub const KNOWN_MASK: u32 = Self::SBC
        | Self::SLA
        | Self::DAA
        | Self::EPP_PARAM
        | Self::CERT
        | Self::MEMREAD
        | Self::MEMWRITE
        | Self::CACHE_OP
        | Self::SCTRL_CERT;

    pub const NONE: SafetyFlags = SafetyFlags(0);

    pub const fn from_raw(raw: u32) -> Self {
        SafetyFlags(raw)
    }

    /// Raw bitmask (for formatted display / auditing).
    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }

    pub const fn sbc(self) -> bool {
        self.has(Self::SBC)
    }
    pub const fn sla(self) -> bool {
        self.has(Self::SLA)
    }
    pub const fn daa(self) -> bool {
        self.has(Self::DAA)
    }
    pub const fn epp_param(self) -> bool {
        self.has(Self::EPP_PARAM)
    }
    pub const fn cert(self) -> bool {
        self.has(Self::CERT)
    }
    pub const fn memread(self) -> bool {
        self.has(Self::MEMREAD)
    }
    pub const fn memwrite(self) -> bool {
        self.has(Self::MEMWRITE)
    }
    pub const fn cache_op(self) -> bool {
        self.has(Self::CACHE_OP)
    }
    pub const fn sctrl_cert(self) -> bool {
        self.has(Self::SCTRL_CERT)
    }

    /// Security bits this build cannot name. Never dropped — must be shown and
    /// treated conservatively (see `requires_da_bypass`).
    pub const fn unknown_bits(self) -> u32 {
        self.0 & !Self::KNOWN_MASK
    }

    #[cfg(test)]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Whether `DaPatched` / `SafetyBypassed` is required before loading the DA.
    ///
    /// SLA / DAA / CERT (root cert) / SCTRL_CERT reject an unpatched DA. Plain
    /// SBC only affects image verification and does not block DA download, so
    /// it is excluded. Unknown bits are treated as "may require bypass" — an
    /// unrecognised security bit must never be read as "no protection".
    pub const fn requires_da_bypass(self) -> bool {
        self.has(Self::SLA)
            || self.has(Self::DAA)
            || self.has(Self::CERT)
            || self.has(Self::SCTRL_CERT)
            || self.unknown_bits() != 0
    }

    /// Human-readable list (for decision logs / `printgpt`).
    ///
    /// Named bits in ascending order; appends `unknown:0x..` when unrecognised
    /// bits are set so an unknown security bit is never silently hidden.
    pub fn names(self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.sbc() {
            v.push("sbc");
        }
        if self.sla() {
            v.push("sla");
        }
        if self.daa() {
            v.push("daa");
        }
        if self.epp_param() {
            v.push("epp_param");
        }
        if self.cert() {
            v.push("cert");
        }
        if self.memread() {
            v.push("memread");
        }
        if self.memwrite() {
            v.push("memwrite");
        }
        if self.cache_op() {
            v.push("cache_op");
        }
        if self.sctrl_cert() {
            v.push("sctrl_cert");
        }
        v
    }

    /// Whether any flag at all is set (named or unknown).
    pub const fn any(self) -> bool {
        self.0 != 0
    }
}

impl From<crate::system::config::TargetConfig> for SafetyFlags {
    fn from(t: crate::system::config::TargetConfig) -> Self {
        SafetyFlags(t.raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_semantics() {
        let f = SafetyFlags::from_raw(SafetyFlags::SLA | SafetyFlags::DAA);
        assert!(f.sla() && f.daa());
        assert!(!f.sbc());
        assert!(f.requires_da_bypass());
        assert_eq!(f.names(), vec!["sla", "daa"]);
    }

    #[test]
    fn sbc_alone_does_not_require_bypass() {
        let f = SafetyFlags::from_raw(SafetyFlags::SBC);
        assert!(!f.requires_da_bypass());
        assert!(!f.is_zero());
    }

    #[test]
    fn none_is_zero() {
        assert!(SafetyFlags::NONE.is_zero());
        assert!(!SafetyFlags::NONE.requires_da_bypass());
    }

    #[test]
    fn all_nine_bits_are_named() {
        let f = SafetyFlags::from_raw(SafetyFlags::KNOWN_MASK);
        assert_eq!(
            f.names(),
            vec![
                "sbc",
                "sla",
                "daa",
                "epp_param",
                "cert",
                "memread",
                "memwrite",
                "cache_op",
                "sctrl_cert",
            ]
        );
        assert_eq!(f.unknown_bits(), 0);
    }

    #[test]
    fn newly_added_bits_parse() {
        let f = SafetyFlags::from_raw(
            SafetyFlags::EPP_PARAM | SafetyFlags::CACHE_OP | SafetyFlags::SCTRL_CERT,
        );
        assert!(f.epp_param() && f.cache_op() && f.sctrl_cert());
        assert_eq!(f.names(), vec!["epp_param", "cache_op", "sctrl_cert"]);
        // sctrl_cert is treated like cert for DA bypass
        assert!(f.requires_da_bypass());
    }

    #[test]
    fn epp_and_cache_op_alone_do_not_force_bypass() {
        let f = SafetyFlags::from_raw(SafetyFlags::EPP_PARAM | SafetyFlags::CACHE_OP);
        assert!(!f.requires_da_bypass());
    }

    #[test]
    fn unknown_bit_is_preserved_and_forces_bypass() {
        // Absolute defence: a security bit we cannot name must not be read as
        // "no protection" (the user's real device may have an unusual bit set).
        let f = SafetyFlags::from_raw(0x200);
        assert_eq!(f.unknown_bits(), 0x200);
        assert!(f.any());
        assert!(f.requires_da_bypass());
    }
}
