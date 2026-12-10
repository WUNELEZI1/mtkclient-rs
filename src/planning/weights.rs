//! Three-dimensional action weights: trigger / process / result.
//!
//! Every continuation step is scored on three `0..=100` axes:
//!
//! | Axis | Meaning | Derived from |
//! |---|---|---|
//! | `trigger` | How reliably this step can be triggered on the **current** device | probe confidence + chip/mode/stage gates |
//! | `process` | Execution cost / risk of the step (higher = less stable) | exploit risk + phase cost + accumulated time pressure |
//! | `result` | Capability gain on success | produced capabilities + relevance to the goal gap |
//!
//! **Stability-first scoring**: trigger certainty and process robustness dominate;
//! result gain is only a secondary bonus. Accumulated elapsed time raises the
//! penalty on expensive steps, so a long-running session naturally drifts toward
//! cheap, stable continuations. All maths is deterministic and integer-only.

/// Probe confidence → trigger weight (authoritative mapping, no guessing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerConfidence {
    High,
    Low,
    Unknown,
    NotVulnerable,
}

impl TriggerConfidence {
    pub const fn weight(self) -> u8 {
        match self {
            Self::High => 95,
            Self::Low => 55,
            Self::Unknown => 25,
            Self::NotVulnerable => 0,
        }
    }
}

/// The three weight axes of a single candidate step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriWeights {
    pub trigger: u8,
    pub process: u8,
    pub result: u8,
}

impl TriWeights {
    pub const fn new(trigger: u8, process: u8, result: u8) -> Self {
        Self {
            trigger,
            process,
            result,
        }
    }

    /// Clamp an adjusted axis back into `0..=100`.
    const fn clamp(v: i32) -> u8 {
        if v < 0 {
            0
        } else if v > 100 {
            100
        } else {
            v as u8
        }
    }

    /// Stability-first score (`0..=100`, higher is better), minus time pressure.
    ///
    /// - 50% trigger certainty
    /// - 35% process robustness (`100 - process`)
    /// - 15% result gain (secondary)
    /// - time pressure: `elapsed_ms / 1000`, capped at 20 points
    pub const fn stability_score(&self, elapsed_ms: u32) -> i32 {
        let trigger_part = self.trigger as i32 * 50 / 100;
        let process_part = (100 - self.process as i32) * 35 / 100;
        let result_part = self.result as i32 * 15 / 100;
        let pressure = if elapsed_ms > 20_000 {
            20
        } else {
            (elapsed_ms / 1000) as i32
        };
        trigger_part + process_part + result_part - pressure
    }

    /// Apply phase adjustments to a base weight triple, clamped to `0..=100`.
    pub const fn adjusted(base: Self, trigger: i32, process: i32, result: i32) -> Self {
        Self::new(
            Self::clamp(base.trigger as i32 + trigger),
            Self::clamp(base.process as i32 + process),
            Self::clamp(base.result as i32 + result),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trigger_confidence_is_monotonic() {
        assert!(TriggerConfidence::High.weight() > TriggerConfidence::Low.weight());
        assert!(TriggerConfidence::Low.weight() > TriggerConfidence::Unknown.weight());
        assert!(TriggerConfidence::Unknown.weight() > TriggerConfidence::NotVulnerable.weight());
        assert_eq!(TriggerConfidence::NotVulnerable.weight(), 0);
    }

    #[test]
    fn stability_prefers_certain_low_process_over_high_gain() {
        // Safe, certain, modest gain.
        let stable = TriWeights::new(95, 20, 40);
        // Uncertain, risky, huge gain.
        let greedy = TriWeights::new(25, 85, 100);
        assert!(
            stable.stability_score(0) > greedy.stability_score(0),
            "Stability priority must outweigh the result gain"
        );
    }

    #[test]
    fn time_pressure_penalizes_later_steps() {
        let w = TriWeights::new(80, 60, 50);
        assert!(w.stability_score(0) > w.stability_score(15_000));
        // Capped at 20 points.
        assert_eq!(w.stability_score(21_000), w.stability_score(100_000));
    }

    #[test]
    fn adjusted_clamps_each_axis() {
        let w = TriWeights::adjusted(TriWeights::new(90, 10, 90), 50, -50, 50);
        assert_eq!(w, TriWeights::new(100, 0, 100));
        let w2 = TriWeights::adjusted(TriWeights::new(10, 90, 10), -50, 50, -50);
        assert_eq!(w2, TriWeights::new(0, 100, 0));
    }
}
