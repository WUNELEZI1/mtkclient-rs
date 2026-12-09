//! M0 belief layer: static Beta prior → conservative lower bound P_s^lower_static.
//!
//! Spec: `P_s^lower_static = Q_0.05[Beta(α⁰, β⁰)]`, `α⁰=κ·base_rate`, `β⁰=κ(1−base_rate)`.
//! M0 has no runtime belief updates — this is the deterministic-pessimism baseline. M1+
//! reuses `beta_quantile` with posterior parameters; only the parameter source changes.
//!
//! Rust-vs-math note: `Q_p[Beta]` has no closed form. We implement the regularized
//! incomplete beta `I_x(a,b)` via the Lentz continued fraction (Numerical Recipes
//! `betacf`) and invert by bisection to a fixed eps. All comparisons use eps, never `==`.

/// Lanczos log-gamma (g=7, n=9). Accurate to ~1e-14 over the range we use (a,b in (0,2]).
fn log_gamma(z: f64) -> f64 {
    const COF: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885,
        -1_259.139_216_722_403,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507343278686905,
        -0.13857109526572012,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if z < 0.5 {
        // Reflection formula: Γ(z)Γ(1−z) = π/sin(πz)
        return std::f64::consts::PI.ln()
            - (std::f64::consts::PI * z).sin().ln()
            - log_gamma(1.0 - z);
    }
    let z = z - 1.0;
    let mut x = COF[0];
    for (i, &c) in COF.iter().enumerate().skip(1) {
        x += c / (z + i as f64);
    }
    let t = z + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + x.ln()
}

/// Continued fraction for the incomplete beta, modified Lentz method.
/// Valid for x < (a+1)/(a+b+2); callers use the symmetry branch otherwise.
fn betacf(a: f64, b: f64, x: f64) -> f64 {
    const MAX_ITER: i32 = 300;
    const EPS: f64 = 3.0e-15;
    const FPMIN: f64 = 1.0e-300;

    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;

    for m in 1..=MAX_ITER {
        let m2 = 2 * m;
        let mf = m as f64;
        // even step
        let aa = mf * (b - mf) * x / ((qam + m2 as f64) * (a + m2 as f64));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        // odd step
        let aa = -(a + mf) * (qab + mf) * x / ((a + m2 as f64) * (qap + m2 as f64));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

/// Regularized incomplete beta function `I_x(a,b)`.
pub fn regularized_incomplete_beta(a: f64, b: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let front =
        (log_gamma(a + b) - log_gamma(a) - log_gamma(b) + a * x.ln() + b * (1.0 - x).ln()).exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        front * betacf(a, b, x) / a
    } else {
        1.0 - front * betacf(b, a, 1.0 - x) / b
    }
}

/// The p-quantile of `Beta(a,b)` by bisection. Clamps to `[0,1]`.
pub fn beta_quantile(a: f64, b: f64, p: f64) -> f64 {
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if regularized_incomplete_beta(a, b, mid) < p {
            lo = mid;
        } else {
            hi = mid;
        }
        if hi - lo < 1e-12 {
            break;
        }
    }
    0.5 * (lo + hi)
}

/// Pseudo-count strength κ for the Beta prior. Weak prior so evidence dominates in M1+.
/// Parameter-layer value (replay-calibration domain), not a hardcoded exploit score.
pub const KAPPA: f64 = 2.0;

/// Conservative 5% credible lower bound from a declared base_rate.
///
/// `base_rate=0` ⇒ `α⁰=0` ⇒ degenerate `Beta(0, β⁰)` ⇒ quantile 0, which the
/// `P_MIN` gate in `primitive` rejects. This is why registry validation forces
/// Adapted entries to declare `base_rate ≥ BASE_MIN`.
pub fn p_s_lower_static(base_rate: f64) -> f64 {
    if !base_rate.is_finite() || base_rate <= 0.0 {
        return 0.0;
    }
    if base_rate >= 1.0 {
        return 1.0;
    }
    beta_quantile(KAPPA * base_rate, KAPPA * (1.0 - base_rate), 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_quantile_matches_p() {
        // Beta(1,1) = Uniform(0,1), so Q_p = p.
        assert!((beta_quantile(1.0, 1.0, 0.05) - 0.05).abs() < 1e-9);
        assert!((beta_quantile(1.0, 1.0, 0.5) - 0.5).abs() < 1e-9);
    }

    #[test]
    fn incomplete_beta_boundaries() {
        assert_eq!(regularized_incomplete_beta(2.0, 2.0, 0.0), 0.0);
        assert_eq!(regularized_incomplete_beta(2.0, 2.0, 1.0), 1.0);
        // I_0.5(2,2) = 0.5 by symmetry
        assert!((regularized_incomplete_beta(2.0, 2.0, 0.5) - 0.5).abs() < 1e-10);
    }

    #[test]
    fn scipy_reference_values() {
        // Reference: scipy.stats.beta.ppf(0.05, ...) — κ=2 declared priors.
        let checks: [((f64, f64), f64); 4] = [
            ((1.2, 0.8), 0.100418), // kamakiri2, base_rate 0.60
            ((1.1, 0.9), 0.072419), // carbonara, base_rate 0.55
            ((0.6, 1.4), 0.004614), // cve-20069, base_rate 0.30
            ((2.0, 2.0), 0.135350), // Beta(2,2)
        ];
        for ((a, b), expected) in checks {
            let got = beta_quantile(a, b, 0.05);
            assert!(
                (got - expected).abs() < 1e-5,
                "Beta({a},{b}) Q0.05: got {got}, expected {expected}"
            );
        }
    }

    #[test]
    fn p_s_lower_static_edges() {
        assert_eq!(p_s_lower_static(0.0), 0.0);
        assert_eq!(p_s_lower_static(-0.5), 0.0);
        assert_eq!(p_s_lower_static(1.0), 1.0);
        assert!((p_s_lower_static(0.6) - 0.100418).abs() < 1e-5);
    }
}
