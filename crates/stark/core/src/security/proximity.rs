// Derived from p3-security, Plonky3 commit 0d803737b681774186cd283b1fd2d8e493655c82.
// Copyright (c) 2022 The Plonky3 Authors
// SPDX-License-Identifier: MIT OR Apache-2.0
// Miden adapts security/src/{proximity,fri}.rs to the lifted PCS and its active folds.

//! Proximity bounds for unique decoding and each admissible list-decoding multiplicity.
//!
//! Write `k` for the trace height, `n` for the LDE size, and `ρ = k/n`. The same rate
//! applies to each FRI fold, while the finite-degree rate `ρ⁻ = (k-1)/n` changes.

use libm::{log2, sqrt};

use super::{NUM_OOD_POINTS, ProofSecurityParameters};

/// Search limit shared with the recursive estimator.
pub const LDR_M_CAP: usize = 1000;

/// The costs associated with one agreement threshold. Curve degrees and fold grinding are
/// already included in the folding loss. The DEEP batch uses its own curve degree.
pub(super) struct Candidate {
    pub(super) agreement: f64,
    pub(super) log_list_size: f64,
    pub(super) log_line_count: f64,
    pub(super) folding_loss: Option<f64>,
}

impl ProofSecurityParameters {
    /// Derives the unique-decoding bound and streams list-decoding candidates in increasing
    /// order of multiplicity. The caller has validated the domain and the active folds.
    pub(super) fn decodings(
        &self,
        rounds: usize,
    ) -> (Candidate, impl Iterator<Item = (usize, Candidate)>) {
        let log_blowup = self.pcs.log_blowup();
        let k = 1u64 << self.log_max_height;
        let n = k << log_blowup;
        let sqrt_rate = sqrt(k as f64 / n as f64);
        let arity = 1u32 << self.pcs.log_folding_arity();
        let log_curve_degree = log2(f64::from(arity - 1));

        // DEEP combines all virtually lifted rows into a single word before FRI begins. No
        // shorter word joins a later fold, so the challenge degree is at most arity - 1.
        // All list-decoding folds add the same 3 log₂(m + ½). Find the weakest input domain
        // once, accounting for grinding at that domain, then add this loss per candidate.
        let losses = self
            .active_folds(rounds)
            .map(|(log_height, grind)| {
                let domain = 1u64 << (log_height + log_blowup);
                let unique = log2(f64::from(arity - 1) * (domain + 1) as f64);
                let list = johnson_log_base(log_height, log_blowup) + log_curve_degree;
                (unique - grind as f64, list - grind as f64)
            })
            .reduce(|(unique, list), (next_unique, next_list)| {
                (unique.max(next_unique), list.max(next_list))
            });

        let expanded_rate = (k as f64 + f64::from(NUM_OOD_POINTS)) / n as f64;
        let unique = Candidate {
            agreement: (1.0 + expanded_rate) * 0.5,
            log_list_size: 0.0,
            log_line_count: f64::from(self.log_max_height + log_blowup),
            folding_loss: losses.map(|(unique, _)| unique),
        };
        // The interleaved candidates after restoring the opening factors have degree at most k.
        // DKT26, Theorem 5.12 (67) and Corollary 7.5, give a list of size at most
        // ceil((m' + ½)/√ρ) - 1 at every width. Our agreement α gives η₀ ≥ α - √ρ = √ρ/(2m),
        // hence m' = max(ceil(√ρ/(2η₀)), 3) ≤ m. Use (m + ½)/√ρ as the upper bound.
        let line_base = johnson_log_base(self.log_max_height, log_blowup);
        let list = multiplicities(k).map(move |m| {
            let log_t = log2(m as f64 + 0.5);
            let candidate = Candidate {
                agreement: (1.0 + 0.5 / m as f64) * sqrt_rate,
                log_list_size: log_t + 0.5 * f64::from(log_blowup),
                log_line_count: line_base + 3.0 * log_t,
                folding_loss: losses.map(|(_, list)| list + 3.0 * log_t),
            };
            (m, candidate)
        });
        (unique, list)
    }
}

/// [ethSTARK, Theorem 1](https://eprint.iacr.org/2021/582) needs strictly positive slack.
/// With `c` extra openings, `(1 + 1/(2m))² k > k + c` is equivalent to
/// `4 c m² < k (4m + 1)`. For two openings and even `k`, this holds at `m = k/2` with
/// slack `k` and fails at `m = k/2 + 1` by `3k + 8`. Agreement decreases with `m`, so
/// the valid multiplicities form a prefix. DKT26 requires `m ≥ 3`.
fn multiplicities(k: u64) -> core::ops::RangeInclusive<usize> {
    const { assert!(NUM_OOD_POINTS == 2) };
    3..=LDR_M_CAP.min((k / 2) as usize)
}

/// The part of the Johnson exceptional-line count independent of multiplicity, in bits.
///
/// [DKT26](https://eprint.iacr.org/2026/2056), Theorem 5.12 and Appendix B, give
/// `C = 8 n (m + ½)³ / (3 ρ⁻)`. The batch and each fold pay their curve degree times `C`.
/// The parent of every active fold has `k ≥ arity ≥ 2`, so the degree is positive.
///
/// Plonky3 also considers the weighted-agreement error of [BCI+20, Lemma 8.2](https://eprint.iacr.org/2020/654).
/// DKT26 gives full agreement outside the exceptional set, so the larger error suffices.
/// For arity `a` and `t = m + ½`, the curve error divided by that second error is
/// `((a−1)/a) (4/3) (n/(n+1)) t² √ρ/ρ⁻`. This exceeds one since `a ≥ 2`, `n ≥ 4`,
/// `t ≥ 3.5` and `ρ⁻ < √ρ`.
///
/// # Polynomial curves
///
/// Plonky3 extends the line bound to powers of a challenge as follows.
/// The paper states Proposition B.1 for a line. To extend its dimension
/// count, put `D = k - 1`, `t = m + 1/2`, `s = t·sqrt(n/D)` and choose
/// `M = ceil(Ds)`, `B = ceil(s) - 1`, `H = ceil(ell·s²/3) - 1`.
/// Use monomials `X^i Y^j Z^h` with `i + D·j < Ds` and
/// `ell·j + h < ell·s²/3`. Since `s²/3 > s > B >= m`, no slice is truncated.
/// Translation by a degree-`ell` curve bounds the challenge degree of each
/// multiplicity constraint indexed by `(a,b)` by `H - ell·b`. Thus
///
/// ```text
/// N_var = sum_{j=0}^B (M - D·j)(H + 1 - ell·j),
/// N_eq  = n·sum_{b=0}^{m-1} (m - b)(H + 1 - ell·b).
/// K = sum_{j=0}^B (M - D·j),  W = sum_{j=0}^B j(M - D·j),
/// R = n·m(m+1)/2,            V = n·m(m-1)(m+1)/6,
/// N_var - N_eq = (H + 1)(K - R) - ell·(W - V).
/// ```
///
/// The ceilings cannot be pulled outside `ell`. To account for their
/// residual, let `u = ceil(s) - s` and first use `M = Ds`, giving `K0,W0`.
/// Direct expansion yields
///
/// ```text
/// K0 - R = D·(s + u(1-u))/2 + n/8 > 0,
/// ((s²/3)(K0-R) - W0 + V)/D
///   = s/6 + s⁴/(24t²) + u(1-u)(s²-3s-2u+1)/6 + V/D > 0.
/// ```
///
/// Every summand is nonnegative because `s >= 7/2` and `0 <= u < 1` give
/// `s²-3s-2u+1 >= 3/4`. Rounding `M` upward increases the second expression
/// because `s²/3 > j`. Rounding `H+1` upward increases the surplus because
/// `K-R > 0`. Hence `N_var > N_eq`, even with both rounding residuals.
/// The specialization has degree `< Ds <= m·A`, so multiplicity `m` at
/// `A = ceil(alpha·n)` agreements forces the required identity.
///
/// Apply Lemma 5.3, as stated in §7.2 Equation (88)'s order-zero case.
/// This is characteristic-free. Since `H/ell < s²/3`, Appendix B.2's termwise estimate has
/// the same slack after dividing by `ell`, giving `E < ell·C`.
fn johnson_log_base(log_height: u8, log_blowup: u8) -> f64 {
    debug_assert!(log_height > 0 && log_blowup > 0);
    let log_n = f64::from(log_height + log_blowup);
    let log_rho_minus = log2(1.0 - 1.0 / (1u64 << log_height) as f64) - f64::from(log_blowup);
    3.0 + log_n - log2(3.0) - log_rho_minus
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiplicities_match_the_strict_slack_condition() {
        for log_height in 1..=31 {
            let k = 1u64 << log_height;
            let admissible = (3..=LDR_M_CAP).filter(|&m| {
                let m = m as u64;
                4 * u64::from(NUM_OOD_POINTS) * m * m < k * (4 * m + 1)
            });
            assert!(multiplicities(k).eq(admissible));
        }
    }

    #[test]
    fn johnson_line_count_matches_dkt26_vectors() {
        for (log_height, log_blowup, m, expected) in [
            (1, 1, 3, 10.837102265451657),
            (2, 1, 3, 11.2521397647305),
            (20, 2, 3, 30.83710364131352),
            (20, 2, 10, 35.59199114347699),
        ] {
            let actual = johnson_log_base(log_height, log_blowup) + 3.0 * log2(f64::from(m) + 0.5);
            assert!((actual - expected).abs() < 1e-12);
        }
    }

    #[test]
    fn johnson_curve_dominates_the_weighted_agreement_error_on_active_folds() {
        for log_arity in 1..=3 {
            let a = f64::from(1u32 << log_arity);
            for log_height in log_arity..32 {
                for log_blowup in 1..=32 - log_height {
                    let n = (1u64 << (log_height + log_blowup)) as f64;
                    let rho = 1.0 / (1u64 << log_blowup) as f64;
                    for m in [3, 4, 10, 100, LDR_M_CAP] {
                        let t = m as f64 + 0.5;
                        let curve = log2(a - 1.0)
                            + johnson_log_base(log_height, log_blowup)
                            + 3.0 * log2(t);
                        let weighted = log2(a * 2.0 * t * (n + 1.0) / sqrt(rho));
                        assert!(curve > weighted);
                    }
                }
            }
        }
    }
}
