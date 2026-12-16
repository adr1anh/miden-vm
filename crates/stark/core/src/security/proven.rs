// Derived from p3-security, Plonky3 commit 0d803737b681774186cd283b1fd2d8e493655c82.
// Copyright (c) 2022 The Plonky3 Authors
// SPDX-License-Identifier: MIT OR Apache-2.0
// Miden adapts security/src/{air,deep,assumption,fri,stark}.rs to its transcript and PCS.

//! Proven round-by-round bounds under the commitment and Fiat-Shamir assumptions.

use libm::log2;
use miden_core::proof::HashFunction;

use super::{
    CHALLENGE_FIELD_BITS, EIDOS_CHALLENGE_SAMPLE_BITS, ListDecodingReport, ProofSecurityParameters,
    ProvenSecurityReport, RoundBounds, fixed, proximity::Candidate,
};

impl ProofSecurityParameters {
    /// Computes the unique-decoding bound and the strongest complete list-decoding bound.
    ///
    /// Every round uses the same agreement threshold within a candidate. The lookup, constraint
    /// and out-of-domain challenges each pay for the possible decoded candidates. Their number
    /// changes with the multiplicity, as do the DEEP batching, folding and query bounds. Each
    /// challenge receives just the grinding performed immediately before it.
    ///
    /// Returns zero security for unsupported geometry or an incomplete grinding schedule.
    pub fn proven_security_report(&self) -> ProvenSecurityReport {
        let Some(rounds) = self.num_rounds() else {
            return ProvenSecurityReport {
                unique: RoundBounds::<f64>::ZERO,
                list: None,
            };
        };

        // Keep a whole bit of slack for rejection of base-field OOD points with Eidos.
        // The lookup challenges use their own Q16 sampling bound and require no OOD rejection.
        let sample_bits = f64::from(match self.hash_fn {
            HashFunction::Eidos => fixed::to_bits(EIDOS_CHALLENGE_SAMPLE_BITS) - 1,
            _ => fixed::to_bits(CHALLENGE_FIELD_BITS),
        });
        let lookup = self.lookup_bits().map(|bits| bits.as_f64());
        let log_constraints = log2(f64::from(self.air.num_composed_constraints));
        let log_ood_degree = log2(self.ood_degree() as f64);
        let pcs_grinding = self.grinding.pcs();
        // Combining k opening slots by powers costs a curve degree of k - 1. The slot
        // count includes both columns and opening points, covering both independent challenges.
        let log_batch_degree =
            (self.air.num_deep_terms > 1).then(|| log2(f64::from(self.air.num_deep_terms - 1)));

        // The trace and quotient words are decoded jointly. This charges one list factor in
        // DEEP-ALI (Haböck, https://eprint.iacr.org/2022/1216, Theorem 8 and Remark 9).
        let grade = |decoding: Candidate| {
            let per_candidate = sample_bits - decoding.log_list_size;
            RoundBounds {
                lookup: lookup.map(|bits| (bits - decoding.log_list_size).max(0.0)),
                composition: (per_candidate - log_constraints).max(0.0)
                    + self.grinding.composition() as f64,
                out_of_domain: (per_candidate - log_ood_degree).max(0.0)
                    + self.grinding.ood() as f64,
                deep_composition: log_batch_degree.map(|log_degree| {
                    (sample_bits - (decoding.log_line_count + log_degree)).max(0.0)
                        + pcs_grinding.deep() as f64
                }),
                fri_folding: decoding.folding_loss.map(|loss| (sample_bits - loss).max(0.0)),
                fri_query: query_bits(
                    decoding.agreement,
                    self.pcs.num_queries,
                    pcs_grinding.query(),
                ),
                collision: f64::from(self.hash_fn.collision_resistance()),
            }
        };

        let (unique, candidates) = self.decodings(rounds);
        // max_by keeps the last equal candidate, hence the largest m on ties.
        let list = candidates
            .map(|(m, decoding)| ListDecodingReport { m, bounds: grade(decoding) })
            .max_by(|a, b| a.bounds.security_bits().total_cmp(&b.bounds.security_bits()));
        ProvenSecurityReport { unique: grade(unique), list }
    }

    /// Returns the stronger proven security bound, in whole bits rounded down.
    pub fn proven_security_level(&self) -> u32 {
        self.proven_security_report().security_bits() as u32
    }
}

/// An agreement of one admits no positive decoding radius. Below one, both regimes enforce
/// `k + c < α n` by construction. For unique decoding this follows from `α = (1 + (k+c)/n)/2`,
/// for list decoding from the stricter `k + c < α² n` checked in the multiplicity search.
/// Working in bits avoids underflow of `α^queries` for large query counts.
fn query_bits(agreement: f64, queries: u32, grinding: usize) -> f64 {
    if agreement > 0.0 && agreement < 1.0 {
        grinding as f64 - f64::from(queries) * log2(agreement)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        grinding::{FoldingGrinding, GrindingSchedule, PcsGrinding},
        pcs::PcsParams,
        security::AirShape,
    };

    #[test]
    fn query_error_stays_in_the_log_domain() {
        assert_eq!(query_bits(1.0, 31, 17), 0.0);
        assert_eq!(query_bits(0.5, u32::MAX, 17), f64::from(u32::MAX) + 17.0);
    }

    fn parameters(log_max_height: u8, log_blowup: u8) -> ProofSecurityParameters {
        ProofSecurityParameters {
            pcs: PcsParams::new(log_blowup, 2, 7, 81).unwrap(),
            grinding: GrindingSchedule::from_pcs(
                PcsGrinding::new(0, FoldingGrinding::uniform(28), 17).unwrap(),
            ),
            hash_fn: HashFunction::Blake3_256,
            log_max_height,
            air: AirShape {
                num_composed_constraints: 1,
                max_constraint_degree: 2,
                num_quotient_chunks: 1,
                num_deep_terms: 3,
                lookup: None,
            },
        }
    }

    #[test]
    fn johnson_curve_and_queries_match_plonky3_vector() {
        // security/src/fri.rs, johnson_line_mca_fri_example_keeps_curve_and_grinding_terms.
        let params = parameters(20, 3);
        let (_, mut list) = params.decodings(params.num_rounds().unwrap());
        let (m, candidate) = list.next().unwrap();
        assert_eq!(m, 3);
        let folding = 127.0 - candidate.folding_loss.unwrap();
        let query =
            query_bits(candidate.agreement, params.pcs.num_queries, params.grinding.pcs().query());
        assert!((folding - 120.57793385796532).abs() < 1e-9);
        assert!((query - 120.4862138717).abs() < 1e-9);
    }

    #[test]
    fn list_size_covers_the_degree_k_interleaved_list() {
        // Recompute B_jet from the integer agreement count (DKT26, Equation 67).
        for log_height in [3, 6, 12, 20, 24] {
            for log_blowup in 1..=8 {
                let params = parameters(log_height, log_blowup);
                let (_, list) = params.decodings(params.num_rounds().unwrap());
                let n = (1u64 << (log_height + log_blowup)) as f64;
                let sqrt_rate = (1.0 / (1u64 << log_blowup) as f64).sqrt();
                for (m, decoding) in list {
                    let agreements = (decoding.agreement * n).ceil();
                    let eta = agreements / n - sqrt_rate;
                    let m_prime = (sqrt_rate / (2.0 * eta)).ceil().max(3.0);
                    let bound = ((m_prime + 0.5) / sqrt_rate).ceil() - 1.0;
                    assert!(log2(bound) <= decoding.log_list_size + 1e-12, "m = {m}");
                }
            }
        }
    }
}
