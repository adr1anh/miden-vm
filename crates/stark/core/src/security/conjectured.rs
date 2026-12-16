// Derived from p3-security, Plonky3 commit 0d803737b681774186cd283b1fd2d8e493655c82.
// Copyright (c) 2022 The Plonky3 Authors
// SPDX-License-Identifier: MIT OR Apache-2.0
// Miden adapts security/src/budget/mod.rs to the lifted PCS and its challenge schedule.

//! Conjectured round bounds under the random-words proximity assumption.

use miden_core::proof::HashFunction;

use super::{
    CHALLENGE_FIELD_BITS, EIDOS_CHALLENGE_SAMPLE_BITS, FixedBits, ProofSecurityParameters,
    SecurityReport, bits_per_query, fixed, folding_coefficient,
};

impl ProofSecurityParameters {
    /// Computes conjectured security for the parameters returned by proof verification.
    ///
    /// Root-counting bounds use the challenger's sampling support. FRI queries use the
    /// full challenge field. Unsupported geometry or missing grinding entries give zero bits.
    pub fn conjectured_security_report(&self) -> SecurityReport {
        let Some(rounds) = self.num_rounds() else {
            return SecurityReport::ZERO;
        };
        let pcs = self.grinding.pcs();
        let log_blowup = self.pcs.log_blowup();
        let log_domain = |height: u8| fixed::from_bits(u32::from(height + log_blowup));
        let folding = folding_coefficient(self.pcs.log_folding_arity());
        // At most 2^32 - 1 queries, each worth at most 31 bits in Q16.
        let query = u64::from(self.pcs.num_queries) * bits_per_query(log_blowup).as_q16()
            + fixed::from_bits(pcs.query() as u32);
        let ood = self.round(fixed::ceil_log2(self.ood_degree()), self.grinding.ood());
        // At most 2^63 of the 2^126 Eidos candidates lie in the base field. One Q16
        // unit covers the conditioning on rejecting those candidates.
        let rejection = u64::from(self.hash_fn == HashFunction::Eidos);
        SecurityReport {
            lookup: self.lookup_bits(),
            composition: self.round(
                fixed::ceil_log2(u64::from(self.air.num_composed_constraints)),
                self.grinding.composition(),
            ),
            out_of_domain: FixedBits(ood.0.saturating_sub(rejection)),
            deep_composition: Some(self.round(
                fixed::ceil_log2(u64::from(self.air.num_deep_terms))
                    + log_domain(self.log_max_height),
                pcs.deep(),
            )),
            fri_folding: self
                .active_folds(rounds)
                .map(|(height, grind)| self.round(folding.0 + log_domain(height), grind))
                .min(),
            fri_query: FixedBits(query.min(self.cap())),
            collision: FixedBits(self.cap()),
        }
    }

    /// Conjectured security in whole bits, rounded down.
    pub fn conjectured_security_level(&self) -> u32 {
        self.conjectured_security_report().security_level()
    }

    fn cap(&self) -> u64 {
        CHALLENGE_FIELD_BITS.min(fixed::from_bits(self.hash_fn.collision_resistance()))
    }

    /// A root-counting error of 2^log_degree divided by the challenge support.
    fn round(&self, log_degree: u64, grinding: usize) -> FixedBits {
        let support = match self.hash_fn {
            HashFunction::Eidos => EIDOS_CHALLENGE_SAMPLE_BITS,
            _ => CHALLENGE_FIELD_BITS,
        };
        let bits = support.saturating_sub(log_degree) + fixed::from_bits(grinding as u32);
        FixedBits(bits.min(self.cap()))
    }

    /// The same Schwartz-Zippel bound applies in both analyses. List decoding
    /// additionally pays for the number of possible decoded candidates.
    pub(super) fn lookup_bits(&self) -> Option<FixedBits> {
        let shape = self.air.lookup?;
        let factors = (u128::from(shape.fractions_per_row) << self.log_max_height)
            + u128::from(shape.fractions_per_proof);
        let degree = (u128::from(shape.max_message_width) + 2) * factors;
        // The combined degree fits in 96 bits. Round the normalized mantissa up
        // before taking its logarithm, including a possible carry into bit 64.
        let shift = (u128::BITS - degree.leading_zeros()).saturating_sub(u64::BITS);
        let mantissa = degree.div_ceil(1u128 << shift);
        let log_degree = match u64::try_from(mantissa) {
            Ok(value) => fixed::ceil_log2(value) + fixed::from_bits(shift),
            Err(_) => fixed::from_bits(u64::BITS + shift),
        };
        Some(self.round(log_degree, self.grinding.auxiliary()))
    }
}
