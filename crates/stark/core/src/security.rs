//! Security contracts shared by the VM and precompile relations.

use miden_core::{
    Felt,
    field::{BasedVectorSpace, PrimeField64, QuadFelt, TwoAdicField},
    proof::HashFunction,
};

use crate::{grinding::GrindingSchedule, pcs::PcsParams};

mod conjectured;
mod fixed;
mod proven;
mod proximity;
mod report;

pub use proximity::LDR_M_CAP;
pub use report::{
    Decoding, ListDecodingReport, ProvenSecurityReport, Round, RoundBounds, SecurityReport,
};

/// Number of fractional bits in the recursive estimator's Q16 encoding.
pub const FIXED_POINT_FRACTIONAL_BITS: u32 = fixed::FRACTIONAL_BITS;
/// One bit in the recursive estimator's Q16 encoding.
pub const FIXED_POINT_ONE: u64 = fixed::ONE;
/// Q16 upper bound on log₂(e) used by the recursive estimator.
pub const LOG2_E: u64 = fixed::LOG2_E;

/// A nonnegative security bound in bits, with 16 fractional bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub struct FixedBits(u64);

impl FixedBits {
    /// Raw Q16 representation used by the recursive verifier.
    pub const fn as_q16(self) -> u64 {
        self.0
    }

    /// Whole security bits, rounded down.
    pub const fn whole_bits(self) -> u32 {
        fixed::to_bits(self.0)
    }

    /// Security bits including the fractional part.
    pub const fn as_f64(self) -> f64 {
        self.0 as f64 / fixed::ONE as f64
    }
}

/// Conjectured security per FRI query over the quadratic extension of Goldilocks.
/// The rate depends on the field size even when the challenger samples a subset.
pub const fn bits_per_query(log_blowup: u8) -> FixedBits {
    FixedBits(fixed::bits_per_query(log_blowup as u32, CHALLENGE_FIELD_BITS))
}

/// Upper bound on log₂(2 · (arity − 1)), the coefficient in the FRI folding error.
///
/// # Panics
/// Panics if the log arity is outside the range supported by the PCS.
pub const fn folding_coefficient(log_arity: u8) -> FixedBits {
    let fold = crate::pcs::fri::fold::FriFold::new(log_arity).expect("unsupported FRI arity");
    FixedBits(fixed::ceil_log2(2 * (fold.arity() as u64 - 1)))
}

/// Each column opens at the local and next points, `z` and `z * h`.
pub const NUM_OOD_POINTS: u32 = 2;

/// Shape of the lifted AIR relation, including commitment alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AirShape {
    /// Constraint slots plus one cross-AIR batching slot per AIR after the first.
    pub num_composed_constraints: u32,
    /// Largest raw constraint degree among the AIRs.
    pub max_constraint_degree: u32,
    /// Number of committed quotient chunks from the compiler's checked allocation.
    pub num_quotient_chunks: u32,
    /// Padded committed base-field columns plus one slot per opening point.
    pub num_deep_terms: u32,
    /// Aggregated lookup argument, absent for relations without a lookup challenge.
    pub lookup: Option<LookupShape>,
}

/// Denominator factors across all buses, including both sends and receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupShape {
    /// Per-row fractions, charging every AIR at the largest trace height.
    pub fractions_per_row: u32,
    /// Additional fractions emitted once, including any claim-dependent messages.
    pub fractions_per_proof: u32,
    /// Largest power of the message compression challenge in any denominator.
    pub max_message_width: u32,
}

/// Base field elements per challenge-field element.
const EXTENSION_DEGREE: usize = <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION;

pub const COMMITMENT_ALIGNMENT: usize = miden_crypto::hash::eidos::BLOCK_LEN;
pub const COLLISION_RESISTANCE: u32 = HashFunction::Eidos.collision_resistance();

/// Security parameters of a verified Miden STARK proof.
///
/// Native MVM and PVM verifiers return these parameters after deriving them from the proof, the
/// commitment scheme used to verify it, and the AIR relation selected by the verifier. Callers
/// pass the returned value to a security estimator and apply their own acceptance policy.
/// Constructing this type directly does not authenticate its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofSecurityParameters {
    /// PCS geometry and query count bound by the transcript.
    pub pcs: PcsParams,
    /// Difficulties before the verifier challenges.
    pub grinding: GrindingSchedule,
    /// Commitment hash and corresponding Fiat-Shamir challenger.
    pub hash_fn: HashFunction,
    /// Base-two logarithm of the largest verified trace height.
    pub log_max_height: u8,
    /// Relation geometry for this commitment alignment and public claim.
    pub air: AirShape,
}

impl ProofSecurityParameters {
    /// Check dimensions before shifting by a height or taking any logarithms. Verified
    /// parameters already satisfy these conditions. Synthetic inputs may violate them.
    fn num_rounds(&self) -> Option<usize> {
        let log_lde = usize::from(self.log_max_height) + usize::from(self.pcs.log_blowup());
        if self.log_max_height == 0
            || log_lde > Felt::TWO_ADICITY
            || self.air.num_composed_constraints == 0
            || !self.air.num_quotient_chunks.is_power_of_two()
            || self.air.num_deep_terms == 0
            || self
                .air
                .lookup
                .is_some_and(|shape| shape.fractions_per_row == 0 && shape.fractions_per_proof == 0)
        {
            return None;
        }
        let rounds = self
            .pcs
            .fri
            .fold
            .num_rounds(self.log_max_height.into(), self.pcs.log_final_degree().into())?;
        self.grinding.pcs().folding().validate_rounds(rounds).ok()?;
        Some(rounds)
    }

    /// Pair each active fold's input log height with the grinding before its challenge.
    fn active_folds(&self, rounds: usize) -> impl Iterator<Item = (u8, usize)> {
        let schedule = self.grinding.pcs().folding();
        let log_arity = self.pcs.log_folding_arity();
        (0..rounds).map(move |i| {
            let parent = self.log_max_height - i as u8 * log_arity;
            (parent, schedule.bits(i).expect("validated folding schedule"))
        })
    }

    /// Degree after clearing the two opening factors in the DEEP-ALI identity.
    /// Each constraint factor has degree at most H + 1. The quotient side uses the
    /// actual padded chunk count. At H ≤ 2³¹ both products fit in a u64.
    fn ood_degree(&self) -> u64 {
        const { assert!(NUM_OOD_POINTS == 2) };
        let height = 1u64 << self.log_max_height;
        let degree = u64::from(self.air.max_constraint_degree.max(1));
        let chunks = u64::from(self.air.num_quotient_chunks);
        (degree * (height + 1) + (height - 1)).max((chunks + 1) * height + 1)
    }
}

/// Conservative Q16 lower bound on the log2 of the challenge-field cardinality.
///
/// The challenge field is the quadratic extension of the Goldilocks base field. This value doubles
/// the rounded-down Q16 value for the base field. Rounding before doubling keeps the result
/// conservative.
pub const CHALLENGE_FIELD_BITS: u64 = EXTENSION_DEGREE as u64 * fixed::floor_log2(Felt::ORDER_U64);

/// Size of the Eidos quadratic-extension challenge support, in Q16 bits.
///
/// Each basis coefficient is a uniform 63-bit integer under the Eidos pseudorandomness assumption,
/// so the support has `2^126` elements. Root-counting bounds use this size; the FRI query rate uses
/// the cardinality of the field in which the polynomials are defined instead.
pub const EIDOS_CHALLENGE_SAMPLE_BITS: u64 = fixed::from_bits(63 * EXTENSION_DEGREE as u32);

#[cfg(test)]
mod tests;
