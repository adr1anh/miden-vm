//! PVM constants checked against the recursive security estimator.

use miden_air::precompiles::policy::{LOG_BLOWUP, LOG_FOLDING_ARITY};
use miden_stark::security::{
    COLLISION_RESISTANCE, EIDOS_CHALLENGE_SAMPLE_BITS, LookupShape, bits_per_query,
    folding_coefficient,
};
pub use miden_stark::security::{FIXED_POINT_FRACTIONAL_BITS, FIXED_POINT_ONE, LOG2_E};

/// Lookup shape generated from the authored AIR metadata.
pub const LOOKUP_SHAPE: LookupShape = super::AIR_SHAPE.lookup.expect("the PVM uses LogUp");

/// Conjectured security per FRI query, in Q16 bits.
pub const BITS_PER_QUERY: u64 = bits_per_query(LOG_BLOWUP).as_q16();

/// Collision cap of the Eidos commitment, in Q16 bits.
pub const SECURITY_CAP: u64 = COLLISION_RESISTANCE as u64 * FIXED_POINT_ONE;

/// The recursive estimator uses the whole-bit floor of this bound to show that
/// FRI folding cannot determine the minimum within the supported envelope.
pub const FOLDING_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS
    - folding_coefficient(LOG_FOLDING_ARITY).as_q16()
    - LOG_BLOWUP as u64 * FIXED_POINT_ONE;

/// The recursive verifier accepts only zero grinding before the lookup challenges.
pub const LOOKUP_POW_BITS: u32 = 0;
