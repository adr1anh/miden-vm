//! Generated security geometry and constants for the production Miden VM relation.
//!
//! The AIR shape entering the security calculation is stored in [`AIR_SHAPE`], allowing the MASM
//! estimator to use it without evaluating the AIRs symbolically. Runtime security reporting lives
//! in the VM STARK backend. Independent comparison checks use
//! `miden_air_definitions::compiler::vm::derive_air_shape`.

pub use miden_stark::security::{
    AirShape, COLLISION_RESISTANCE, FIXED_POINT_FRACTIONAL_BITS, FIXED_POINT_ONE, LOG2_E,
    LookupShape,
};
use miden_stark::security::{EIDOS_CHALLENGE_SAMPLE_BITS, bits_per_query, folding_coefficient};

use crate::vm::config;

/// Column alignment of the commitment scheme, in base field elements.
///
/// The commitment sponge absorbs whole rates, so a committed matrix is padded up to a multiple of
/// the rate.
pub const COMMITMENT_ALIGNMENT: usize = config::SPONGE_RATE;

/// Shape of the Miden VM multi-AIR statement used by the security estimator.
///
/// This is stored rather than derived during verification. `air_shape_matches_symbolic` checks it
/// against the shape obtained by symbolically evaluating the AIRs.
pub const AIR_SHAPE: AirShape = include!(concat!(env!("OUT_DIR"), "/air_shape.rs"));

/// Lookup shape generated from the authored AIR metadata.
pub const LOOKUP_SHAPE: LookupShape = AIR_SHAPE.lookup.expect("the MVM uses LogUp");

/// Raw `(preprocessed, main, auxiliary)` widths of each AIR, compiled from the AIR definitions.
pub const RAW_WIDTHS: &[(usize, usize, usize)] =
    &include!(concat!(env!("OUT_DIR"), "/raw_widths.rs"));

// SECURITY MODEL CONSTANTS
// ================================================================================================
//
// The MASM recursive estimator consumes the raw AIR shape. Tests in
// `crates/lib/core/tests/stark/security.rs` compare it with the native calculation over the ranges
// accepted by the recursive verifiers. `derived_security_constants_match_snapshot` checks the
// native constants independently.

/// Conjectured security per FRI query, in Q16 bits.
pub const BITS_PER_QUERY: u64 = bits_per_query(config::LOG_BLOWUP).as_q16();

/// Collision cap of the Eidos commitment, in Q16 bits.
pub const SECURITY_CAP: u64 = COLLISION_RESISTANCE as u64 * FIXED_POINT_ONE;

/// The recursive estimator uses the whole-bit floor of this bound to show that
/// FRI folding cannot determine the minimum within the supported envelope.
pub const FOLDING_BASE: u64 = EIDOS_CHALLENGE_SAMPLE_BITS
    - folding_coefficient(config::LOG_FOLDING_ARITY).as_q16()
    - config::LOG_BLOWUP as u64 * FIXED_POINT_ONE;

/// The recursive verifier accepts only zero grinding before the lookup challenges.
pub const LOOKUP_POW_BITS: u32 = 0;

/// Lookup fractions for the block-hash seed and the two log-deferred-root terminals.
pub const FIXED_LOOKUP_ERROR_TERMS: u32 = LOOKUP_SHAPE.fractions_per_proof;
