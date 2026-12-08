//! Protocol configuration and the pinned identity of the VM relation.
//!
//! This module owns the immutable VM PCS preset, protocol ID, and accepted relation and setup
//! identities. Concrete runtime configuration construction belongs to the VM STARK backend.

use miden_core::Felt;
use miden_stark::grinding::{FoldingGrinding, PcsGrinding};
pub use miden_stark::{config::RelationDigest, grinding::GrindingSchedule, pcs::PcsParams};

// PCS PARAMETERS
// ================================================================================================

/// Base-two logarithm of the low-degree extension blowup used by canonical VM proofs.
pub const LOG_BLOWUP: u8 = 3;
/// Log2 of the FRI folding arity (arity = 4).
pub const LOG_FOLDING_ARITY: u8 = 2;
/// Log2 of the final polynomial degree (degree = 128).
const LOG_FINAL_DEGREE: u8 = 7;
/// Proof-of-work bits for FRI folding challenges.
const FOLDING_POW_BITS: u8 = 4;
/// Proof-of-work bits for DEEP composition polynomial.
const DEEP_POW_BITS: u8 = 12;
/// Number of FRI query repetitions.
const NUM_QUERIES: usize = 27;
/// Proof-of-work bits for the query phase. Together with 27 queries, this gives the query round
/// exactly 96 conjectured bits; lowering either value drops the preset below that target.
const QUERY_POW_BITS: u8 = 17;

/// Default PCS geometry shared by all hash function configurations.
///
/// These are protocol constants. They must not depend on the process environment or benchmark
/// settings because the same factory is used by production provers and verifiers.
pub fn pcs_params() -> PcsParams {
    PcsParams::new(LOG_BLOWUP, LOG_FOLDING_ARITY, LOG_FINAL_DEGREE, NUM_QUERIES)
        .expect("invalid PCS parameters")
}

/// Default grinding schedule shared by all hash function configurations.
///
/// It grinds only before the PCS challenges, with one difficulty for every FRI fold, which is the
/// schedule the recursive verifier supports.
pub fn grinding() -> GrindingSchedule {
    let folding = FoldingGrinding::uniform(FOLDING_POW_BITS);
    let pcs = PcsGrinding::new(DEEP_POW_BITS, folding, QUERY_POW_BITS)
        .expect("invalid grinding schedule");
    GrindingSchedule::from_pcs(pcs)
}

/// Version of the VM external multi-AIR statement semantics.
pub const PROTOCOL_ID: u64 = 1;

/// Default commitment alignment, in base-field elements.
pub const SPONGE_RATE: usize = miden_crypto::hash::eidos::BLOCK_LEN;
/// Number of base-field elements in a digest.
pub const DIGEST_WIDTH: usize = 4;

/// RELATION_DIGEST = Eidos::hash_elements([PROTOCOL_ID, ACE_CIRCUIT_DIGEST]).
///
/// Compile-time constant binding the Fiat-Shamir transcript to the Miden VM AIR. The generated
/// `sys::vm` wrapper embeds it, and the pinned VM verifier root covers that module.
pub const RELATION_DIGEST: RelationDigest = [
    Felt::new_unchecked(3944049037450585107),
    Felt::new_unchecked(6509283310715731584),
    Felt::new_unchecked(3272207253404545641),
    Felt::new_unchecked(8914097185422519457),
];

/// Eidos digest of the order-invariant recursive-verifier ACE circuit's instruction stream.
///
/// One circuit serves every proof order, so this digest names the accepted circuit outright: it
/// is the advice-map key the stream is served under and the value the MASM loader pins it to.
pub const ACE_CIRCUIT_DIGEST: [Felt; 4] = [
    Felt::new_unchecked(4465317984193022749),
    Felt::new_unchecked(8705460443111136286),
    Felt::new_unchecked(750153222074786383),
    Felt::new_unchecked(1248343258323250262),
];

// Fixed And8 commitments for the three VM proof configurations, each built from the canonical VM
// setup under its configuration and [`RELATION_DIGEST`].
pub const BLAKE3_PREPROCESSED_COMMITMENT: [u8; 32] = [
    237, 165, 181, 150, 170, 183, 11, 117, 116, 34, 106, 27, 89, 68, 113, 212, 124, 97, 90, 201,
    199, 30, 220, 145, 185, 5, 104, 155, 67, 55, 138, 126,
];
pub const EIDOS_PREPROCESSED_COMMITMENT: [u64; 4] = [
    1070440981155119101,
    2022626773377316756,
    6941685244114430330,
    5172579525468662096,
];
pub const KECCAK_PREPROCESSED_COMMITMENT: [u64; 4] = [
    8953595915908445159,
    18286975921588085812,
    1662605580119539545,
    8308041584975270064,
];

/// Trusted setup metadata in canonical AIR order. Review these fingerprints alongside
/// the roots when changing the relation. They must remain independent of build output.
#[rustfmt::skip]
pub const SETUP: crate::SetupPins = crate::SetupPins {
    log_blowup: 3,
    blake3: BLAKE3_PREPROCESSED_COMMITMENT,
    eidos: EIDOS_PREPROCESSED_COMMITMENT,
    keccak: KECCAK_PREPROCESSED_COMMITMENT,
    fingerprints: &[
        // core
        [
            13, 170, 119, 253, 61, 194, 140, 86, 60, 235, 238, 139, 92, 222, 182, 222,
            108, 102, 58, 199, 1, 173, 245, 34, 139, 75, 69, 123, 126, 167, 130, 71,
        ],
        // chiplets
        [
            168, 115, 101, 186, 125, 242, 178, 68, 180, 168, 204, 174, 164, 116, 73, 107,
            96, 199, 39, 67, 57, 196, 178, 130, 217, 51, 42, 83, 224, 160, 141, 127,
        ],
        // eidos_compression
        [
            17, 187, 142, 95, 104, 62, 93, 73, 226, 28, 17, 244, 88, 192, 93, 47,
            185, 245, 151, 161, 74, 112, 84, 223, 239, 245, 40, 76, 18, 219, 123, 21,
        ],
        // and8_lookup
        [
            176, 213, 219, 245, 53, 225, 86, 180, 237, 95, 177, 247, 37, 13, 55, 39,
            228, 218, 80, 94, 168, 221, 192, 190, 47, 199, 219, 177, 222, 246, 217, 6,
        ],
    ],
};

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::{format, vec::Vec};

    use miden_air_definitions::compiler::vm::build_recursive_verifier_ace_circuit;
    use miden_core::Felt;
    use miden_stark::air::Air;

    const UPDATE_HINT: &str = "an intentional relation change must update the pinned constants \
                               in crates/air/generated/src/vm/config.rs and update \
                               CURRENT_VM_VERIFIER_ROOT in core/src/proof.rs";

    /// A reusable preset must admit full FRI folds at every trace height, so no proof height
    /// fails validation in production.
    #[test]
    fn pcs_preset_supports_every_trace_height() {
        assert!(super::pcs_params().supports_every_trace_height());
    }

    /// Every authored AIR must fit within the degree admitted by the production PCS policy.
    #[test]
    fn handwritten_degrees_fit_the_pcs_policy() {
        for air in miden_air_definitions::vm::AIRS {
            assert!(miden_stark::log_quotient_degree::<Felt, _>(&air) <= super::LOG_BLOWUP);
            assert!(air.column_shape().len() <= air.spec().aux_width);
        }
    }

    /// Snapshot test: catches any AIR change that alters the constraint circuit.
    #[test]
    fn relation_digest_matches_current_air() {
        let circuit =
            build_recursive_verifier_ace_circuit().expect("recursive-verifier ACE circuit");
        let commitment: Vec<u64> = circuit.commitment.iter().map(Felt::as_canonical_u64).collect();

        let digest = miden_stark::config::relation_digest(super::PROTOCOL_ID, &circuit.commitment);
        let expected: Vec<u64> = digest.iter().map(Felt::as_canonical_u64).collect();

        let snapshot = format!(
            "num_inputs: {}\nnum_eval_gates: {}\nstream_len: {}\ncircuit_digest: {:?}\n\
             relation_digest: {:?}",
            circuit.num_inputs, circuit.num_eval_gates, circuit.stream_len, commitment, expected,
        );
        insta::assert_snapshot!(snapshot);

        let actual: Vec<u64> = super::RELATION_DIGEST.iter().map(Felt::as_canonical_u64).collect();
        assert_eq!(actual, expected, "RELATION_DIGEST is stale; {UPDATE_HINT}");
    }

    /// The pinned circuit digest must equal the commitment of the canonical circuit the recursive
    /// verifier evaluates: it binds the transcript to that circuit, so any drift between them
    /// would let a proof be verified against a circuit the protocol constant never committed to.
    #[test]
    fn ace_circuit_digest_matches_canonical_circuit() {
        let expected: Vec<u64> = build_recursive_verifier_ace_circuit()
            .expect("recursive-verifier ACE circuit")
            .commitment
            .iter()
            .map(Felt::as_canonical_u64)
            .collect();
        let actual: Vec<u64> =
            super::ACE_CIRCUIT_DIGEST.iter().map(Felt::as_canonical_u64).collect();
        assert_eq!(actual, expected, "ACE_CIRCUIT_DIGEST is stale; {UPDATE_HINT}");
    }
}
