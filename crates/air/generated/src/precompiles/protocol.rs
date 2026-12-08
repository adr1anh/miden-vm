//! Pinned identity and build-compiled artifacts of the precompile relation.
//!
//! Independent capture and setup tests verify that the authored AIRs still reproduce these pins.

/// Encoded circuit returned by the production relation's embedded artifact.
pub use miden_air_definitions::precompiles::ace::PvmRecursiveAceCircuit;
use miden_core::{Felt, Word};
pub use miden_stark::security::{AirShape, LookupShape};

/// Pinned relation identity and setup commitments for the supported proof configurations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelationPins {
    /// `Eidos(PROTOCOL_ID || ace_circuit_digest)`, binding the relation's circuit into the
    /// Fiat-Shamir transcript.
    pub relation_digest: [u64; 4],
    /// Eidos digest of the relation's order-invariant ACE instruction stream.
    pub ace_circuit_digest: [u64; 4],
    /// Commitment to the relation's preprocessed (setup) trace tree under the Eidos config. A
    /// trusted verifier input, not proof data: an in-VM verifier cannot rebuild the bundle, so it
    /// observes this pinned value into the transcript.
    pub preprocessed_commitment: [u64; 4],
    /// Setup commitment for native proofs using Blake3.
    pub blake3_preprocessed_commitment: [u8; 32],
    /// Setup commitment for native proofs using Keccak.
    pub keccak_preprocessed_commitment: [u64; 4],
}

/// Pinned identity of the canonical precompile relation.
#[rustfmt::skip]
pub const PINS: RelationPins = RelationPins {
    relation_digest: [
        1711101849943531846,
        2869618498248604217,
        6764713486846565819,
        1547072685243089758,
    ],
    ace_circuit_digest: [
        3214319045014639882,
        6009003144160433012,
        5861575214370787649,
        6941221240305074754,
    ],
    preprocessed_commitment: [
        1070440981155119101,
        2022626773377316756,
        6941685244114430330,
        5172579525468662096,
    ],
    blake3_preprocessed_commitment: [
        237, 165, 181, 150, 170, 183, 11, 117, 116, 34, 106, 27, 89, 68, 113, 212,
        124, 97, 90, 201, 199, 30, 220, 145, 185, 5, 104, 155, 67, 55, 138, 126,
    ],
    keccak_preprocessed_commitment: [
        8953595915908445159,
        18286975921588085812,
        1662605580119539545,
        8308041584975270064,
    ],
};

/// Relation digest of the precompile relation.
pub const PVM_RELATION_DIGEST: [u64; 4] = PINS.relation_digest;

/// ACE circuit digest of the precompile relation.
pub const PVM_ACE_CIRCUIT_DIGEST: [u64; 4] = PINS.ace_circuit_digest;

/// Setup commitment of the precompile relation under the Eidos config.
pub const PVM_PREPROCESSED_COMMITMENT: [u64; 4] = PINS.preprocessed_commitment;

/// Setup commitment for native precompile proofs using Blake3.
pub const PVM_BLAKE3_PREPROCESSED_COMMITMENT: [u8; 32] = PINS.blake3_preprocessed_commitment;

/// Setup commitment for native precompile proofs using Keccak.
pub const PVM_KECCAK_PREPROCESSED_COMMITMENT: [u64; 4] = PINS.keccak_preprocessed_commitment;

/// Trusted setup metadata in canonical AIR order. Review these fingerprints alongside
/// the roots when changing the relation. They must remain independent of build output.
#[rustfmt::skip]
pub const SETUP: crate::SetupPins = crate::SetupPins {
    log_blowup: 3,
    blake3: PVM_BLAKE3_PREPROCESSED_COMMITMENT,
    eidos: PVM_PREPROCESSED_COMMITMENT,
    keccak: PVM_KECCAK_PREPROCESSED_COMMITMENT,
    fingerprints: &[
        // chunk_node_sponge
        [
            152, 60, 225, 91, 88, 143, 91, 79, 54, 234, 175, 235, 149, 131, 221, 101,
            185, 21, 147, 12, 82, 147, 10, 159, 58, 126, 153, 246, 136, 86, 150, 84,
        ],
        // eidos_compression
        [
            103, 170, 88, 117, 19, 96, 151, 138, 179, 125, 245, 74, 210, 186, 86, 21,
            83, 168, 223, 244, 186, 122, 5, 221, 153, 109, 72, 96, 219, 86, 243, 156,
        ],
        // keccak_round
        [
            22, 61, 52, 237, 29, 128, 59, 237, 172, 89, 71, 210, 93, 19, 34, 239,
            205, 103, 140, 126, 253, 76, 46, 207, 226, 211, 148, 181, 96, 100, 190, 32,
        ],
        // byte_pair_lut
        [
            103, 203, 215, 183, 200, 36, 6, 247, 187, 82, 125, 195, 203, 239, 211, 69,
            205, 215, 244, 84, 90, 158, 58, 194, 198, 26, 159, 34, 150, 167, 222, 75,
        ],
        // transcript_eval
        [
            243, 116, 39, 135, 134, 189, 90, 169, 53, 26, 182, 192, 94, 186, 84, 82,
            11, 76, 104, 23, 115, 41, 136, 189, 47, 43, 12, 247, 234, 241, 7, 61,
        ],
        // uint_store_mul
        [
            57, 157, 153, 126, 210, 239, 29, 118, 250, 152, 18, 218, 236, 147, 168, 114,
            88, 19, 253, 82, 110, 69, 14, 153, 208, 245, 3, 118, 197, 3, 212, 94,
        ],
        // uint_add
        [
            204, 83, 148, 221, 69, 225, 46, 30, 189, 140, 95, 153, 23, 18, 214, 33,
            37, 194, 173, 132, 178, 171, 227, 56, 207, 12, 81, 117, 233, 136, 121, 76,
        ],
        // ec_point_store_groups
        [
            74, 245, 161, 86, 198, 252, 8, 223, 184, 75, 102, 36, 220, 23, 14, 211,
            171, 22, 142, 128, 58, 126, 127, 108, 5, 82, 159, 111, 194, 5, 14, 106,
        ],
        // ec_group_add
        [
            151, 100, 78, 63, 189, 31, 47, 129, 73, 202, 148, 170, 218, 236, 247, 50,
            0, 20, 39, 114, 167, 241, 240, 25, 1, 4, 68, 239, 11, 180, 195, 200,
        ],
        // ec_msm
        [
            208, 50, 45, 105, 160, 228, 200, 177, 137, 49, 236, 20, 33, 66, 142, 47,
            222, 203, 228, 132, 194, 121, 93, 138, 140, 128, 158, 167, 96, 10, 246, 137,
        ],
        // sha512
        [
            90, 70, 54, 3, 145, 8, 65, 213, 26, 215, 196, 120, 240, 76, 197, 110,
            209, 55, 176, 180, 121, 157, 30, 56, 136, 15, 246, 249, 9, 216, 217, 132,
        ],
        // sha256
        [
            230, 176, 194, 236, 128, 30, 252, 66, 52, 190, 97, 0, 232, 233, 99, 254,
            100, 186, 39, 205, 171, 178, 129, 169, 54, 49, 34, 150, 89, 219, 69, 35,
        ],
    ],
};

/// Pinned identity of the precompile relation.
pub fn pins() -> &'static RelationPins {
    &PINS
}

/// Geometry of the precompile relation, compiled from the chiplet AIRs.
#[derive(Clone, Copy, Debug)]
pub struct ProtocolMetadata {
    /// Encoded circuit shape: (READ variables, evaluation gates, stream length in felts).
    pub circuit_shape: (usize, usize, usize),
    /// Security shape of the relation at the default commitment alignment.
    pub air_shape: AirShape,
    /// Raw `(preprocessed, main, auxiliary)` widths of each AIR, in canonical order.
    pub raw_widths: &'static [(usize, usize, usize)],
    pub num_quotient_chunks: usize,
    /// One-time lookup fractions added at the boundary by the fixed `UintVal` and `EcGroup`
    /// messages, counted from the fixed-message catalogue.
    pub fixed_boundary_lookup_terms: u32,
}

impl ProtocolMetadata {
    pub fn num_deep_terms(&self, alignment: usize) -> u32 {
        miden_air_definitions::shared::geometry::num_deep_terms_for_widths(
            self.raw_widths,
            self.num_quotient_chunks,
            alignment,
        )
    }
}

include!(concat!(env!("OUT_DIR"), "/pvm_protocol.rs"));

/// Encoded circuit shape of the precompile relation.
pub const PVM_CIRCUIT_SHAPE: (usize, usize, usize) = PROTOCOL.circuit_shape;

/// Build-compiled metadata of the precompile relation.
pub fn metadata() -> &'static ProtocolMetadata {
    &PROTOCOL
}

/// Materialize the relation's embedded instruction stream without symbolic AIR capture.
///
/// The commitment is the relation's pinned ACE circuit digest; the recursive verifier rejects a
/// stream that does not hash to it.
pub fn recursive_circuit() -> PvmRecursiveAceCircuit {
    let (num_inputs, num_eval_gates, stream_len) = metadata().circuit_shape;
    PvmRecursiveAceCircuit {
        num_inputs,
        num_eval_gates,
        stream_len,
        commitment: Word::new(pins().ace_circuit_digest.map(Felt::new_unchecked)),
        instructions: ACE_INSTRUCTIONS.iter().copied().map(Felt::new_unchecked).collect(),
    }
}

static ACE_INSTRUCTIONS: &[u64] = &include!(concat!(env!("OUT_DIR"), "/pvm_ace_instructions.rs"));

#[cfg(test)]
mod tests {
    use miden_air_definitions::compiler::precompiles::build_pvm_recursive_verifier_ace_circuit;

    use super::*;
    use crate::precompiles::policy;

    const UPDATE_HINT: &str = "an intentional relation change must update PINS in crates/air/generated/src/precompiles/protocol.rs and CURRENT_PVM_VERIFIER_ROOT in core/src/proof.rs";

    #[test]
    fn embedded_circuit_matches_the_authored_relation() {
        let independent = build_pvm_recursive_verifier_ace_circuit().unwrap();
        assert_eq!(recursive_circuit(), independent, "{UPDATE_HINT}");
    }

    #[test]
    fn relation_digest_binds_the_circuit_digest() {
        let digest = miden_stark::config::relation_digest(
            policy::PROTOCOL_ID,
            &Word::new(PINS.ace_circuit_digest.map(Felt::new_unchecked)),
        );
        assert_eq!(
            digest.map(|felt| felt.as_canonical_u64()),
            PINS.relation_digest,
            "{UPDATE_HINT}"
        );
    }

    #[test]
    fn preprocessed_commitment_matches_the_authored_setup() {
        use alloc::vec;

        use miden_air_definitions::precompiles as source;
        use miden_core::field::QuadFelt;
        use miden_stark::air::{MultiAir, Statement};

        // Setup must be reconstructed from authored AIRs, independently of the production
        // evaluator adapter. Preprocessing only needs this list, not relation hook logic.
        struct AuthoredAirs([source::ChipletAir; source::NUM_CHIPLETS]);
        impl MultiAir<Felt, QuadFelt> for AuthoredAirs {
            type Air = source::ChipletAir;

            fn airs(&self) -> &[Self::Air] {
                &self.0
            }
        }

        let statement = Statement::<Felt, QuadFelt, _>::new(
            AuthoredAirs(source::ChipletAir::all()),
            vec![(
                source::ChipletAir::TRANSCRIPT_EVAL_INDEX,
                vec![Felt::ZERO; source::logup::NUM_PUBLIC_VALUES],
            )],
            vec![],
        )
        .unwrap();
        let relation_digest = PINS.relation_digest.map(Felt::new_unchecked);
        let blake3_config = miden_stark::config::blake3_256_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
        );
        assert_eq!(
            <[u8; 32]>::from(
                miden_stark::Preprocessed::build(&statement, &blake3_config)
                    .unwrap()
                    .commitment(),
            ),
            PVM_BLAKE3_PREPROCESSED_COMMITMENT,
            "{UPDATE_HINT}"
        );
        let keccak_config = miden_stark::config::keccak_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
        );
        assert_eq!(
            <[u64; 4]>::from(
                miden_stark::Preprocessed::build(&statement, &keccak_config)
                    .unwrap()
                    .commitment(),
            ),
            PVM_KECCAK_PREPROCESSED_COMMITMENT,
            "{UPDATE_HINT}"
        );
        let config = miden_stark::config::eidos_config(
            policy::precompile_pcs_params(),
            policy::precompile_grinding(),
            relation_digest,
            miden_core::program::domain::STARK_TRANSCRIPT,
        );
        let commitment = <[u64; 4]>::from(
            miden_stark::Preprocessed::build(&statement, &config).unwrap().commitment(),
        );
        assert_eq!(commitment, PVM_PREPROCESSED_COMMITMENT, "{UPDATE_HINT}");
    }
}
