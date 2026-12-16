//! Conjectured and proven security bounds for the precompile chiplet stack.
//!
//! The chiplet stack proves a different statement from the VM and therefore has its own AIR shape.
//! Both statements use the round-budget formulas in [`miden_stark::security`] and the same
//! challenge field. Their recursive verifiers both use Eidos. Native verification derives alignment
//! and collision resistance from the commitment scheme used for each proof.
//!
//! Production AIR [metadata](miden_air::precompiles::protocol::metadata) stores the relation
//! shape used by the security calculation, while
//! `air_shape_matches_symbolic` checks it against the shape obtained from the chiplet AIRs.

use miden_core::proof::HashFunction;
#[cfg(test)]
use miden_stark::security::COMMITMENT_ALIGNMENT;
pub use miden_stark::{
    grinding::GrindingSchedule,
    pcs::PcsParams,
    security::{
        AirShape, LookupShape, ProofSecurityParameters, ProvenSecurityReport, SecurityReport,
        SecurityTerm,
    },
};

/// Shape of the chiplet multi-AIR statement used by the security estimator.
///
/// This stored value must equal the shape returned by
/// `miden_air_definitions::precompiles::geometry::derive_air_shape`.
const AIR_SHAPE: AirShape = miden_air::precompiles::protocol::PROTOCOL.air_shape;

/// Build-compiled security shape of the precompile relation at the given commitment
/// alignment; this does not capture AIRs.
pub fn air_shape_for(alignment: usize) -> AirShape {
    let metadata = miden_air::precompiles::protocol::metadata();
    AirShape {
        num_deep_terms: metadata.num_deep_terms(alignment),
        ..AIR_SHAPE
    }
}

/// Number of fixed `UintVal` and `EcGroup` lookup fractions consumed once per PVM proof.
pub const FIXED_LOOKUP_ERROR_TERMS: u32 =
    AIR_SHAPE.lookup.expect("the PVM uses LogUp").fractions_per_proof;

/// Builds PVM security parameters from values obtained during proof verification.
///
/// Use the verified trace height and the verifier's PCS, grinding, commitment alignment,
/// and hash settings.
pub fn proof_security_parameters(
    pcs_params: &PcsParams,
    grinding: &GrindingSchedule,
    log_max_height: u8,
    alignment: usize,
    hash_fn: HashFunction,
) -> ProofSecurityParameters {
    ProofSecurityParameters {
        pcs: *pcs_params,
        grinding: *grinding,
        hash_fn,
        log_max_height,
        air: air_shape_for(alignment),
    }
}

/// Constants shared by regression tests and MASM comparisons.
#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
mod tests {
    use miden_air::precompiles::policy::{precompile_grinding, precompile_pcs_params};
    use miden_air_definitions::precompiles::geometry::derive_air_shape;
    use miden_stark::grinding::{FoldingGrinding, PcsGrinding};
    use p3_security::budget::report::{LOOKUP_LABEL, QUERY_LABEL};

    use super::{testing::*, *};

    /// Checks that the production AIR shape matches the current chiplet AIRs. A stale shape can
    /// make the reported security level differ from the level implied by the relation being
    /// verified.
    #[test]
    fn air_shape_matches_symbolic() {
        assert_eq!(AIR_SHAPE, derive_air_shape(), "AIR_SHAPE in security.rs is stale");
    }

    /// Every derived Rust security constant, checked against a fixed numeric snapshot.
    ///
    /// The recursive estimator consumes the raw PVM shape rather than mirroring these Q16 values.
    #[test]
    fn derived_security_constants_match_snapshot() {
        const FP_SHIFT: u32 = 16;
        const FP_ONE: u64 = 65_536;
        const BITS_PER_QUERY_FP: u64 = 193_381;
        const SECURITY_CAP_FP: u64 = 8_257_536;
        const LOOKUP_BASE_FP: u64 = 7_466_508;
        const COMPOSITION_TERM_FP: u64 = 7_623_992;
        const OOD_BASE_FP: u64 = 8_073_553;
        const DEEP_BASE_FP: u64 = 7_630_117;
        const FOLDING_BASE_FP: u64 = 7_891_519;
        const LOOKUP_POW_BITS_SNAPSHOT: u32 = 0;

        assert_eq!(FIXED_POINT_FRACTIONAL_BITS, FP_SHIFT, "FP_SHIFT is stale");
        assert_eq!(FIXED_POINT_ONE, FP_ONE, "FP_ONE is stale");
        assert_eq!(BITS_PER_QUERY, BITS_PER_QUERY_FP, "BITS_PER_QUERY_FP is stale");
        assert_eq!(SECURITY_CAP, SECURITY_CAP_FP, "SECURITY_CAP_FP is stale");
        assert_eq!(LOOKUP_BASE, LOOKUP_BASE_FP, "LOOKUP_BASE_FP is stale");
        assert_eq!(COMPOSITION_TERM, COMPOSITION_TERM_FP, "COMPOSITION_TERM_FP is stale");
        assert_eq!(OOD_BASE, OOD_BASE_FP, "OOD_BASE_FP is stale");
        assert_eq!(DEEP_BASE, DEEP_BASE_FP, "DEEP_BASE_FP is stale");
        assert_eq!(FOLDING_BASE, FOLDING_BASE_FP, "FOLDING_BASE_FP is stale");
        assert_eq!(
            LOOKUP_POW_BITS, LOOKUP_POW_BITS_SNAPSHOT,
            "the deployed preset disables lookup grinding"
        );
    }

    /// [`miden_air::precompiles::protocol::ProtocolMetadata::num_deep_terms`] at
    /// [`COMMITMENT_ALIGNMENT`] must reproduce the production AIR shape's stored
    /// `num_deep_terms` exactly, so authenticated security parameters compute the same
    /// level for an Eidos proof as the pinned AIR shape.
    #[test]
    fn num_deep_terms_matches_the_reference_alignment() {
        assert_eq!(
            air_shape_for(COMMITMENT_ALIGNMENT),
            AIR_SHAPE,
            "the build-compiled full-relation shape must equal the pinned AIR_SHAPE"
        );
        let metadata = miden_air::precompiles::protocol::metadata();
        assert_eq!(metadata.num_deep_terms(COMMITMENT_ALIGNMENT), AIR_SHAPE.num_deep_terms);
        assert_eq!(
            metadata.num_deep_terms(1),
            733,
            "unexpected Blake3 (alignment 1) DEEP term count"
        );
        assert_eq!(
            metadata.num_deep_terms(17),
            954,
            "unexpected Keccak (alignment 17) DEEP term count"
        );
    }

    fn deployed_parameters(log_max_height: u8) -> ProofSecurityParameters {
        proof_security_parameters(
            &precompile_pcs_params(),
            &precompile_grinding(),
            log_max_height,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        )
    }

    #[test]
    fn proof_security_parameters_include_fixed_messages_once() {
        let parameters = deployed_parameters(19);
        assert_eq!(parameters.pcs, precompile_pcs_params());
        assert_eq!(parameters.grinding, precompile_grinding());
        assert_eq!(parameters.air, AIR_SHAPE);
        assert_eq!(parameters.air.lookup.unwrap().fractions_per_proof, 19);
    }

    /// PVM estimates must account for the chiplet stack's larger column batch, even when the
    /// deployed query count gives it the same final level as the MVM.
    #[test]
    fn proven_security_uses_the_precompile_air_shape() {
        let pvm = deployed_parameters(19);
        let mvm = ProofSecurityParameters {
            air: miden_air::vm::security::AIR_SHAPE,
            ..pvm
        };
        let pvm_report: ProvenSecurityReport = pvm.proven_security_report();
        let mvm_report = mvm.proven_security_report();
        let batch_bits = |report: &ProvenSecurityReport| {
            report
                .udr
                .terms()
                .iter()
                .find(|term| term.label == "batch-combination")
                .unwrap()
                .bits
                .bits()
        };
        assert!(batch_bits(&pvm_report) < batch_bits(&mvm_report));
        assert_eq!(pvm.proven_security_level(), 57);
    }

    /// The deployed preset's computed security level, per trace height, with the round that
    /// determines it at each. The chiplet stack emits far more lookup fractions per row than the
    /// VM does, so its lookup round overtakes the query phase at a much shorter trace.
    #[test]
    fn deployed_preset_grades_by_trace_height() {
        for (log_height, expected_level, expected_binding) in [
            (16, 96, QUERY_LABEL),
            (18, 95, LOOKUP_LABEL),
            (20, 93, LOOKUP_LABEL),
            (24, 89, LOOKUP_LABEL),
        ] {
            let report = deployed_parameters(log_height).conjectured_security_report();
            assert_eq!(
                report.security_level(),
                expected_level,
                "unexpected level at log height {log_height}"
            );
            assert_eq!(
                report.binding_term().label,
                expected_binding,
                "unexpected binding round at log height {log_height}"
            );
        }
    }

    /// Checks every round against values computed independently from its documented formula.
    ///
    /// The final level alone would not expose a wrong coefficient in a term that does not determine
    /// the minimum. These vectors therefore check all seven terms separately.
    #[test]
    fn security_report_matches_reference_vectors() {
        // (queries, query PoW, DEEP PoW, folding PoW, log height)
        //   -> [lookup, composition, ood, deep, folding, query, collision], level
        const VECTORS: &[((usize, u8, u8, u8, u8), [u64; 7], u32)] = &[
            (
                (27, 17, 12, 4, 6),
                [7_073_161, 7_623_992, 7_693_931, 7_826_725, 8_257_536, 6_335_399, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 16),
                [6_417_931, 7_623_992, 7_039_549, 7_171_365, 7_105_087, 6_335_399, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 19),
                [6_221_323, 7_623_992, 6_842_942, 6_974_757, 6_908_479, 6_335_399, 8_257_536],
                94,
            ),
            (
                (27, 17, 12, 4, 20),
                [6_155_787, 7_623_992, 6_777_406, 6_909_221, 6_842_943, 6_335_399, 8_257_536],
                93,
            ),
            (
                (27, 17, 12, 4, 24),
                [5_893_643, 7_623_992, 6_515_262, 6_647_077, 6_580_799, 6_335_399, 8_257_536],
                89,
            ),
            (
                (7, 0, 0, 0, 16),
                [6_417_931, 7_623_992, 7_039_549, 6_384_933, 6_842_943, 1_353_667, 8_257_536],
                20,
            ),
        ];

        let base = precompile_pcs_params();
        for &(
            (num_queries, query_pow_bits, deep_pow_bits, folding_pow_bits, log_height),
            rounds,
            level,
        ) in VECTORS
        {
            let pcs = PcsParams::new(
                base.log_blowup(),
                base.log_folding_arity(),
                base.log_final_degree(),
                num_queries,
            )
            .unwrap();
            let grinding = PcsGrinding::new(
                deep_pow_bits,
                FoldingGrinding::uniform(folding_pow_bits),
                query_pow_bits,
            )
            .unwrap();
            let params = proof_security_parameters(
                &pcs,
                &GrindingSchedule::from_pcs(grinding),
                log_height,
                COMMITMENT_ALIGNMENT,
                HashFunction::Eidos,
            );
            let report = params.conjectured_security_report();

            assert_eq!(
                (*report.terms()).map(|term| term.bits),
                rounds,
                "round-bit mismatch at {params:?}, log height {log_height}"
            );
            assert_eq!(
                report.security_level(),
                level,
                "unexpected level at {params:?}, log height {log_height}"
            );
        }
    }

    /// Taller traces can never be more secure under the same parameters.
    #[test]
    fn security_is_monotone_in_trace_height() {
        let mut previous = u32::MAX;
        for log_height in 6..=30 {
            let level = deployed_parameters(log_height).conjectured_security_level();
            assert!(level <= previous, "level rose at log height {log_height}");
            previous = level;
        }
    }
}
