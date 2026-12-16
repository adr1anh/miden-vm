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
        AirShape, LookupShape, ProofSecurityParameters, ProvenSecurityReport, Round, SecurityReport,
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

    use super::{testing::*, *};

    /// Checks that the production AIR shape matches the current chiplet AIRs. A stale shape can
    /// make the reported security level differ from the level implied by the relation being
    /// verified.
    #[test]
    fn air_shape_matches_symbolic() {
        assert_eq!(AIR_SHAPE, derive_air_shape(), "AIR_SHAPE in security.rs is stale");
    }

    /// Pin the Q16 constants used by the recursive estimator independently of the MASM code.
    #[test]
    fn derived_security_constants_match_snapshot() {
        assert_eq!(FIXED_POINT_FRACTIONAL_BITS, 16);
        assert_eq!(FIXED_POINT_ONE, 65_536);
        assert_eq!(BITS_PER_QUERY, 193_380);
        assert_eq!(SECURITY_CAP, 8_257_536);
        assert_eq!(FOLDING_BASE, 7_891_518);
        assert_eq!(LOOKUP_POW_BITS, 0);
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
            (16, 96, Round::FriQuery),
            (18, 95, Round::Lookup),
            (20, 93, Round::Lookup),
            (24, 89, Round::Lookup),
        ] {
            let report = deployed_parameters(log_height).conjectured_security_report();
            assert_eq!(
                report.security_level(),
                expected_level,
                "unexpected level at log height {log_height}"
            );
            assert_eq!(
                report.binding_term().0,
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
        // Reference logs use high-precision arithmetic. For each subtracted logarithm,
        // add two Q16 units to the floor and cap at the next whole bit.
        // (queries, query PoW, DEEP PoW, folding PoW, log height)
        //   -> [lookup, composition, ood, deep, folding (if active), query, collision], level
        const VECTORS: &[((usize, u8, u8, u8, u8), &[u64], u32)] = &[
            (
                (27, 17, 12, 4, 6),
                &[7_073_161, 7_623_991, 7_693_930, 7_826_724, 6_335_372, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 16),
                &[6_417_931, 7_623_991, 7_039_548, 7_171_364, 7_105_086, 6_335_372, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 19),
                &[6_221_323, 7_623_991, 6_842_941, 6_974_756, 6_908_478, 6_335_372, 8_257_536],
                94,
            ),
            (
                (27, 17, 12, 4, 20),
                &[6_155_787, 7_623_991, 6_777_405, 6_909_220, 6_842_942, 6_335_372, 8_257_536],
                93,
            ),
            (
                (27, 17, 12, 4, 24),
                &[5_893_643, 7_623_991, 6_515_261, 6_647_076, 6_580_798, 6_335_372, 8_257_536],
                89,
            ),
            (
                (7, 0, 0, 0, 16),
                &[6_417_931, 7_623_991, 7_039_548, 6_384_932, 6_842_942, 1_353_660, 8_257_536],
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

            assert!(
                report.terms().map(|(_, bits)| bits.as_q16()).eq(rounds.iter().copied()),
                "expected {rounds:?}, got {report:?} at {params:?}"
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
