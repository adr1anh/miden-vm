//! Security reports for authenticated VM proofs.
use miden_air::vm::security::{AIR_SHAPE, LOOKUP_SHAPE, RAW_WIDTHS};
use miden_core::proof::HashFunction;
pub use miden_stark::{
    grinding::GrindingSchedule,
    pcs::PcsParams,
    security::{
        AirShape, LookupShape, ProofSecurityParameters, ProvenSecurityReport, Round, SecurityReport,
    },
};

/// Number of DEEP-quotient batching terms for a commitment scheme with the given column
/// alignment, holding every other AIR shape input fixed at [`miden_air::vm::security::AIR_SHAPE`]'s
/// stored values.
///
/// Only the per-column padding is alignment-dependent, so this recomputes committed column counts
/// from the compiler's stored raw widths and quotient chunk count. A native verifier
/// computing the security level of a proof committed under a different LMCS (Blake3, alignment 1;
/// Keccak, alignment 17) calls this instead of using the alignment-8
/// [`miden_air::vm::security::AIR_SHAPE`], which is fixed for the Eidos-only recursive verifier.
fn num_deep_terms(alignment: usize) -> u32 {
    miden_air_definitions::shared::geometry::num_deep_terms_for_widths(
        RAW_WIDTHS,
        AIR_SHAPE.num_quotient_chunks as usize,
        alignment,
    )
}

/// Builds MVM security parameters from values obtained during proof verification.
///
/// Use the verified trace height and the verifier's PCS, grinding, commitment alignment,
/// and hash settings. Take `num_kernel_procedures` from the authenticated execution claim.
pub fn proof_security_parameters(
    pcs_params: &PcsParams,
    grinding: &GrindingSchedule,
    log_max_height: u8,
    num_kernel_procedures: u32,
    alignment: usize,
    hash_fn: HashFunction,
) -> ProofSecurityParameters {
    let mut lookup = LOOKUP_SHAPE;
    lookup.fractions_per_proof += num_kernel_procedures;
    ProofSecurityParameters {
        pcs: *pcs_params,
        grinding: *grinding,
        hash_fn,
        log_max_height,
        air: AirShape {
            num_deep_terms: num_deep_terms(alignment),
            lookup: Some(lookup),
            ..AIR_SHAPE
        },
    }
}

#[cfg(test)]
mod tests {
    use miden_air::vm::{
        config,
        security::{
            BITS_PER_QUERY, COMMITMENT_ALIGNMENT, FIXED_POINT_FRACTIONAL_BITS, FIXED_POINT_ONE,
            FOLDING_BASE, LOOKUP_POW_BITS, SECURITY_CAP,
        },
    };
    use miden_air_definitions::compiler::vm::derive_air_shape;
    use miden_stark::{
        grinding::{FoldingGrinding, PcsGrinding},
        security::Decoding,
    };

    use super::*;

    fn deployed_parameters(
        log_max_height: u8,
        num_kernel_procedures: u32,
    ) -> ProofSecurityParameters {
        proof_security_parameters(
            &config::pcs_params(),
            &config::grinding(),
            log_max_height,
            num_kernel_procedures,
            COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        )
    }

    fn grinding(deep: u8, folding: u8, query: u8) -> GrindingSchedule {
        GrindingSchedule::from_pcs(
            PcsGrinding::new(deep, FoldingGrinding::uniform(folding), query).unwrap(),
        )
    }

    /// The deployed preset has about 57 proven query bits in LDR, versus about 39 in UDR.
    /// Selecting a regime must use the complete bound, including DEEP column batching.
    #[test]
    fn proven_security_selects_the_stronger_complete_regime() {
        let mut parameters = deployed_parameters(20, 0);
        let report = parameters.proven_security_report();
        let list = report.list.unwrap();
        assert!(list.bounds.security_bits() > report.unique.security_bits());
        assert_eq!(report.security_bits(), list.bounds.security_bits());
        assert_eq!(parameters.proven_security_level(), 57);
        assert!(parameters.proven_security_level() < parameters.conjectured_security_level());

        // With many queries and no DEEP grinding, the LDR batching loss makes UDR stronger.
        parameters.log_max_height = 29;
        parameters.pcs = PcsParams::new(3, 2, 7, 150).unwrap();
        parameters.grinding = grinding(0, 0, 31);
        let report = parameters.proven_security_report();
        assert!(report.unique.security_bits() > report.list.unwrap().bounds.security_bits());
        assert_eq!(
            report.binding(),
            (Decoding::Unique, Round::DeepComposition, report.unique.security_bits())
        );
        assert_eq!(parameters.proven_security_level(), report.security_bits() as u32);
    }

    /// The sampling support accounts for OOD rejection. Commitment collision resistance
    /// caps the complete report independently.
    #[test]
    fn proven_security_respects_the_challenger_and_collision_bound() {
        for (hash_fn, alignment, expected_bits) in [
            (HashFunction::Eidos, 8, 115.0),
            (HashFunction::Blake3_256, 1, 117.0),
            (HashFunction::Keccak, 17, 117.0),
        ] {
            let mut parameters = proof_security_parameters(
                &config::pcs_params(),
                &config::grinding(),
                20,
                0,
                alignment,
                hash_fn,
            );
            parameters.air.num_composed_constraints = 1024;
            let report = parameters.proven_security_report();
            assert_eq!(report.unique.composition, expected_bits);
            assert_eq!(report.unique.collision, f64::from(hash_fn.collision_resistance()));
        }
    }

    /// A single fold must be charged even when the height-to-final-degree gap is smaller than
    /// the configured log arity. At the final degree itself there is no folding challenge.
    #[test]
    fn proven_security_counts_partial_and_absent_folding_rounds() {
        let mut parameters = deployed_parameters(8, 0);
        parameters.pcs = PcsParams::new(3, 2, 7, 150).unwrap();
        parameters.grinding = grinding(12, 0, 31);
        let folding = parameters.proven_security_report().unique.fri_folding.unwrap();
        let expected_folding = 125.0 - (3.0 * (2048.0 + 1.0_f64)).log2();
        assert!((folding - expected_folding).abs() < 1e-10);

        parameters.pcs = PcsParams::new(3, 2, 8, 150).unwrap();
        let alpha = (1.0 + (256.0 + 2.0) / 2048.0_f64) / 2.0;
        let expected_query = 31.0 - 150.0 * alpha.log2();
        let unique = parameters.proven_security_report().unique;
        assert!(unique.fri_folding.is_none());
        assert!((unique.fri_query - expected_query).abs() < 1e-10);
    }

    /// Both regimes include the lookup term with the kernel's boundary fractions, and list
    /// decoding charges it the selected candidate's list size.
    #[test]
    fn proven_security_includes_lookup_boundary_terms_in_both_regimes() {
        // At this height the 258 additional fractions are visible at Q16 precision.
        let mut parameters = deployed_parameters(16, 255);
        parameters.pcs = PcsParams::new(3, 2, 7, 150).unwrap();
        parameters.grinding = grinding(31, 31, 31);
        let expected = parameters.conjectured_security_report().lookup.unwrap().as_f64();
        let report = parameters.proven_security_report();
        let list = report.list.unwrap();
        let list_loss = ((2 * list.m + 1) as f64).log2() + 0.5;
        for (bounds, expected) in [(report.unique, expected), (list.bounds, expected - list_loss)] {
            assert!((bounds.lookup.unwrap() - expected).abs() < 1e-12);
            assert_eq!(bounds.binding_term().0, Round::Lookup);
        }
        parameters.air.lookup.as_mut().unwrap().fractions_per_proof = 0;
        let without_boundary = parameters.proven_security_report();
        assert!(without_boundary.unique.security_bits() > report.unique.security_bits());
    }

    /// At m = 6 the query bound reaches 91.38 bits. At m = 7 the lookup bound falls to
    /// 91.23 bits and decreases thereafter. Omitting its list loss would give 95 bits.
    #[test]
    fn proven_security_charges_the_list_size_to_the_lookup_round() {
        let mut parameters = deployed_parameters(20, 0);
        parameters.pcs = PcsParams::new(3, 2, 7, 66).unwrap();
        parameters.grinding = grinding(31, 31, 0);
        let report = parameters.proven_security_report();
        assert_eq!(report.unique.lookup.unwrap() as u32, 95);
        let (decoding, round, bits) = report.binding();
        assert_eq!(decoding, Decoding::List { m: 6 });
        assert_eq!(round, Round::FriQuery);
        assert!((bits - 91.37850365028423).abs() < 1e-10);
        assert_eq!(parameters.proven_security_level(), 91);
    }

    /// The deployed preset is query-limited in both regimes. Evaluate the agreement
    /// probabilities directly at the largest admissible multiplicity for each height.
    #[test]
    fn deployed_proven_bounds_match_query_probabilities() {
        for (log_height, m) in [(6, 32), (8, 128), (20, 1000), (29, 1000)] {
            let report = deployed_parameters(log_height, 0).proven_security_report();
            let list = report.list.unwrap();
            assert_eq!(list.m, m);
            let height = (1u64 << log_height) as f64;
            let unique_agreement = (1.0 + (height + 2.0) / (8.0 * height)) / 2.0;
            let list_agreement = (1.0 + 0.5 / m as f64) / 8.0_f64.sqrt();
            for (bounds, agreement) in
                [(report.unique, unique_agreement), (list.bounds, list_agreement)]
            {
                let expected = 17.0 - 27.0 * agreement.log2();
                assert_eq!(bounds.binding_term().0, Round::FriQuery);
                assert!((bounds.security_bits() - expected).abs() < 1e-10);
            }
        }
    }

    /// A trace too short to admit a list-decoding proximity parameter still has a UDR report.
    #[test]
    fn proven_security_falls_back_to_unique_decoding() {
        let parameters = deployed_parameters(1, 0);
        let report = parameters.proven_security_report();
        assert!(report.list.is_none());
        assert_eq!(report.security_bits(), report.unique.security_bits());
        assert!(parameters.proven_security_level() > 0);
    }

    /// Power-of-two error coefficients make the root-counting bounds exact without using the
    /// estimator's logarithm implementation. The collision cap must be applied after sampling.
    #[test]
    fn eidos_root_counts_use_the_sampling_support_before_capping() {
        let mut parameters = deployed_parameters(20, 0);
        parameters.pcs = PcsParams::new(3, 2, 7, 150).unwrap();
        parameters.grinding = grinding(0, 4, 31);
        parameters.air = AirShape {
            num_composed_constraints: 1024,
            num_deep_terms: 1024,
            lookup: Some(LookupShape {
                max_message_width: 6,
                fractions_per_row: 128,
                fractions_per_proof: 0,
            }),
            ..AIR_SHAPE
        };
        let report = parameters.conjectured_security_report();
        // The lookup coefficient is (6 + 2) * 128 = 2^10, at height 2^20.
        assert_eq!(report.lookup.unwrap().as_q16(), 96 * FIXED_POINT_ONE);
        // Each batching coefficient is 2^10. DEEP batching also pays the LDE height (20 + 3).
        assert_eq!(report.composition.as_q16(), 116 * FIXED_POINT_ONE);
        assert_eq!(report.deep_composition.unwrap().as_q16(), 93 * FIXED_POINT_ONE);

        // With 31 grinding bits, the composition term would exceed the Eidos collision cap.
        parameters.grinding = GrindingSchedule::new(0, 31, 0, *parameters.grinding.pcs()).unwrap();
        let capped = parameters.conjectured_security_report();
        assert_eq!(capped.composition.as_q16(), SECURITY_CAP);

        parameters.pcs = config::pcs_params();
        let report = parameters.conjectured_security_report();
        assert_eq!(
            report.fri_query.as_q16(),
            27 * BITS_PER_QUERY + 31 * FIXED_POINT_ONE,
            "the FRI query rate must retain the ambient field size"
        );
    }

    /// The challenge field contributes twice the rounded-down base-field log. Only DEEP
    /// depends on alignment, with 268 slots for Blake3 and 359 for Keccak.
    #[test]
    fn full_field_challengers_preserve_their_security_bounds() {
        for (hash_fn, alignment, rounds) in [
            (
                HashFunction::Blake3_256,
                1,
                [6_398_948u64, 7_779_623, 6_860_179, 7_139_089, 6_974_012, 6_335_372, 8_388_606],
            ),
            (
                HashFunction::Keccak,
                17,
                [6_398_948u64, 7_779_623, 6_860_179, 7_111_449, 6_974_012, 6_335_372, 8_388_606],
            ),
        ] {
            let parameters = proof_security_parameters(
                &config::pcs_params(),
                &config::grinding(),
                20,
                0,
                alignment,
                hash_fn,
            );
            let report = parameters.conjectured_security_report();
            assert!(
                report.terms().map(|(_, bits)| bits.as_q16()).eq(rounds),
                "expected {rounds:?}, got {report:?} for {hash_fn:?}"
            );
        }
    }

    /// Checks that [`miden_air::vm::security::AIR_SHAPE`] matches the current AIRs. A stale shape
    /// can make the reported security level differ from the level implied by the relation being
    /// verified.
    #[test]
    fn air_shape_matches_symbolic() {
        assert_eq!(AIR_SHAPE, derive_air_shape(), "AIR_SHAPE in security.rs is stale");
    }

    /// `num_deep_terms` at [`miden_air::vm::security::COMMITMENT_ALIGNMENT`] (algebraic sponges)
    /// must reproduce [`miden_air::vm::security::AIR_SHAPE`]'s stored `num_deep_terms` exactly,
    /// so authenticated security parameters compute the same level for an Eidos proof
    /// as `conjectured_security_level`.
    ///
    /// The other two are the deployed non-algebraic configurations' actual alignments: Blake3's
    /// `ChainingHasher` (1, no padding) and Keccak's `SerializingStatefulSponge` over its 17-word
    /// rate (`lcm(8, 17·8)/8 = 17`).
    #[test]
    fn num_deep_terms_matches_the_pinned_alignment() {
        assert_eq!(num_deep_terms(COMMITMENT_ALIGNMENT), AIR_SHAPE.num_deep_terms);
        assert_eq!(num_deep_terms(1), 268, "unexpected Blake3 (alignment 1) DEEP term count");
        assert_eq!(num_deep_terms(8), 274, "unexpected algebraic (alignment 8) DEEP term count");
        assert_eq!(num_deep_terms(17), 359, "unexpected Keccak (alignment 17) DEEP term count");
    }

    #[test]
    fn proof_security_parameters_include_fixed_and_kernel_messages_once() {
        let parameters = deployed_parameters(22, 255);
        assert_eq!(parameters.pcs, config::pcs_params());
        assert_eq!(parameters.grinding, config::grinding());
        assert_eq!(LOOKUP_SHAPE.fractions_per_proof, 3);
        assert_eq!(parameters.air.lookup.unwrap().fractions_per_proof, 258);
    }

    /// Pins the deployed preset's computed security level and binding term at representative trace
    /// heights.
    #[test]
    fn deployed_preset_grades_by_trace_height() {
        for (log_height, expected_level, expected_binding) in [
            (18, 96, Round::FriQuery),
            (20, 95, Round::Lookup),
            (22, 93, Round::Lookup),
            (24, 91, Round::Lookup),
            (29, 86, Round::Lookup),
        ] {
            let report = deployed_parameters(log_height, 0).conjectured_security_report();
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

    /// Checks every round against values computed independently from its documented formula.
    ///
    /// Final-level and monotonicity tests do not expose an error in a term that never determines
    /// the minimum. These vectors therefore include parameters that move the query, DEEP, and
    /// FRI folding terms away from the security cap and make their individual values
    /// observable.
    #[test]
    fn security_report_matches_reference_vectors() {
        // Reference logs use high-precision arithmetic. For each subtracted logarithm,
        // add two Q16 units to the floor and cap at the next whole bit.
        // (queries, query PoW, DEEP PoW, folding PoW, log height)
        //   -> [lookup, composition, ood, deep, folding (if active), query, collision], level
        const VECTORS: &[((usize, u8, u8, u8, u8), &[u64], u32)] = &[
            (
                (27, 17, 12, 4, 6),
                &[7_185_321, 7_648_553, 7_645_437, 7_923_430, 6_335_372, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 20),
                &[6_267_878, 7_648_553, 6_729_108, 7_005_926, 6_842_942, 6_335_372, 8_257_536],
                95,
            ),
            (
                (27, 17, 12, 4, 23),
                &[6_071_270, 7_648_553, 6_532_500, 6_809_318, 6_646_334, 6_335_372, 8_257_536],
                92,
            ),
            (
                (27, 17, 12, 4, 29),
                &[5_678_054, 7_648_553, 6_139_284, 6_416_102, 6_253_118, 6_335_372, 8_257_536],
                86,
            ),
            (
                (7, 0, 0, 0, 20),
                &[6_267_878, 7_648_553, 6_729_108, 6_219_494, 6_580_798, 1_353_660, 8_257_536],
                20,
            ),
            (
                (150, 31, 31, 31, 29),
                &[5_678_054, 7_648_553, 6_139_284, 7_661_286, 8_022_590, 8_257_536, 8_257_536],
                86,
            ),
        ];

        let base = config::pcs_params();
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
            let params = proof_security_parameters(
                &pcs,
                &grinding(deep_pow_bits, folding_pow_bits, query_pow_bits),
                log_height,
                0,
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

    /// Pins the height at which lookup overtakes the deployed preset's query bound.
    #[test]
    fn lookup_round_overtakes_the_query_phase_at_height_nineteen() {
        let crossover = (6..=30)
            .find(|&log_height| {
                deployed_parameters(log_height, 0)
                    .conjectured_security_report()
                    .binding_term()
                    .0
                    == Round::Lookup
            })
            .expect("the lookup round must bind at some supported height");

        assert_eq!(crossover, 19, "unexpected lookup/query crossover");
    }

    /// A proof with the maximum kernel witness reports a lower lookup-round bound than a bare one
    /// at the same height, since `emit_chiplets_boundary` adds one lookup fraction per kernel
    /// procedure digest on top of the per-row bus terms `AIR_SHAPE` counts.
    #[test]
    fn full_kernel_witness_lowers_the_lookup_bound() {
        let lookup_bits = |procedures| {
            deployed_parameters(6, procedures)
                .conjectured_security_report()
                .lookup
                .unwrap()
                .as_q16()
        };
        let bare = lookup_bits(0);
        let full_kernel = lookup_bits(255);
        assert!(
            full_kernel < bare,
            "a full kernel witness should lower the lookup round's bound, got {full_kernel} vs \
             {bare}"
        );
    }
}
