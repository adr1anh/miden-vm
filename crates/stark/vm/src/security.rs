//! Security reports for authenticated VM proofs.
use miden_air::vm::security::{AIR_SHAPE, LOOKUP_SHAPE, RAW_WIDTHS};
use miden_core::proof::HashFunction;
pub use miden_stark::{
    grinding::GrindingSchedule,
    pcs::PcsParams,
    security::{
        AirShape, LookupShape, ProofSecurityParameters, ProvenSecurityReport, SecurityReport,
        SecurityTerm,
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
            BITS_PER_QUERY, COMMITMENT_ALIGNMENT, COMPOSITION_TERM, DEEP_BASE,
            FIXED_POINT_FRACTIONAL_BITS, FIXED_POINT_ONE, FOLDING_BASE, LOOKUP_BASE,
            LOOKUP_POW_BITS, OOD_BASE, SECURITY_CAP,
        },
    };
    use miden_air_definitions::compiler::vm::derive_air_shape;
    use miden_stark::{
        grinding::{FoldingGrinding, PcsGrinding},
        security::{CHALLENGE_FIELD_BITS, NUM_OOD_POINTS},
    };
    use p3_security::{
        ErrorBits,
        budget::{
            self,
            report::{LOOKUP_LABEL, QUERY_LABEL},
        },
        fixed,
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
        let ldr = report.ldr.as_ref().unwrap();
        assert!(ldr.security_bits() > report.udr.security_bits());
        assert_eq!(report.security_bits(), ldr.security_bits());
        assert_eq!(parameters.proven_security_level(), 57);
        assert!(parameters.proven_security_level() < parameters.conjectured_security_level());

        // With many queries and no DEEP grinding, the LDR batching loss makes UDR stronger.
        parameters.log_max_height = 29;
        parameters.pcs = PcsParams::new(3, 2, 7, 150).unwrap();
        parameters.grinding = grinding(0, 0, 31);
        let report = parameters.proven_security_report();
        assert!(report.udr.security_bits() > report.ldr.as_ref().unwrap().security_bits());
        assert_eq!(report.security_bits(), report.udr.security_bits());
        assert_eq!(report.udr.binding().label, "batch-combination");
        assert_eq!(parameters.proven_security_level(), report.security_bits() as u32);
    }

    /// OOD rejection must fit within the whole-bit sampling support given to Plonky3, and the
    /// commitment collision bound must still cap the complete report independently.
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
            let bits = |label| {
                report.udr.terms().iter().find(|term| term.label == label).unwrap().bits.bits()
            };
            assert_eq!(bits("air-composition"), expected_bits);
            assert_eq!(bits("commitment-collision"), f64::from(hash_fn.collision_resistance()));
        }
    }

    /// A single fold must be charged even when the height-to-final-degree gap is smaller than
    /// the configured log arity. At the final degree itself there is no folding challenge.
    #[test]
    fn proven_security_counts_partial_and_absent_folding_rounds() {
        let mut parameters = deployed_parameters(8, 0);
        parameters.pcs = PcsParams::new(3, 2, 7, 150).unwrap();
        parameters.grinding = grinding(12, 0, 31);
        let ldt_bits = |report: &ProvenSecurityReport| {
            report
                .udr
                .terms()
                .iter()
                .find(|term| term.label == "low-degree-test")
                .unwrap()
                .bits
                .bits()
        };
        let expected_folding = 125.0 - (3.0 * (2048.0 + 1.0_f64)).log2();
        assert!((ldt_bits(&parameters.proven_security_report()) - expected_folding).abs() < 1e-10);

        parameters.pcs = PcsParams::new(3, 2, 8, 150).unwrap();
        let alpha = (1.0 + (256.0 + 2.0) / 2048.0_f64) / 2.0;
        let expected_query = 31.0 - 150.0 * alpha.log2();
        assert!((ldt_bits(&parameters.proven_security_report()) - expected_query).abs() < 1e-10);
    }

    /// Both regimes include the lookup term with the kernel's boundary fractions, and list
    /// decoding charges it the selected candidate's list size.
    #[test]
    fn proven_security_includes_lookup_boundary_terms_in_both_regimes() {
        use p3_security::{Regime, proximity::list_size_ldr_m};

        let mut parameters = deployed_parameters(20, 255);
        parameters.pcs = PcsParams::new(3, 2, 7, 150).unwrap();
        parameters.grinding = grinding(31, 31, 31);
        let expected = parameters
            .conjectured_security_report()
            .terms()
            .iter()
            .find(|term| term.label == LOOKUP_LABEL)
            .unwrap()
            .bits as f64
            / fixed::ONE as f64;
        let report = parameters.proven_security_report();
        let ldr = report.ldr.as_ref().unwrap();
        let Regime::ListDecoding { m } = ldr.regime else {
            panic!("the LDR report must name its proximity parameter");
        };
        let list_loss = (list_size_ldr_m(3, m)).log2();
        for (regime, expected) in [(&report.udr, expected), (ldr, expected - list_loss)] {
            let lookup = regime.terms().iter().find(|term| term.label == LOOKUP_LABEL).unwrap();
            assert!((lookup.bits.bits() - expected).abs() < 1e-12);
            assert_eq!(regime.binding().label, LOOKUP_LABEL);
        }
        parameters.air.lookup.as_mut().unwrap().fractions_per_proof = 0;
        let without_boundary = parameters.proven_security_report();
        assert!(without_boundary.udr.security_bits() > report.udr.security_bits());
    }

    /// Where the lookup round binds in list decoding, charging its list size moves the proximity
    /// parameter and lowers the level that Plonky3's unscaled composition reports.
    #[test]
    fn proven_security_charges_the_list_size_to_the_lookup_round() {
        let mut parameters = deployed_parameters(20, 0);
        parameters.pcs = PcsParams::new(3, 2, 7, 66).unwrap();
        parameters.grinding = grinding(31, 31, 0);
        let (unscaled, _) = plonky3_proven_report(&parameters);
        let report = parameters.proven_security_report();
        assert_eq!(unscaled.security_bits() as u32, 95);
        assert_eq!(unscaled.ldr.as_ref().unwrap().binding().label, LOOKUP_LABEL);
        assert_eq!(parameters.proven_security_level(), 91);
        assert!(report.security_bits() < unscaled.security_bits());
    }

    /// Where the lookup round cannot bind, the per-candidate composition must reproduce
    /// Plonky3's own report: the same regimes, proximity parameter, and every other term.
    #[test]
    fn proven_security_matches_plonky3_where_the_lookup_round_does_not_bind() {
        for log_max_height in [6, 8, 20, 29] {
            let parameters = deployed_parameters(log_max_height, 0);
            let (expected, lookup_bits) = plonky3_proven_report(&parameters);
            let report = parameters.proven_security_report();
            assert_eq!(report.security_bits(), expected.security_bits());
            let regimes = [(&report.udr, &expected.udr)]
                .into_iter()
                .chain(report.ldr.as_ref().zip(expected.ldr.as_ref()));
            assert_eq!(report.ldr.is_some(), expected.ldr.is_some());
            for (actual, expected) in regimes {
                assert_eq!(actual.regime, expected.regime);
                assert_ne!(actual.binding().label, LOOKUP_LABEL);
                for (actual, expected) in actual.terms().iter().zip(expected.terms()) {
                    assert_eq!(actual.label, expected.label);
                    if actual.label == LOOKUP_LABEL {
                        assert!(actual.bits.bits() <= lookup_bits);
                    } else {
                        assert_eq!(actual.bits, expected.bits);
                    }
                }
            }
        }
    }

    /// Plonky3's composition with the lookup term applied unchanged in both regimes, and that
    /// term's bits.
    fn plonky3_proven_report(
        parameters: &ProofSecurityParameters,
    ) -> (p3_security::SecurityReport, f64) {
        use p3_security::{GrindingSites, StarkAirParams, fri::FriRegime};

        let pcs = parameters.pcs;
        let grinding = parameters.grinding.pcs();
        let log_height = usize::from(parameters.log_max_height);
        let log_arity = usize::from(pcs.log_folding_arity());
        let num_rounds = log_height
            .saturating_sub(usize::from(pcs.log_final_degree()))
            .div_ceil(log_arity);
        let fri = FriRegime {
            log_blowup: usize::from(pcs.log_blowup()),
            num_queries: pcs.num_queries(),
            log_final_poly_len: (log_height + usize::from(pcs.log_blowup()))
                .saturating_sub(num_rounds * log_arity),
            max_log_arity: if num_rounds == 0 { 0 } else { log_arity },
            commit_pow_bits: grinding.folding().uniform_bits().expect("uniform FRI grinding"),
            query_pow_bits: grinding.query(),
        };
        let air = StarkAirParams {
            num_constraints: parameters.air.num_composed_constraints as usize,
            max_constraint_degree: parameters.air.max_constraint_degree as usize,
            num_quotient_chunks: parameters.air.num_quotient_chunks as usize,
            max_combo: NUM_OOD_POINTS as usize,
        };
        let shape = p3_security::InstanceShape {
            log_trace_length: log_height,
            modulus_bits: 125,
            collision_resistance: parameters.hash_fn.collision_resistance() as usize,
            num_batched_functions: parameters.air.num_deep_terms as usize,
        };
        let lookup_bits = parameters
            .conjectured_security_report()
            .terms()
            .iter()
            .find(|term| term.label == LOOKUP_LABEL)
            .unwrap()
            .bits as f64
            / fixed::ONE as f64;
        let lookup =
            [p3_security::SecurityTerm::new(LOOKUP_LABEL, ErrorBits::from_log2(lookup_bits))];
        let grinding = GrindingSites {
            out_of_domain: parameters.grinding.ood(),
            batch_combination: grinding.deep(),
            ..GrindingSites::NONE
        };
        let report =
            p3_security::stark::proven_security_report(&fri, &air, &shape, &lookup, &grinding);
        (report, lookup_bits)
    }

    /// A trace too short to admit a list-decoding proximity parameter still has a UDR report.
    #[test]
    fn proven_security_falls_back_to_unique_decoding() {
        let parameters = deployed_parameters(1, 0);
        let report = parameters.proven_security_report();
        assert!(report.ldr.is_none());
        assert_eq!(report.security_bits(), report.udr.security_bits());
        assert!(parameters.proven_security_level() > 0);
    }

    /// Power-of-two error coefficients make the root-counting bounds exact without using the
    /// estimator's logarithm implementation. The collision cap must be applied after sampling.
    #[test]
    fn eidos_root_counts_use_the_sampling_support_before_capping() {
        use p3_security::budget::report::{COMPOSITION_LABEL, DEEP_COMPOSITION_LABEL};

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
        for (label, bits) in [
            // The lookup coefficient is (6 + 2) * 128 = 2^10, at height 2^20:
            // error <= 2^30 / 2^126 = 2^-96.
            (LOOKUP_LABEL, 96u32),
            // Each batching coefficient is 2^10, so error <= 2^10 / 2^126 = 2^-116.
            (COMPOSITION_LABEL, 116),
            // DEEP batching also pays the LDE height (20 + 3).
            (DEEP_COMPOSITION_LABEL, 93),
        ] {
            assert_eq!(
                report.terms().iter().find(|term| term.label == label).unwrap().bits,
                u64::from(bits) * 65_536,
                "wrong sampling denominator for {label}"
            );
        }

        // With 31 grinding bits, the composition term would exceed the Eidos collision cap.
        parameters.grinding = GrindingSchedule::new(0, 31, 0, *parameters.grinding.pcs()).unwrap();
        let capped = parameters.conjectured_security_report();
        assert_eq!(
            capped.terms().iter().find(|term| term.label == COMPOSITION_LABEL).unwrap().bits,
            126 * 65_536
        );

        parameters.pcs = config::pcs_params();
        let report = parameters.conjectured_security_report();
        assert_eq!(
            report.terms().iter().find(|term| term.label == QUERY_LABEL).unwrap().bits,
            27 * fixed::bits_per_query(3, CHALLENGE_FIELD_BITS) + fixed::from_bits(31),
            "the FRI query rate must retain the ambient field size"
        );
    }

    #[test]
    fn full_field_challengers_preserve_their_security_bounds() {
        let protocol = budget::ProtocolParams {
            log_blowup: 3,
            log_folding_arity: 2,
            num_queries: 27,
            query_pow_bits: 17,
            lookup_pow_bits: 0,
            ood_pow_bits: 0,
            deep_pow_bits: 12,
            folding_pow_bits: 4,
        };
        for (hash_fn, alignment) in [(HashFunction::Blake3_256, 1), (HashFunction::Keccak, 17)] {
            let mut parameters = proof_security_parameters(
                &config::pcs_params(),
                &config::grinding(),
                20,
                0,
                alignment,
                hash_fn,
            );
            // Plonky3's reference budget only charges per-row lookup terms.
            parameters.air.lookup.as_mut().unwrap().fractions_per_proof = 0;
            let instance = budget::InstanceShape {
                log_max_height: 20,
                field_bits: CHALLENGE_FIELD_BITS,
                collision_resistance: hash_fn.collision_resistance(),
            };
            let air = budget::AirShape {
                num_composed_constraints: AIR_SHAPE.num_composed_constraints,
                max_constraint_degree: AIR_SHAPE.max_constraint_degree,
                num_quotient_chunks: AIR_SHAPE.num_quotient_chunks,
                max_combo: NUM_OOD_POINTS,
                num_deep_terms: Some(num_deep_terms(alignment)),
                lookup: Some(budget::LookupShape {
                    max_message_width: LOOKUP_SHAPE.max_message_width,
                    fractions_per_row: LOOKUP_SHAPE.fractions_per_row,
                }),
            };
            assert_eq!(
                parameters.conjectured_security_report(),
                budget::security_report(&protocol, &instance, &air),
                "full-field sampling changed for {hash_fn:?}"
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
            (18, 96, QUERY_LABEL),
            (20, 95, LOOKUP_LABEL),
            (22, 93, LOOKUP_LABEL),
            (24, 91, LOOKUP_LABEL),
            (29, 86, LOOKUP_LABEL),
        ] {
            let report = deployed_parameters(log_height, 0).conjectured_security_report();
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

    /// Every derived Rust security constant, checked against a fixed numeric snapshot.
    ///
    /// This test does not read the MASM source; it checks that the Rust-side values below have not
    /// silently drifted from the pinned snapshot.
    #[test]
    fn derived_security_constants_match_snapshot() {
        const FP_SHIFT: u32 = 16;
        const FP_ONE: u64 = 65_536;
        const BITS_PER_QUERY_FP: u64 = 193_381;
        const SECURITY_CAP_FP: u64 = 8_257_536;
        const LOOKUP_BASE_FP: u64 = 7_578_599;
        const COMPOSITION_TERM_FP: u64 = 7_648_554;
        const OOD_BASE_FP: u64 = 8_030_818;
        const DEEP_BASE_FP: u64 = 7_726_823;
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

    /// Checks every round against values computed independently from its documented formula.
    ///
    /// Final-level and monotonicity tests do not expose an error in a term that never determines
    /// the minimum. These vectors therefore include parameters that move the query, DEEP, and
    /// FRI folding terms away from the security cap and make their individual values
    /// observable.
    #[test]
    fn security_report_matches_reference_vectors() {
        // (queries, query PoW, DEEP PoW, folding PoW, log height)
        //   -> [lookup, composition, ood, deep, folding, query, collision], level
        const VECTORS: &[((usize, u8, u8, u8, u8), [u64; 7], u32)] = &[
            (
                (27, 17, 12, 4, 6),
                [7_185_322, 7_648_554, 7_645_438, 7_923_431, 8_257_536, 6_335_399, 8_257_536],
                96,
            ),
            (
                (27, 17, 12, 4, 20),
                [6_267_878, 7_648_554, 6_729_109, 7_005_927, 6_842_943, 6_335_399, 8_257_536],
                95,
            ),
            (
                (27, 17, 12, 4, 23),
                [6_071_270, 7_648_554, 6_532_501, 6_809_319, 6_646_335, 6_335_399, 8_257_536],
                92,
            ),
            (
                (27, 17, 12, 4, 29),
                [5_678_054, 7_648_554, 6_139_285, 6_416_103, 6_253_119, 6_335_399, 8_257_536],
                86,
            ),
            (
                (7, 0, 0, 0, 20),
                [6_267_878, 7_648_554, 6_729_109, 6_219_495, 6_580_799, 1_353_667, 8_257_536],
                20,
            ),
            (
                (150, 31, 31, 31, 29),
                [5_678_054, 7_648_554, 6_139_285, 7_661_287, 8_022_591, 8_257_536, 8_257_536],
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

    /// Pins the height at which lookup overtakes the deployed preset's query bound.
    #[test]
    fn lookup_round_overtakes_the_query_phase_at_height_nineteen() {
        let crossover = (6..=30)
            .find(|&log_height| {
                deployed_parameters(log_height, 0)
                    .conjectured_security_report()
                    .binding_term()
                    .label
                    == LOOKUP_LABEL
            })
            .expect("the lookup round must bind at some supported height");

        assert_eq!(crossover, 19, "unexpected lookup/query crossover");
    }

    /// A proof with the maximum kernel witness reports a lower lookup-round bound than a bare one
    /// at the same height, since `emit_chiplets_boundary` adds one lookup fraction per kernel
    /// procedure digest on top of the per-row bus terms `AIR_SHAPE` counts.
    #[test]
    fn lookup_boundary_correction_lowers_the_lookup_term_with_a_full_kernel_witness() {
        let lookup_bits = |report: SecurityReport| {
            report.terms().iter().find(|term| term.label == LOOKUP_LABEL).unwrap().bits
        };

        let bare = lookup_bits(deployed_parameters(6, 0).conjectured_security_report());
        let full_kernel = lookup_bits(deployed_parameters(6, 255).conjectured_security_report());
        assert!(
            full_kernel < bare,
            "a full kernel witness should lower the lookup round's bound, got {full_kernel} vs \
             {bare}"
        );
    }
}
