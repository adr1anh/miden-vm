//! Native checks for the mathematics used by the common recursive security estimator.

use miden_air::vm::{config, security as metadata};
use miden_core::proof::HashFunction;
use miden_stark::security::{AirShape, LookupShape, ProofSecurityParameters};
use miden_vm_stark::security;

use super::security::recursive_params;

/// Compare both MASM lookup formulas with the native Q16 result at the rounding transitions.
/// The exact error numerator fits in u64, even when the MASM calculation needs to rescale it.
#[test]
fn lookup_rounding_at_coefficient_and_height_boundaries() {
    let (pcs, grinding) = recursive_params(150, 31, 31, 0);
    let check = |h: u8, width: u32, rows: u32, boundary: u32| {
        let parameters = ProofSecurityParameters {
            pcs,
            grinding,
            hash_fn: HashFunction::Eidos,
            log_max_height: h,
            air: AirShape {
                lookup: Some(LookupShape {
                    fractions_per_row: rows,
                    fractions_per_proof: boundary,
                    max_message_width: width - 2,
                }),
                ..metadata::AIR_SHAPE
            },
        };
        let native = parameters.conjectured_security_report().lookup.unwrap();
        let height = 1u64 << h;
        let size = u64::from(width) * (u64::from(rows) * height + u64::from(boundary));
        let expected = 126 - size.next_power_of_two().ilog2();
        let r = width * rows + (width * boundary).div_ceil(1 << h);
        let conjectured = 126 - u32::from(h) - r.next_power_of_two().ilog2();
        assert_eq!(conjectured, expected, "size={size}");
        assert_eq!(native.whole_bits(), expected, "size={size}");

        // The proven estimator needs the fractional part before charging the list size.
        // Its upper chord and two guard units must cover the native logarithm.
        let (x, shift) = if r > 65_536 { (r.div_ceil(128), 7) } else { (r, 0) };
        let k = x.ilog2();
        let upper = u64::from(k - 1 + u32::from(h) + shift) * metadata::FIXED_POINT_ONE
            + u64::from(x << (16 - k))
            + 5641
            + 2;
        let proven = 126 * metadata::FIXED_POINT_ONE - upper;
        assert!(proven <= native.as_q16(), "size={size}, R={r}");
        assert!(native.as_q16() - proven < metadata::FIXED_POINT_ONE / 10, "size={size}, R={r}");
    };

    for coefficient in 257..=65_536 {
        check(6, coefficient, 1, 0);
        check(6, coefficient, 1, 4096);
    }
    for h in 6..=29 {
        for power in 9..=16 {
            let rows = (1 << (power - 2)) - 1;
            // W = 4 gives an exact power of two when B = H. At larger heights B cannot
            // reach H, so use the next row count to straddle the power with B = 0 and 1.
            if h <= 12 {
                let height = 1u32 << h;
                for boundary in [height - 1, height, height + 1] {
                    if boundary > 4096 {
                        continue;
                    }
                    check(h, 4, rows, boundary);
                }
            }
            check(h, 4, rows + 1, 0);
            check(h, 4, rows + 1, 1);
        }
        check(h, 65_536, 1, 4096);
    }
}

/// Checks that the four terms omitted by the MASM estimator remain above the lookup term.
///
/// The minimum lookup coefficient and zero boundary fractions make the lookup term as large as
/// the accepted bounds permit. The maximum constraint count and degree make the omitted terms as
/// small as the bounds permit. Moving any of these values away from this corner increases the
/// margin. Every accepted height is checked because the
/// out-of-domain, lookup, and FRI folding terms all depend on height.
#[test]
fn omitted_rounds_are_dominated_at_envelope_extremes() {
    let air_shape = AirShape {
        num_composed_constraints: 8192,
        max_constraint_degree: 9,
        num_quotient_chunks: 8,
        num_deep_terms: 8192,
        lookup: Some(LookupShape {
            fractions_per_row: 1,
            fractions_per_proof: 0,
            max_message_width: 255,
        }),
    };

    for log_max_height in 6..=29 {
        for (num_queries, query_pow_bits) in [(7, 0), (150, 31)] {
            let (pcs, grinding) = recursive_params(num_queries, query_pow_bits, 0, 0);
            let report = ProofSecurityParameters {
                pcs,
                grinding,
                hash_fn: HashFunction::Eidos,
                log_max_height,
                air: air_shape,
            }
            .conjectured_security_report();
            let lookup = report.lookup.unwrap();
            assert!(report.composition > lookup);
            assert!(report.out_of_domain > lookup);
            assert!(report.collision > lookup);
            assert_eq!(report.fri_folding.is_some(), log_max_height > 7);
            if let Some(folding) = report.fri_folding {
                assert!(folding > lookup);
            }
            let minimum = lookup.min(report.fri_query).min(report.deep_composition.unwrap());
            assert_eq!(
                report.security_level(),
                minimum.whole_bits(),
                "a dominated round binds at height {log_max_height}, queries {num_queries}, \
                 query grinding {query_pow_bits}"
            );
        }
    }
}

/// The MASM DEEP calculation needs only an integer logarithm.
#[test]
fn deep_whole_bit_formula_matches_native_fixed_point_rounding() {
    for height in [6, 29] {
        for pow_bits in [0, 31] {
            let (pcs, grinding) = recursive_params(150, 31, pow_bits, 0);
            let mut parameters = ProofSecurityParameters {
                pcs,
                grinding,
                hash_fn: HashFunction::Eidos,
                log_max_height: height,
                air: metadata::AIR_SHAPE,
            };
            for n in 1u32..=8192 {
                parameters.air.num_deep_terms = n;
                let native = parameters.conjectured_security_report().deep_composition.unwrap();
                let q = n.next_power_of_two().ilog2();
                let masm = (123 - q - u32::from(height) + u32::from(pow_bits)).min(126);
                assert_eq!(
                    masm,
                    native.whole_bits(),
                    "n={n}, height={height}, pow_bits={pow_bits}"
                );
            }
        }
    }
}

/// Checks that every supported DEEP and FRI folding grinding value can only raise its native
/// round, up to the common security cap.
#[test]
fn deep_and_fri_grinding_only_raise_their_rounds() {
    let report = |deep, folding| {
        let (pcs, grinding) = recursive_params(
            config::pcs_params().num_queries(),
            config::grinding().pcs().query() as u8,
            deep,
            folding,
        );
        security::proof_security_parameters(
            &pcs,
            &grinding,
            29,
            255,
            metadata::COMMITMENT_ALIGNMENT,
            HashFunction::Eidos,
        )
        .conjectured_security_report()
    };
    let zero = report(0, 0);
    let zero_deep = zero.deep_composition.unwrap().as_q16();
    let zero_folding = zero.fri_folding.unwrap().as_q16();

    for pow_bits in 0..=31 {
        let credit = u64::from(pow_bits) * metadata::FIXED_POINT_ONE;
        let deep = report(pow_bits, 0);
        assert_eq!(
            deep.deep_composition.unwrap().as_q16(),
            (zero_deep + credit).min(metadata::SECURITY_CAP),
            "DEEP grinding was not credited at {pow_bits} bits"
        );

        let folding = report(0, pow_bits);
        assert_eq!(
            folding.fri_folding.unwrap().as_q16(),
            (zero_folding + credit).min(metadata::SECURITY_CAP),
            "FRI folding grinding was not credited at {pow_bits} bits"
        );
    }
}
