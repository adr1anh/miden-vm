use alloc::vec;

use super::*;
use crate::grinding::{FoldingGrinding, PcsGrinding};

fn parameters() -> ProofSecurityParameters {
    ProofSecurityParameters {
        pcs: PcsParams::new(3, 2, 7, 150).unwrap(),
        grinding: grinding(FoldingGrinding::uniform(20)),
        log_max_height: 29,
        hash_fn: HashFunction::Eidos,
        air: AirShape {
            num_composed_constraints: 1024,
            max_constraint_degree: 9,
            num_quotient_chunks: 8,
            num_deep_terms: 1024,
            lookup: Some(LookupShape {
                max_message_width: 6,
                fractions_per_row: 128,
                fractions_per_proof: 0,
            }),
        },
    }
}

fn grinding(folds: FoldingGrinding) -> GrindingSchedule {
    GrindingSchedule::new(31, 31, 31, PcsGrinding::new(31, folds, 31).unwrap()).unwrap()
}

#[test]
fn folding_degree_bound_matches_the_pcs() {
    use crate::{domain::LiftedDomain, pcs::PcsParamsError};

    let pcs = PcsParams::new(3, 3, 1, 20).unwrap();
    let mut parameters = parameters();
    parameters.pcs = pcs;
    parameters.grinding = GrindingSchedule::NONE;

    // At height 256, full folds reduce the coefficient bound to 32 and then 4.
    // Neither fits the two-coefficient cap, and another arity-eight fold exceeds the bound.
    for (log_height, final_coefficients) in [(7, Some(2)), (8, None), (9, Some(1))] {
        let domain = LiftedDomain::<Felt>::try_canonical(log_height, pcs.log_blowup()).unwrap();
        let validation = pcs.validate_domain(&domain, &PcsGrinding::NONE);
        parameters.log_max_height = log_height;
        let conjectured = parameters.conjectured_security_level();
        let proven = parameters.proven_security_level();
        if let Some(expected) = final_coefficients {
            validation.unwrap();
            assert_eq!(pcs.fri.final_poly_len(&domain), expected);
            assert!(conjectured > 0 && proven > 0);
        } else {
            assert!(matches!(validation, Err(PcsParamsError::FoldingExceedsDegree { .. })));
            assert_eq!(conjectured, 0);
            assert_eq!(proven, 0);
        }
    }
}

#[test]
fn reports_grade_only_active_folds() {
    let mut parameters = parameters();
    let uniform = parameters.conjectured_security_report();
    let proven_uniform = parameters.proven_security_report();
    let mut extended = vec![20; 11];
    extended.extend([0, 31]);
    parameters.grinding = grinding(FoldingGrinding::per_round(&extended).unwrap());
    assert_eq!(parameters.conjectured_security_report(), uniform);
    assert_eq!(parameters.proven_security_report(), proven_uniform);
    let mut schedule = vec![20; 11];
    schedule[1] = 0;
    parameters.grinding = grinding(FoldingGrinding::per_round(&schedule).unwrap());
    let mixed = parameters.proven_security_level();
    parameters.grinding = grinding(FoldingGrinding::uniform(0));
    assert!(parameters.proven_security_level() < mixed);
    assert!(f64::from(mixed) < proven_uniform.security_bits());

    parameters.grinding = grinding(FoldingGrinding::per_round(&[20; 10]).unwrap());
    assert_eq!(parameters.conjectured_security_level(), 0);
    assert_eq!(parameters.proven_security_level(), 0);
    parameters.pcs = PcsParams::new(3, 2, 29, 150).unwrap();
    parameters.grinding = grinding(FoldingGrinding::per_round(&[]).unwrap());
    assert_eq!(parameters.conjectured_security_report().fri_folding, None);
    let proven = parameters.proven_security_report();
    assert_eq!(proven.unique.fri_folding, None);
    assert_eq!(proven.list.unwrap().bounds.fri_folding, None);
    assert!(proven.security_bits() > 0.0);
}

#[test]
fn weakest_fold_uses_its_parent_domain() {
    let mut params = parameters();
    params.hash_fn = HashFunction::Blake3_256;
    params.log_max_height = 10;

    // Each entry is a parent trace log height before a fold. With arity 4 or 8, the last
    // fold leaves fewer coefficients than the remainder cap. Give one fold zero bits and all
    // others 31.
    for (log_arity, parents) in
        [(1, &[10, 9, 8, 7, 6, 5, 4][..]), (2, &[10, 8, 6, 4]), (3, &[10, 7, 4])]
    {
        params.pcs = PcsParams::new(3, log_arity, 3, 150).unwrap();
        for (round, &log_height) in parents.iter().enumerate() {
            let mut schedule = vec![31; parents.len()];
            schedule[round] = 0;
            params.grinding = grinding(FoldingGrinding::per_round(&schedule).unwrap());
            let fold = params.conjectured_security_report().fri_folding.unwrap();
            let degree = 2 * ((1u64 << log_arity) - 1) * (1u64 << (log_height + 3));
            let expected = CHALLENGE_FIELD_BITS as f64 / fixed::ONE as f64 - (degree as f64).log2();
            assert!((0.0..=2.0 / fixed::ONE as f64).contains(&(expected - fold.as_f64())));

            let proven = params.proven_security_report();
            let arity = (1u64 << log_arity) as f64;
            let height = (1u64 << log_height) as f64;
            let domain = 8.0 * height;
            let unique = 127.0 - ((arity - 1.0) * (domain + 1.0)).log2();
            assert!((proven.unique.fri_folding.unwrap() - unique).abs() < 1e-12);
            let list = proven.list.unwrap();
            let rho_minus = (height - 1.0) / domain;
            let count = 8.0 * domain * (list.m as f64 + 0.5).powi(3) / (3.0 * rho_minus);
            let expected = 127.0 - ((arity - 1.0) * count).log2();
            assert!((list.bounds.fri_folding.unwrap() - expected).abs() < 1e-12);
        }
    }
}

#[test]
fn outer_grinding_is_credited_to_its_own_term() {
    let mut parameters = parameters();
    let pcs = *parameters.grinding.pcs();
    parameters.grinding = GrindingSchedule::from_pcs(pcs);
    let baseline = parameters.conjectured_security_report();
    let proven = parameters.proven_security_report();
    for (label, bits) in [
        (Round::Lookup, [3, 0, 0]),
        (Round::Composition, [0, 3, 0]),
        (Round::OutOfDomain, [0, 0, 3]),
    ] {
        let mut changed = parameters;
        changed.grinding = GrindingSchedule::new(bits[0], bits[1], bits[2], pcs).unwrap();
        let report = changed.conjectured_security_report();
        for ((round, before), (other, after)) in baseline.terms().zip(report.terms()) {
            assert_eq!(round, other);
            let credit = if round == label { 3 * fixed::ONE } else { 0 };
            assert_eq!(after.as_q16(), (before.as_q16() + credit).min(baseline.collision.as_q16()));
        }
        let changed = changed.proven_security_report();
        for ((round, before), (other, after)) in proven.unique.terms().zip(changed.unique.terms()) {
            assert_eq!(round, other);
            let credit = if round == label { 3.0 } else { 0.0 };
            assert_eq!(after, before + credit);
        }
    }
}

/// A relation without a lookup argument has no lookup challenge, so no regime charges one.
#[test]
fn lookup_free_shapes_charge_no_lookup_round() {
    let mut parameters = parameters();
    parameters.air.lookup = None;
    let conjectured = parameters.conjectured_security_report();
    assert_eq!(conjectured.lookup, None);
    let proven = parameters.proven_security_report();
    assert_eq!(proven.unique.lookup, None);
    assert_eq!(proven.list.unwrap().bounds.lookup, None);
}

#[test]
fn unsupported_domains_report_zero_security() {
    let mut parameters = parameters();
    parameters.log_max_height = 29;
    assert!(parameters.proven_security_level() > 0);
    for log_max_height in [0, 30, 32, 61, u8::MAX] {
        parameters.log_max_height = log_max_height;
        assert_eq!(parameters.conjectured_security_level(), 0, "log height {log_max_height}");
        assert_eq!(parameters.proven_security_level(), 0, "log height {log_max_height}");
    }
    assert!(PcsParams::new(0, 2, 7, 150).is_err());
}

#[test]
fn lookup_combines_all_denominators_before_rounding() {
    let mut params = parameters();
    params.grinding = GrindingSchedule::NONE;
    for (row, boundary, width) in
        [(0, 16, 6), (1, 0, 6), (73, 258, 18), (u32::MAX, u32::MAX, u32::MAX)]
    {
        params.air.lookup = Some(LookupShape {
            fractions_per_row: row,
            fractions_per_proof: boundary,
            max_message_width: width,
        });
        let factors = f64::from(row) * (1u64 << params.log_max_height) as f64 + f64::from(boundary);
        let exact = 126.0 - ((f64::from(width) + 2.0) * factors).log2();
        let actual = params.conjectured_security_report().lookup.unwrap().as_f64();
        assert!((0.0..=2.0 / fixed::ONE as f64).contains(&(exact - actual)));
    }
}

#[test]
fn malformed_shapes_cannot_earn_security_from_grinding() {
    let air = parameters().air;
    for air in [
        AirShape { num_composed_constraints: 0, ..air },
        AirShape { num_quotient_chunks: 3, ..air },
        AirShape { num_deep_terms: 0, ..air },
        AirShape {
            lookup: Some(LookupShape {
                fractions_per_row: 0,
                fractions_per_proof: 0,
                max_message_width: 1,
            }),
            ..air
        },
    ] {
        let params = ProofSecurityParameters { air, ..parameters() };
        assert_eq!(params.conjectured_security_level(), 0);
        assert_eq!(params.proven_security_level(), 0);
    }
}

/// Composition grinding raises the ALI term, so the strongest list-decoding multiplicity can
/// move. Selecting the multiplicity before crediting the grind would keep the old winner.
#[test]
fn composition_grinding_can_change_the_winning_multiplicity() {
    let ldr = |composition: u8| {
        let pcs = PcsGrinding::new(31, FoldingGrinding::uniform(31), 0).unwrap();
        let mut parameters = parameters();
        parameters.pcs = PcsParams::new(3, 2, 7, 60).unwrap();
        parameters.grinding = GrindingSchedule::new(0, composition, 31, pcs).unwrap();
        parameters.log_max_height = 20;
        parameters.air.num_composed_constraints = u32::MAX;
        parameters.air.num_deep_terms = 1;
        parameters.air.lookup = None;
        parameters.proven_security_report().list.unwrap()
    };
    let mut without = ldr(0);
    let with = ldr(31);
    assert!(with.m > without.m);
    // Crediting the grind at the old winner yields less than the new winner.
    without.bounds.composition += 31.0;
    assert!(with.bounds.security_bits() > without.bounds.security_bits() + 1.0);
}
