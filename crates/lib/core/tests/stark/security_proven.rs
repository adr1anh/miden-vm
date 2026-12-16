//! The recursive estimator must retain the complete proven decoding bounds.

use miden_air::vm::{config, security::COMMITMENT_ALIGNMENT};
use miden_core::proof::HashFunction;
use miden_stark::security::{LookupShape, ProofSecurityParameters};
use miden_vm_stark::security;

use super::security::recursive_params;

fn vm_parameters(height: u8) -> ProofSecurityParameters {
    security::proof_security_parameters(
        &config::pcs_params(),
        &config::grinding(),
        height,
        0,
        COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    )
}

fn descriptor(parameters: &ProofSecurityParameters) -> [u64; 12] {
    let grinding = parameters.grinding.pcs();
    let air = &parameters.air;
    let lookup = air.lookup.unwrap();
    [
        parameters.grinding.auxiliary() as u64,
        air.num_composed_constraints.into(),
        air.max_constraint_degree.into(),
        air.num_deep_terms.into(),
        lookup.max_message_width.into(),
        lookup.fractions_per_proof.into(),
        lookup.fractions_per_row.into(),
        parameters.log_max_height.into(),
        parameters.pcs.num_queries() as u64,
        grinding.query() as u64,
        grinding.deep() as u64,
        grinding.folding().uniform_bits().unwrap() as u64,
    ]
}

fn run_estimator(parameters: &ProofSecurityParameters) -> u64 {
    let source = "
        use miden::core::stark::security
        begin
            exec.security::compute_proven_security_level
        end
    ";
    let (output, _) = build_test!(source, &descriptor(parameters))
        .execute_for_output()
        .expect("proven estimator execution failed");
    output.stack.get_num_elements(1)[0].as_canonical_u64()
}

/// The deployed preset is list-decoding limited. Reusing the conjectured estimator or selecting
/// only unique decoding would respectively overstate or lose this 57-bit bound.
#[test]
fn deployed_preset_selects_the_complete_list_decoding_bound() {
    let parameters = vm_parameters(20);
    assert_eq!(parameters.proven_security_level(), 57);
    assert_eq!(run_estimator(&parameters), 57);
}

fn pvm_parameters(height: u8) -> ProofSecurityParameters {
    miden_precompiles_stark::setup::security::proof_security_parameters(
        &miden_air::precompiles::policy::precompile_pcs_params(),
        &miden_air::precompiles::policy::precompile_grinding(),
        height,
        COMMITMENT_ALIGNMENT,
        HashFunction::Eidos,
    )
}

/// Batch calls into one execution so the matrix checks arithmetic and search boundaries without
/// recompiling a separate VM program at every cell.
fn run_estimators(inputs: impl Iterator<Item = [u64; 12]>) -> Vec<u64> {
    let descriptors: Vec<_> = inputs.collect();
    // Limit each program to stay within the assembler's block size. Collect every cycle count
    // before checking the budget so a regression reports the worst case, not the first one.
    let results: Vec<_> = descriptors.chunks(256).flat_map(run_estimator_batch).collect();
    let (index, &(_, peak)) = results
        .iter()
        .enumerate()
        .max_by_key(|(_, (_, cycles))| cycles)
        .expect("the matrix must contain cases");
    println!("proven estimator peak: {peak} cycles for {:?}", descriptors[index]);
    assert!(peak < 2_250, "estimation took {peak} cycles: {:?}", descriptors[index]);
    results.into_iter().map(|(level, _)| level).collect()
}

fn run_estimator_batch(descriptors: &[[u64; 12]]) -> Vec<(u64, u64)> {
    use std::fmt::Write;

    use miden_core::Felt;
    use miden_processor::ContextId;

    let mut source = String::from("use miden::core::stark::security\nbegin\n");
    for (index, descriptor) in descriptors.iter().enumerate() {
        for value in descriptor.iter().rev() {
            writeln!(source, "push.{value}").unwrap();
        }
        let address = 3 * index;
        writeln!(source, "clk mem_store.{}", address + 1).unwrap();
        writeln!(source, "exec.security::compute_proven_security_level mem_store.{address}")
            .unwrap();
        writeln!(source, "clk mem_store.{}", address + 2).unwrap();
    }
    source.push_str("end");
    let (output, _) = build_test!(source.as_str(), &[])
        .execute_for_output()
        .expect("proven estimator matrix execution failed");
    (0..descriptors.len())
        .map(|index| {
            let read = |address| {
                output
                    .memory
                    .read_element(ContextId::root(), Felt::from_u32(address))
                    .expect("each matrix result and cycle count was stored")
                    .as_canonical_u64()
            };
            let address = 3 * index as u32;
            let cycles = read(address + 2) - read(address + 1);
            (read(address), cycles)
        })
        .collect()
}

/// Enumerate every permissible m using direct logarithms rounded to Q16. The reference computes
/// its own conjectured cap and counts all lookup fractions before taking their logarithm.
fn exhaustive_level(parameters: &ProofSecurityParameters) -> u64 {
    const ONE: i64 = 1 << 16;
    let upper_log = |value: f64| (value.log2() * ONE as f64).ceil() as i64;
    let grinding = parameters.grinding.pcs();
    let air = &parameters.air;
    let h = parameters.log_max_height;
    let height = (1u64 << h) as f64;
    let n = air.num_deep_terms;
    let batch_pow = grinding.deep() as i64 * ONE;
    let fold_pow = grinding.folding().uniform_bits().unwrap() as i64 * ONE;
    let query_pow = grinding.query() as i64 * ONE;
    let queries = parameters.pcs.num_queries() as i64;
    // The descriptor has no quotient-chunk count; the recursive estimator allows all eight.
    let degree = f64::from(air.max_constraint_degree.max(1));
    let factor = (degree * (height + 1.0) + height - 1.0).max(9.0 * height + 1.0);
    let base =
        125 * ONE - upper_log(f64::from(air.num_composed_constraints)).max(upper_log(factor));
    let shape = air.lookup.unwrap();
    let factors = (u64::from(shape.fractions_per_row) << h) + u64::from(shape.fractions_per_proof);
    let size = (u64::from(shape.max_message_width) + 2) * factors;
    let lookup = 126 * ONE - upper_log(size as f64);
    let deep = i64::from(123 - h) * ONE - upper_log(f64::from(n)) + batch_pow;
    let query = queries * 193_380 + query_pow;
    let cap = lookup.min(deep).min(query) / ONE * ONE;
    let mut best = queries
        * ((f64::from(h) + 4.0) * ONE as f64 - (9.0 * height + 2.0).log2() * ONE as f64).floor()
            as i64
        + query_pow;
    if n > 1 {
        best =
            best.min(125 * ONE + batch_pow - i64::from(h + 3) * ONE - upper_log(f64::from(n - 1)));
    }
    best = best.min(cap);
    for m in 3..=1000.min((1usize << h) / 2) {
        let u = (2 * m + 1) as f64;
        let list = upper_log(u) + ONE / 2;
        let d = ((2.0 * f64::from(h) + 6.0 + 3.0 * u.log2() - (height - 1.0).log2()) * ONE as f64)
            .ceil() as i64;
        let rate = ((1.5 - (1.0 + 1.0 / (2 * m) as f64).log2()) * ONE as f64).floor() as i64;
        let mut candidate = (queries * rate + query_pow).min(base.min(lookup) - list).min(cap);
        if n > 1 {
            candidate = candidate.min(
                125 * ONE + batch_pow + (3.0f64.log2() * ONE as f64).floor() as i64
                    - upper_log(f64::from(n - 1))
                    - d,
            );
        }
        if h > 7 {
            candidate = candidate.min(125 * ONE + fold_pow - d);
        }
        best = best.max(candidate);
    }
    (best / ONE) as u64
}

/// Covers no, partial, and full folding (h=6/7, 8, 16), every fixed LDR endpoint (h=6..=11),
/// and the largest domain (h=29) across all query counts and grinding extremes. Each result must
/// be conservative and within one bit of native.
#[test]
fn deployed_shapes_are_conservative_and_track_exhaustive_search() {
    let mut cases = Vec::new();
    let mut zero_queries = Vec::new();
    for base in [
        vm_parameters(6),
        vm_parameters(7),
        vm_parameters(8),
        vm_parameters(9),
        vm_parameters(10),
        vm_parameters(11),
        vm_parameters(16),
        vm_parameters(20),
        vm_parameters(29),
        pvm_parameters(16),
        pvm_parameters(20),
        pvm_parameters(29),
    ] {
        for (query_pow, deep_pow, folding_pow) in
            [(0, 0, 0), (31, 0, 0), (0, 31, 0), (0, 0, 31), (31, 31, 31), (17, 12, 4)]
        {
            for queries in 1..=150 {
                let (pcs, grinding) = recursive_params(queries, query_pow, deep_pow, folding_pow);
                cases.push(ProofSecurityParameters { pcs, grinding, ..base });
            }

            // Zero queries are outside PcsParams. The MASM estimator still accepts them,
            // and on these shapes the query grinding alone binds in both regimes.
            let mut input = descriptor(&base);
            input[8..].copy_from_slice(&[0, query_pow.into(), deep_pow.into(), folding_pow.into()]);
            zero_queries.push(input);
        }
    }
    for (input, actual) in zero_queries.iter().zip(run_estimators(zero_queries.iter().copied())) {
        assert_eq!(actual, input[9], "zero-query descriptor {input:?}");
    }
    for (parameters, actual) in cases.iter().zip(run_estimators(cases.iter().map(descriptor))) {
        let native = u64::from(parameters.proven_security_level());
        let exhaustive = exhaustive_level(parameters);
        assert!(actual <= native, "overstated native {native}: actual {actual}, {parameters:?}");
        assert!(native - actual <= 1, "lost native {native}: actual {actual}, {parameters:?}");
        assert!(
            actual <= exhaustive,
            "overstated exhaustive {exhaustive}: {actual}, {parameters:?}"
        );
        assert!(
            exhaustive - actual <= 1,
            "missed exhaustive {exhaustive}: {actual}, {parameters:?}"
        );
    }
}

/// n=1 removes the batching challenge, while low-degree descriptors can lose additional bits
/// because the descriptor omits the quotient-chunk count. Conservatism still applies there.
#[test]
fn envelope_without_batching_remains_conservative() {
    let mut cases = Vec::new();
    for h in [6, 7, 8, 29] {
        for degree in [0, 1, 7, 8, 9] {
            let mut parameters = vm_parameters(h);
            parameters.air.num_composed_constraints = 1;
            parameters.air.max_constraint_degree = degree;
            parameters.air.num_quotient_chunks =
                degree.saturating_sub(1).max(1).next_power_of_two();
            parameters.air.num_deep_terms = 1;
            parameters.air.lookup = Some(LookupShape {
                fractions_per_row: 1,
                fractions_per_proof: 0,
                max_message_width: 255,
            });
            (parameters.pcs, parameters.grinding) = recursive_params(67, 12, 0, 0);
            cases.push(parameters);
        }
    }
    for (parameters, actual) in cases.iter().zip(run_estimators(cases.iter().map(descriptor))) {
        assert!(actual <= u64::from(parameters.proven_security_level()), "{parameters:?}");
        let exhaustive = exhaustive_level(parameters);
        assert!(actual <= exhaustive && exhaustive - actual <= 1, "{parameters:?}");
    }
}

/// Exercise the lookup chord on both sides of its rescaling threshold and at the largest
/// normalized coefficient. At 80 queries with no batching and maximum folding grinding the
/// list-scaled lookup term can bind, even where the deployed preset is query-limited.
#[test]
fn list_scaled_lookup_stays_in_range_at_the_envelope_corner() {
    let mut cases = Vec::new();
    for h in [6, 7, 11, 29] {
        for (width, boundary) in [(65533, 0), (65534, 0), (65534, 1), (65534, 4096)] {
            let mut parameters = vm_parameters(h);
            parameters.air.lookup = Some(LookupShape {
                fractions_per_row: 1,
                fractions_per_proof: boundary,
                max_message_width: width,
            });
            cases.push(parameters);
            parameters.air.num_deep_terms = 1;
            (parameters.pcs, parameters.grinding) = recursive_params(80, 0, 0, 31);
            cases.push(parameters);
        }
    }
    for (parameters, actual) in cases.iter().zip(run_estimators(cases.iter().map(descriptor))) {
        assert!(actual <= u64::from(parameters.proven_security_level()), "{parameters:?}");
        let exhaustive = exhaustive_level(parameters);
        assert!(actual <= exhaustive && exhaustive - actual <= 1, "{parameters:?}");
    }
}
