//! Common test fixtures and end-to-end tests for the lifted FRI PCS.

use alloc::{vec, vec::Vec};

use p3_challenger::CanObserve;
use p3_matrix::{bitrev::BitReversibleMatrix, dense::RowMajorMatrix};
use params::PcsParams;
use proof::PcsProof;
use prover::open_with_channel;
use rand::{RngExt, SeedableRng, distr::StandardUniform, prelude::SmallRng};
use verifier::{CommitmentGroup, PcsError, verify_aligned};

use super::*;
use crate::{
    air::log2_strict_u8,
    domain::LiftedDomain,
    lmcs::{Lmcs, LmcsTree},
    testing::{
        canonical_domain,
        configs::goldilocks_poseidon2::{
            self as gl, Felt, Lmcs as BaseLmcs, QuadFelt, TestTree, random_lde_matrix, test_lmcs,
        },
    },
    transcript::{ProverTranscript, VerifierTranscript},
};

fn test_params() -> PcsParams {
    PcsParams::new(
        2, // log_blowup
        1, // log_folding_arity (arity 2)
        2, // log_final_degree
        1, // folding_pow_bits
        1, // deep_pow_bits
        5, // num_queries
        1, // query_pow_bits
    )
    .expect("valid PCS params")
}

// ============================================================================
// End-to-end tests
// ============================================================================

/// Run the full prover+verifier roundtrip for the given trees and params.
/// On success, also checks that the transcript is fully consumed.
fn run_pcs_case(
    params: &PcsParams,
    trees: &[TestTree],
    has_deep_mask: bool,
    seed: u64,
) -> Result<(), PcsError> {
    let rng = &mut SmallRng::seed_from_u64(seed);
    let lmcs = test_lmcs();

    let lde_height = trees.iter().map(LmcsTree::height).max().unwrap();
    let log_lde_height = log2_strict_u8(lde_height);
    let log_blowup = params.log_blowup;
    let max_domain: LiftedDomain<Felt> = canonical_domain(log_lde_height - log_blowup, log_blowup);
    let eval_points: [QuadFelt; 2] = [rng.sample(StandardUniform), rng.sample(StandardUniform)];

    let commitments: Vec<_> = trees.iter().map(|t| (t.root(), t.widths())).collect();
    let commitment_groups: Vec<_> = trees
        .iter()
        .map(|t| CommitmentGroup {
            public_stride: None,
            root: t.root(),
            widths: t.widths(),
            log_height: log2_strict_u8(t.height()),
        })
        .collect();
    let trace_trees: Vec<&_> = trees.iter().collect();

    // Prover: observe all commitments before opening.
    let mut challenger = gl::test_challenger();
    for (c, _) in &commitments {
        challenger.observe(*c);
    }
    let mut prover_channel = ProverTranscript::new(challenger);

    open_with_channel::<Felt, QuadFelt, _, _, _, 2>(
        params,
        &lmcs,
        &max_domain,
        eval_points,
        &trace_trees,
        has_deep_mask,
        0,
        &mut prover_channel,
    );
    let (prover_digest, transcript) = prover_channel.finalize();

    // Verifier: observe commitments in the same order.
    let mut challenger = gl::test_challenger();
    for (c, _) in &commitments {
        challenger.observe(*c);
    }
    let mut verifier_channel = VerifierTranscript::from_data(challenger, &transcript);

    let result = verify_aligned::<Felt, QuadFelt, _, _, 2>(
        params,
        &lmcs,
        &commitment_groups,
        &max_domain,
        eval_points,
        has_deep_mask,
        &mut verifier_channel,
    );

    if result.is_ok() {
        let verifier_digest =
            verifier_channel.finalize().expect("transcript should finalize cleanly");
        assert_eq!(prover_digest, verifier_digest);

        // Re-parse PcsProof from a fresh channel and verify digest agreement.
        let mut challenger = gl::test_challenger();
        for (c, _) in &commitments {
            challenger.observe(*c);
        }
        let mut reparse_channel = VerifierTranscript::from_data(challenger, &transcript);

        PcsProof::<QuadFelt, BaseLmcs>::read_from_channel::<_, 2>(
            params,
            &lmcs,
            &commitment_groups,
            &max_domain,
            eval_points,
            has_deep_mask,
            &mut reparse_channel,
        )
        .expect("PcsProof re-parse should succeed");

        let reparse_digest = reparse_channel
            .finalize()
            .expect("re-parsed transcript should finalize cleanly");
        assert_eq!(prover_digest, reparse_digest);
    }
    result.map(|_| ())
}

#[test]
fn test_pcs_cases() {
    let lmcs = test_lmcs();
    let params = test_params();

    let log_blowup = params.log_blowup;
    // Pass the LDE shift through `LiftedDomain` (the only sanctioned access path).
    let lde_shift = LiftedDomain::<Felt>::canonical_lde_shift(6 + log_blowup)
        .expect("test parameters in range");

    // Case 1: single matrix, single tree.
    let rng = &mut SmallRng::seed_from_u64(42);
    let matrix = random_lde_matrix(rng, 6, log_blowup, 3, lde_shift);
    let tree = lmcs.build_aligned_tree(vec![matrix.bit_reverse_rows()]);
    run_pcs_case(&params, &[tree], false, 100).expect("single-tree roundtrip");

    // Case 2: two separate trees with different column counts.
    let rng = &mut SmallRng::seed_from_u64(24);
    let mat_a = random_lde_matrix(rng, 6, log_blowup, 2, lde_shift);
    let mat_b = random_lde_matrix(rng, 6, log_blowup, 4, lde_shift);
    let tree_a = lmcs.build_aligned_tree(vec![mat_a.bit_reverse_rows()]);
    let tree_b = lmcs.build_aligned_tree(vec![mat_b.bit_reverse_rows()]);
    run_pcs_case(&params, &[tree_a, tree_b], false, 200).expect("multi-tree roundtrip");

    // Case 3: mixed heights within and across commitment groups.
    let rng = &mut SmallRng::seed_from_u64(99);
    let short = random_lde_matrix(rng, 4, log_blowup, 2, lde_shift);
    let tall = random_lde_matrix(rng, 6, log_blowup, 3, lde_shift);
    let tree = lmcs.build_aligned_tree(vec![short.bit_reverse_rows(), tall.bit_reverse_rows()]);
    run_pcs_case(&params, core::slice::from_ref(&tree), false, 300)
        .expect("mixed-height roundtrip");

    let medium = random_lde_matrix(rng, 5, log_blowup, 5, lde_shift);
    let other = lmcs.build_aligned_tree(vec![medium.bit_reverse_rows()]);
    run_pcs_case(&params, &[tree, other], false, 301).expect("mixed-height multi-tree roundtrip");

    // Case 4: random (non-low-degree) data — FRI should reject.
    let rng = &mut SmallRng::seed_from_u64(77);
    let reject_params = PcsParams::new(
        1,  // log_blowup
        1,  // log_folding_arity (arity 2)
        2,  // log_final_degree
        1,  // folding_pow_bits
        1,  // deep_pow_bits
        20, // num_queries
        1,  // query_pow_bits
    )
    .expect("valid PCS params");
    let height = 1 << 8;
    let matrix = RowMajorMatrix::<Felt>::rand(rng, height, 3);
    let tree = lmcs.build_aligned_tree(vec![matrix.bit_reverse_rows()]);
    assert!(
        run_pcs_case(&reject_params, &[tree], false, 400).is_err(),
        "should reject high-degree polynomial"
    );
}

#[test]
fn trailing_mask_checks_logical_shape_before_alignment() {
    let group = |widths, log_height| CommitmentGroup {
        root: (),
        widths,
        log_height,
        public_stride: None,
    };
    let valid = [group(vec![3, 2], 6)];
    let groups = verifier::aligned_commitments(&valid, 4, true, 2, 6).unwrap();
    assert_eq!(groups[0].widths, [4, 4]);
    assert_eq!(groups[0].source_widths, [3]);
    for group in [
        group(vec![2, 3], 6), // same padded width, wrong logical width
        group(vec![3, 2], 4), // below the query depth
        group(vec![2], 6),    // missing chunks
        group(vec![3, 3, 2], 6),
    ] {
        assert!(matches!(
            verifier::aligned_commitments(&[group], 4, true, 2, 6),
            Err(PcsError::InvalidMaskLocation { group: 0, matrix: 1 })
        ));
    }
}

#[test]
fn masked_quotient_with_shorter_source() {
    let params = test_params();
    let domain = canonical_domain::<Felt>(6, params.log_blowup);
    let source_domain = domain.try_sub_domain(4).unwrap();
    let rng = &mut SmallRng::seed_from_u64(108);
    let source = random_lde_matrix(rng, 4, params.log_blowup, 3, source_domain.lde_shift());
    let chunks = random_lde_matrix(rng, 6, params.log_blowup, 2, domain.lde_shift());
    let mask = random_lde_matrix(rng, 6, params.log_blowup, 2, domain.lde_shift());
    let lmcs = test_lmcs();
    let trees = [
        lmcs.build_aligned_tree(vec![source.bit_reverse_rows()]),
        lmcs.build_aligned_tree(vec![chunks.bit_reverse_rows(), mask.bit_reverse_rows()]),
    ];
    run_pcs_case(&params, &trees, true, 109).expect("masked roundtrip with a shorter source");
}

#[test]
fn fri_rejects_composition_missing_authenticated_mask() {
    use p3_field::PrimeCharacteristicRing;

    use crate::{
        lmcs::tree_indices::TreeIndices,
        pcs::deep::prover::DeepPoly,
        transcript::{Channel, ProverChannel},
    };

    let params = test_params();
    let lmcs = test_lmcs();
    let domain = canonical_domain::<Felt>(2, params.log_blowup());
    assert_eq!(params.fri.num_rounds(&domain), 0);
    let height = domain.lde_height();
    let source = RowMajorMatrix::new_col(vec![Felt::ZERO; height]);
    let mask = RowMajorMatrix::new(vec![Felt::ONE; 2 * height], 2);
    let tree = lmcs.build_aligned_tree(vec![source, mask]);
    let points = [QuadFelt::new([Felt::ZERO, Felt::ONE])];
    let mut challenger = gl::test_challenger();
    challenger.observe(tree.root());
    let mut prover = ProverTranscript::new(challenger.clone());

    DeepPoly::from_trees::<BaseLmcs, _, 1, _>(
        params.deep,
        &domain,
        &[&tree],
        points,
        true,
        0,
        &mut prover,
    );
    // The source is zero, so omitting R gives the zero final polynomial at every query.
    let source_only = vec![QuadFelt::ZERO; params.fri.final_poly_degree(&domain)];
    prover.send_algebra_slice(&source_only);
    let _ = prover.grind(params.query_pow_bits());
    let log_height = domain.log_lde_height();
    let indices = (0..params.num_queries()).map(|_| prover.sample_bits(log_height as usize));
    let queries = TreeIndices::new(indices, log_height).unwrap();
    tree.prove_batch(&lmcs, &queries, &mut prover);
    let (_, transcript) = prover.finalize();

    let groups = [CommitmentGroup {
        public_stride: None,
        root: tree.root(),
        widths: tree.widths(),
        log_height,
    }];
    let mut verifier = VerifierTranscript::from_data(challenger, &transcript);
    let result = verify_aligned::<Felt, QuadFelt, _, _, 1>(
        &params,
        &lmcs,
        &groups,
        &domain,
        points,
        true,
        &mut verifier,
    );
    assert!(matches!(result, Err(PcsError::FriError(FriError::FinalPolyMismatch { .. }))));
}
