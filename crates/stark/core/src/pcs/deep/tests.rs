//! End-to-end tests for DEEP quotient prover/verifier agreement.

use alloc::vec;

use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_util::reverse_bits_len;
use proof::DeepProof;
use prover::DeepPoly;
use rand::{RngExt, SeedableRng, distr::StandardUniform, prelude::SmallRng};
use verifier::DeepOracle;

use super::*;
use crate::{
    domain::{Coset, LiftedDomain},
    lmcs::{Lmcs, LmcsTree, tree_indices::TreeIndices},
    pcs::verifier::{CommitmentGroup, aligned_commitments},
    testing::{
        canonical_domain,
        configs::goldilocks_poseidon2::{
            Felt, Lmcs as BaseLmcs, QuadFelt, prover_channel_with_commitment, test_lmcs,
            verifier_channel_with_commitment,
        },
    },
    transcript::TranscriptData,
};

/// End-to-end: prover's `DeepPoly.open()` must match verifier's channel-based openings.
#[test]
fn deep_quotient_end_to_end() {
    let rng = &mut SmallRng::seed_from_u64(42);
    let lmcs = test_lmcs();

    // Parameters
    let log_blowup: u8 = 2;
    let log_lde_height: u8 = 10;
    let lde_height = 1 << log_lde_height as usize;
    let max_domain: LiftedDomain<Felt> = canonical_domain(log_lde_height - log_blowup, log_blowup);

    let params = DeepParams { deep_pow_bits: 1 };
    // Two random opening points
    let z1: QuadFelt = rng.sample(StandardUniform);
    let z2: QuadFelt = rng.sample(StandardUniform);

    // Create matrices of varying heights (ascending order required)
    // specs: (log_scaling, width) where height = n >> log_scaling
    let specs: Vec<(usize, usize)> = vec![(2, 2), (1, 3), (0, 4)]; // heights: n/4, n/2, n
    let matrices: Vec<RowMajorMatrix<Felt>> = specs
        .iter()
        .map(|&(log_scaling, width)| {
            let height = lde_height >> log_scaling;
            RowMajorMatrix::<Felt>::rand(rng, height, width)
        })
        .collect();

    // Step 1: Commit matrices via LMCS (aligned for trace commitments)
    let tree = lmcs.build_aligned_tree(matrices);
    let commitment = tree.root();
    let widths = tree.widths();

    // Step 3: Prover constructs DeepPoly (handles observe, grind, sample internally)
    let mut prover_channel = prover_channel_with_commitment(&commitment);
    let trace_trees: &[&_] = &[&tree];
    let deep_poly = DeepPoly::from_trees::<BaseLmcs, _, 2, _>(
        params,
        &max_domain,
        trace_trees,
        [z1, z2],
        false,
        0,
        &mut prover_channel,
    );
    // Sample domain indices. The LMCS tree is indexed by domain order.
    let tree_indices =
        TreeIndices::new([0, 1, lde_height / 4, lde_height / 2, lde_height - 1], log_lde_height)
            .expect("indices are in range");
    tree.prove_batch(&lmcs, &tree_indices, &mut prover_channel);
    let (prover_digest, transcript) = prover_channel.finalize();

    // Create commitments slice for multi-commitment API (single commitment in this case)
    let commitments = vec![CommitmentGroup {
        public_stride: None,
        root: commitment,
        widths,
        log_height: log_lde_height,
    }];

    let commitments =
        aligned_commitments(&commitments, lmcs.alignment(), false, 2, log_lde_height).unwrap();

    // Step 4: Verifier constructs DeepOracle with same transcript state
    let mut verifier_channel = verifier_channel_with_commitment(&transcript, &commitment);
    let (deep_oracle, _evals) =
        DeepOracle::new(params, &[z1, z2], &commitments, &max_domain, &mut verifier_channel)
            .expect("DeepOracle construction should succeed");

    // Step 5: Verify at multiple query tree indices (proofs are read from transcript)
    let verifier_evals = deep_oracle
        .open_batch(&lmcs, &tree_indices, &mut verifier_channel)
        .expect("Merkle verification should pass");

    for &tree_idx in tree_indices.iter() {
        // Prover's deep_evals are in bit-reversed order internally:
        // deep_evals[bitrev(d)] = Q(g·ω^d). For domain index d, access bitrev(d).
        let bitrev_idx = reverse_bits_len(tree_idx, log_lde_height as usize);
        let prover_eval = deep_poly.deep_evals[bitrev_idx];
        let verifier_eval = verifier_evals[&tree_idx];
        assert_eq!(
            prover_eval, verifier_eval,
            "Prover and verifier disagree at tree index {tree_idx}"
        );
    }

    let verifier_digest = verifier_channel.finalize().expect("transcript should finalize cleanly");
    assert_eq!(prover_digest, verifier_digest);

    // Re-parse DeepProof (DEEP phase only) from a fresh channel.
    let mut reparse_channel = verifier_channel_with_commitment(&transcript, &commitment);
    DeepProof::<Felt, QuadFelt>::read_from_channel(
        params,
        &commitments,
        2, // num_eval_points
        &mut reparse_channel,
    )
    .expect("DeepProof re-parse should succeed");
}

#[test]
fn masked_deep_matches_the_polynomial_at_every_query() {
    let z = QuadFelt::new([Felt::TWO, Felt::ONE]);
    for source_scale in [Felt::ZERO, Felt::ONE] {
        check_masked_deep([z], source_scale);
        check_masked_deep([z, z + Felt::ONE], source_scale);
    }
}

fn check_masked_deep<const N: usize>(ood_points: [QuadFelt; N], source_scale: Felt) {
    let lmcs = test_lmcs();
    let domain: LiftedDomain<Felt> = canonical_domain(3, 2);
    let xs = domain.lde_coset().points();
    // R(X) = 3 + u X^(K−1), where (1, u) is the extension basis.
    let mask_at =
        |x: Felt| QuadFelt::new([Felt::from_u8(3), x.exp_u64((domain.base_height() - 1) as u64)]);
    let mask_values = xs.iter().copied().map(mask_at).collect();
    let mask_matrix =
        RowMajorMatrix::new(<QuadFelt as BasedVectorSpace<Felt>>::flatten_to_base(mask_values), 2);
    let source_matrix =
        RowMajorMatrix::new_col(xs.iter().map(|x| source_scale * x.square()).collect());
    let tree = lmcs.build_aligned_tree(vec![source_matrix, mask_matrix]);
    let root = tree.root();
    let groups = [CommitmentGroup {
        public_stride: None,
        root,
        widths: tree.widths(),
        log_height: domain.log_lde_height(),
    }];
    let groups =
        aligned_commitments(&groups, lmcs.alignment(), true, 2, domain.log_lde_height()).unwrap();
    assert!(groups[0].widths[1] > 2, "mask row includes alignment padding");
    let source_width = groups[0].widths[0];
    let params = DeepParams { deep_pow_bits: 1 };

    let mut prover = prover_channel_with_commitment(&root);
    let poly = DeepPoly::from_trees::<BaseLmcs, _, N, _>(
        params,
        &domain,
        &[&tree],
        ood_points,
        true,
        0,
        &mut prover,
    );
    let first_mask_limb = prover.clone().finalize().1.fields().len() + source_width;
    let query_indices = TreeIndices::new(0..xs.len(), domain.log_lde_height()).unwrap();
    tree.prove_batch(&lmcs, &query_indices, &mut prover);
    let (digest, transcript) = prover.finalize();

    let mut reader = verifier_channel_with_commitment(&transcript, &root);
    let proof =
        DeepProof::<Felt, QuadFelt>::read_from_channel(params, &groups, N, &mut reader).unwrap();
    assert_eq!(proof.evals[0].len(), 1, "only the source matrix has OOD claims");
    for (j, &z) in ood_points.iter().enumerate() {
        let source_claims = &proof.evals[0][0].values[j * source_width..(j + 1) * source_width];
        assert_eq!(source_claims[0], z.square() * source_scale);
        assert!(source_claims[1..].iter().all(|&v| v == QuadFelt::ZERO));
    }

    let mut verifier = verifier_channel_with_commitment(&transcript, &root);
    let (oracle, _) =
        DeepOracle::new(params, &ood_points, &groups, &domain, &mut verifier).unwrap();
    let authenticated = oracle.open_batch(&lmcs, &query_indices, &mut verifier).unwrap();
    assert_eq!(digest, verifier.finalize().unwrap());

    // The source f(X) = scale·X² occupies the first column of a padded row,
    // so its column weight is α^(width−1) and its divided difference is scale·(z + x).
    let source_weight = proof.challenge_columns.exp_u64((source_width - 1) as u64) * source_scale;
    for (i, &x) in xs.iter().enumerate() {
        let mut expected = mask_at(x);
        for (j, &z) in ood_points.iter().enumerate() {
            expected += proof.challenge_points.exp_u64(j as u64 + 1) * source_weight * (z + x);
        }
        assert_eq!(
            poly.deep_evals[reverse_bits_len(i, domain.log_lde_height() as usize)],
            expected
        );
        assert_eq!(authenticated[&i], expected);
    }

    let (mut fields, commitments) = transcript.into_parts();
    assert_eq!(fields[first_mask_limb], Felt::from_u8(3));
    fields[first_mask_limb] += Felt::ONE;
    let tampered = TranscriptData::new(fields, commitments);
    let mut verifier = verifier_channel_with_commitment(&tampered, &root);
    let (oracle, _) =
        DeepOracle::new(params, &ood_points, &groups, &domain, &mut verifier).unwrap();
    assert!(matches!(
        oracle.open_batch(&lmcs, &query_indices, &mut verifier),
        Err(verifier::DeepError::LmcsError { tree: 0, .. })
    ));
}
