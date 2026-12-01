//! Independent polynomial and PCS checks for the private witness encoding.

use alloc::vec;

use p3_challenger::CanObserve;
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{Field, HornerIter, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use super::{
    configs::goldilocks_poseidon2::{
        Dft, Felt, Lmcs as TestLmcs, QuadFelt, test_challenger, test_lmcs,
    },
    params::TEST_PCS_PARAMS,
    test_per_air_degree::PowerAir,
};
use crate::{
    air::log2_strict_u8,
    blinding::BlindingParams,
    domain::{Coset, TwoAdicSubgroup},
    lmcs::{Lmcs, LmcsTree},
    order::TraceOrder,
    pcs::{
        params::PcsParams,
        prover::open_sources_with_channel,
        verifier::{CommitmentGroup, verify_aligned},
    },
    protocol::ProtocolGeometry,
    prover::commit::{BlindedTraceError, blinded_trace_lde},
    transcript::{ProverTranscript, VerifierTranscript},
};

// All expectations are in statement order. Instances 0 and 1 share a committed height but
// differ in the power applied to the original witness.
pub(super) const ORIGINAL: [usize; 4] = [32, 8, 16, 64];
const QUOTIENT_CHUNKS: [usize; 4] = [1, 8, 2, 1];
const PHYSICAL_LIFT: [usize; 4] = [1, 4, 1, 1];
const REPEATED: [usize; 4] = [32, 32, 16, 64];
const VIRTUAL_LIFT: [usize; 4] = [2, 2, 4, 1];
const H: usize = 4;

fn column_tag(group: usize, instance: usize, limb: usize) -> usize {
    1 + (group * ORIGINAL.len() + instance) * 2 + limb
}

fn witness<F: Field>(x: F, instance: usize, tag: usize) -> F {
    // Include the highest original coefficient to exercise scattering all the way to m(N−1).
    x.exp_u64((ORIGINAL[instance] - 1) as u64) + F::from_usize(tag) * x + F::from_usize(tag + 1)
}

fn masked_witness<F: Field>(y: F, instance: usize, tag: usize) -> F {
    let r: F = (0..H).map(|k| F::from_usize(H * tag + k)).horner(y);
    witness(y.exp_u64(PHYSICAL_LIFT[instance] as u64), instance, tag)
        + (y.exp_u64(REPEATED[instance] as u64) - F::ONE) * r
}

fn encode_and_check(
    dft: &Dft,
    plan: &ProtocolGeometry<Felt>,
    group: usize,
    instance: usize,
) -> <Dft as TwoAdicSubgroupDft<Felt>>::Evaluations {
    let xs = TwoAdicSubgroup::<Felt>::new(log2_strict_u8(ORIGINAL[instance])).points();
    let eval = |x, limb| witness(x, instance, column_tag(group, instance, limb));
    let trace = if group == 0 {
        RowMajorMatrix::new_col(xs.iter().map(|&x| eval(x, 0)).collect())
    } else {
        let aux = xs.iter().map(|&x| QuadFelt::new([eval(x, 0), eval(x, 1)])).collect();
        RowMajorMatrix::new_col(aux).flatten_to_base::<Felt>()
    };
    let width = trace.width();
    let mut draws = 0;
    let air = &plan.airs[instance];
    let lde = blinded_trace_lde(dft, trace.clone(), air, plan.hiding_coefficients, &mut |limbs| {
        for limb in limbs {
            let tag = column_tag(group, instance, draws % width);
            *limb = Felt::from_usize(H * tag + draws / width);
            draws += 1;
        }
    })
    .unwrap();
    assert_eq!(draws, H * width);
    let native = air.pcs_domain();
    assert_eq!(lde.dimensions(), p3_matrix::Dimensions { width, height: native.lde_height() });
    for (row, y) in native.lde_coset().points().into_iter().enumerate() {
        for (col, &actual) in lde.row_slice(row).unwrap().iter().enumerate() {
            assert_eq!(actual, masked_witness(y, instance, column_tag(group, instance, col)));
        }
    }

    // Recover from the actual coset evaluations to check row repetition on the trace subgroup.
    let coset_values = RowMajorMatrix::new(lde.rows().flatten().collect(), width);
    let coeffs = dft.coset_idft_batch(coset_values, native.lde_shift());
    let subgroup = TwoAdicSubgroup::<Felt>::new(log2_strict_u8(REPEATED[instance]));
    for (j, y) in subgroup.points().into_iter().enumerate() {
        for (col, &expected) in trace.row_slice(j % ORIGINAL[instance]).unwrap().iter().enumerate()
        {
            let recovered: Felt = coeffs.row_slices().map(|row| row[col]).horner(y);
            assert_eq!(recovered, expected);
        }
    }
    lde
}

#[test]
fn encoder_requires_original_rows_before_sampling_masks() {
    let airs = [PowerAir { power: 9 }];
    let order = TraceOrder::from_trace_heights::<Felt, QuadFelt, _>(&airs, &[8]).unwrap();
    let plan = ProtocolGeometry::<Felt>::blinded::<QuadFelt, _>(
        &airs,
        order,
        &TEST_PCS_PARAMS,
        BlindingParams { log_h: 2 },
    )
    .unwrap();
    let repeated = RowMajorMatrix::new_col(vec![Felt::ZERO; plan.airs[0].repeated_height()]);
    let result = blinded_trace_lde(
        &Dft::default(),
        repeated,
        &plan.airs[0],
        plan.hiding_coefficients,
        &mut |_| panic!("a rejected trace must not consume randomness"),
    );
    assert!(matches!(
        result,
        Err(BlindedTraceError::InvalidShape { original_height: 8, .. })
    ));
}

#[test]
fn mixed_height_blinded_witness_openings() {
    let params = PcsParams::new(3, 1, 2, 1, 1, 5, 1).unwrap();
    let airs = [2, 9, 3, 2].map(|power| PowerAir { power });
    let original_order =
        TraceOrder::from_trace_heights::<Felt, QuadFelt, _>(&airs, &ORIGINAL).unwrap();
    let plan = ProtocolGeometry::<Felt>::blinded::<QuadFelt, _>(
        &airs,
        original_order,
        &params,
        BlindingParams { log_h: 2 },
    )
    .unwrap();
    assert_eq!(plan.order.log_heights(), &[5, 3, 4, 6]);
    assert_eq!(plan.commitment_order(), [2, 0, 1, 3]);
    assert_eq!(plan.pcs_max.base_height(), 128);
    assert_eq!(plan.pcs_max.lde_height(), 1024);
    assert_eq!(plan.hiding_coefficients, H);
    for (i, air) in plan.airs.iter().enumerate() {
        assert_eq!(air.original_height(), ORIGINAL[i]);
        assert_eq!(1usize << air.log_quotient_degree(), QUOTIENT_CHUNKS[i]);
        assert_eq!(air.physical_lift(), PHYSICAL_LIFT[i]);
        assert_eq!(air.repeated_height(), REPEATED[i]);
        assert_eq!(air.pcs_domain().base_height(), 2 * REPEATED[i]);
        assert_eq!(
            air.pcs_domain().lde_shift(),
            plan.pcs_max.lde_shift().exp_u64(VIRTUAL_LIFT[i] as u64)
        );
    }

    let dft = Dft::default();
    let lmcs = test_lmcs();
    let trees = [0, 1].map(|group| {
        let ldes = plan
            .commitment_order()
            .iter()
            .map(|&i| encode_and_check(&dft, &plan, group, usize::from(i)))
            .collect();
        lmcs.build_aligned_tree(ldes)
    });
    let groups = [0, 1].map(|g| CommitmentGroup {
        public_stride: None,
        root: trees[g].root(),
        widths: vec![g + 1; ORIGINAL.len()], // One main column or the two limbs of one aux column.
        log_height: plan.pcs_max.log_lde_height(),
    });
    let mut challenger = test_challenger();
    for g in &groups {
        challenger.observe(g.root);
    }
    let z = QuadFelt::new([Felt::TWO, Felt::ONE]);
    let omega_l = TwoAdicSubgroup::<Felt>::new(6).generator();
    let points = [z, z * omega_l];
    let mut prover = ProverTranscript::new(challenger.clone());
    open_sources_with_channel::<Felt, QuadFelt, TestLmcs, _, _, 2>(
        &params,
        &lmcs,
        &plan.pcs_max,
        points,
        &trees.each_ref(),
        &mut prover,
    );
    let (digest, transcript) = prover.finalize();
    let mut verifier = VerifierTranscript::from_data(challenger, &transcript);
    let opened = verify_aligned::<Felt, QuadFelt, TestLmcs, _, 2>(
        &params,
        &lmcs,
        &groups,
        &plan.pcs_max,
        points,
        false,
        &mut verifier,
    )
    .unwrap();
    assert_eq!(verifier.finalize().unwrap(), digest);

    assert_eq!(opened.len(), groups.len());
    for (g, matrices) in opened.iter().enumerate() {
        assert_eq!(matrices.len(), ORIGINAL.len());
        for (mat, &i) in matrices.iter().zip(plan.commitment_order()) {
            let i = usize::from(i);
            assert_eq!(mat.width(), g + 1);
            assert_eq!(mat.height(), points.len());
            for (row, pt) in points.iter().enumerate() {
                let y = pt.exp_u64(VIRTUAL_LIFT[i] as u64);
                for (col, &actual) in mat.row_slice(row).unwrap().iter().enumerate() {
                    assert_eq!(actual, masked_witness(y, i, column_tag(g, i, col)));
                }
            }
        }
    }
}
