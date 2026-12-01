//! Compare the packed blinded quotient with a direct polynomial oracle, then check the
//! quotient equation using authenticated main, setup, aux, and chunk openings.

use alloc::{borrow::Cow, vec, vec::Vec};

use p3_challenger::CanObserve;
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{Algebra, Field, HornerIter, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use super::{
    configs::goldilocks_poseidon2::{
        Felt, Lmcs as TestLmcs, QuadFelt, test_challenger, test_config,
    },
    test_witness_blinding::ORIGINAL,
};
use crate::{
    air::{
        AirBuilder, BaseAir, ExtensionBuilder, LiftedAir, LiftedAirBuilder, WindowAccess,
        log2_strict_u8,
    },
    blinding::BlindingParams,
    domain::{Coset, TwoAdicSubgroup},
    lmcs::{Lmcs, LmcsTree},
    order::TraceOrder,
    pcs::{
        params::PcsParams,
        prover::open_with_channel,
        verifier::{CommitmentGroup, verify_aligned},
    },
    protocol::ProtocolGeometry,
    prover::{
        commit::{Committed, blinded_trace_lde},
        quotient::{
            blinded::commit_blinded_quotient,
            evaluation::{QuotientCosets, QuotientEvaluator},
        },
    },
    transcript::{ProverTranscript, VerifierTranscript},
    util::packing::row_to_packed_ext,
};

mod native;

/// Each AIR has a main column equal to its setup polynomial (zero when absent) and a
/// constant auxiliary column. Its public input claims the first value of the main column.
#[derive(Clone)]
struct QuotientAir {
    instance: usize,
    power: u64,
    has_setup: bool,
}

impl QuotientAir {
    fn public_column<F: Field>(&self, t: F) -> F {
        t.square() + F::from_usize(self.instance + 1)
    }

    fn aux_value(&self) -> QuadFelt {
        QuadFelt::new([Felt::from_usize(self.instance + 2), Felt::ONE])
    }

    // Distinct degree-three masks for the main column (limb 0) and two aux limbs (1, 2).
    fn mask_coefficient(&self, k: usize, limb: usize) -> Felt {
        Felt::from_usize(1 + 12 * self.instance + 4 * limb + k)
    }

    fn mask(&self, y: QuadFelt, limb: usize) -> QuadFelt {
        (0..4).map(|k| QuadFelt::from(self.mask_coefficient(k, limb))).horner(y)
    }

    /// Scalar counterpart of eval(), evaluated directly in the extension field.
    /// t is the original AIR coordinate and v = t^N - 1.
    fn folded(
        &self,
        t: QuadFelt,
        local_diff: QuadFelt,
        next_diff: QuadFelt,
        aux_diff: QuadFelt,
        alpha: QuadFelt,
    ) -> QuadFelt {
        let n = ORIGINAL[self.instance];
        let last = TwoAdicSubgroup::<Felt>::new(log2_strict_u8(n)).generator_inverse();
        let v = t.exp_u64(n as u64) - QuadFelt::ONE;
        // local_diff is main(t) - setup(t). The first-row claim is setup(1).
        let setup_delta = if self.has_setup {
            t.square() - QuadFelt::ONE
        } else {
            QuadFelt::ZERO
        };
        let constraints = [
            (t - last) * next_diff.exp_u64(self.power),
            v / (t - QuadFelt::ONE) * (local_diff + setup_delta),
            t.exp_u64((n / 2) as u64) * local_diff, // periodic column [1, -1]
            v / (t - last) * aux_diff,
        ];
        constraints.into_iter().fold(QuadFelt::ZERO, |acc, c| acc * alpha + c)
    }

    fn quotient_at(&self, y: QuadFelt, m: usize, alpha: QuadFelt) -> QuadFelt {
        let rows = m * ORIGINAL[self.instance];
        let omega = TwoAdicSubgroup::<Felt>::new(log2_strict_u8(rows)).generator();
        let v = y.exp_u64(rows as u64) - QuadFelt::ONE;
        let basis = QuadFelt::new([Felt::ZERO, Felt::ONE]);
        self.folded(
            y.exp_u64(m as u64),
            v * self.mask(y, 0),
            v * self.mask(y * omega, 0),
            v * (self.mask(y, 1) + basis * self.mask(y, 2)),
            alpha,
        ) / v
    }
}

impl BaseAir<Felt> for QuotientAir {
    fn width(&self) -> usize {
        1
    }
    fn num_public_values(&self) -> usize {
        1
    }
    fn preprocessed_width(&self) -> usize {
        usize::from(self.has_setup)
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        self.has_setup.then(|| {
            let h = TwoAdicSubgroup::<Felt>::new(log2_strict_u8(ORIGINAL[self.instance]));
            RowMajorMatrix::new_col(h.points().into_iter().map(|t| self.public_column(t)).collect())
        })
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Felt>]> {
        Cow::Owned(vec![vec![Felt::ONE, Felt::NEG_ONE]])
    }
}

impl LiftedAir<Felt, QuadFelt> for QuotientAir {
    // The only next-row constraint is transition-gated. The claimed auxiliary scalar
    // is constrained independently on the last row of each original-height block.
    fn supports_physical_lift(&self) -> bool {
        true
    }

    type EvalData<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn log_preprocessed_height(&self) -> Option<u8> {
        self.has_setup.then(|| log2_strict_u8(ORIGINAL[self.instance]))
    }

    fn num_randomness(&self) -> usize {
        1
    }
    fn aux_width(&self) -> usize {
        1
    }
    fn num_aux_values(&self) -> usize {
        1
    }
    fn build_aux_trace(
        &self,
        main: &RowMajorMatrix<Felt>,
        _: &[Felt],
        _: &[Felt],
        challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        assert_eq!(main.height(), ORIGINAL[self.instance]);
        let value = self.aux_value() + challenges[0];
        (RowMajorMatrix::new_col(vec![value; main.height()]), vec![value])
    }

    fn build_aux_trace_with_preprocessed(
        &self,
        main: &RowMajorMatrix<Felt>,
        preprocessed: Option<&RowMajorMatrix<Felt>>,
        air_inputs: &[Felt],
        aux_inputs: &[Felt],
        challenges: &[QuadFelt],
    ) -> (RowMajorMatrix<QuadFelt>, Vec<QuadFelt>) {
        assert_eq!(preprocessed, self.has_setup.then_some(main));
        self.build_aux_trace(main, air_inputs, aux_inputs, challenges)
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        let main = builder.main();
        let local: AB::Expr = main.current_slice()[0].into();
        let next: AB::Expr = main.next_slice()[0].into();
        let (public_local, public_next): (AB::Expr, AB::Expr) = if self.has_setup {
            let public = builder.preprocessed();
            (public.current_slice()[0].into(), public.next_slice()[0].into())
        } else {
            (AB::Expr::ZERO, AB::Expr::ZERO)
        };
        let next_diff = next - public_next;
        let first = builder.public_values()[0];
        let periodic: AB::Expr = builder.periodic_values()[0].into();
        let aux: AB::ExprEF = builder.permutation().current_slice()[0].into();
        let expected: AB::ExprEF = builder.permutation_values()[0].clone().into();
        builder.when_transition().assert_zero(next_diff.exp_u64(self.power));
        builder.when_first_row().assert_eq(local.clone(), first);
        builder.assert_zero(periodic * (local - public_local));
        builder.when_last_row().assert_eq_ext(aux, expected);
    }
}

#[test]
fn mixed_height_blinded_quotient_matches_polynomial_and_authenticated_openings() {
    let mut config = test_config();
    config.pcs = PcsParams::new(3, 1, 2, 1, 1, 5, 1).unwrap();
    let powers = [2, 9, 3, 2];
    let airs = core::array::from_fn::<_, 4, _>(|i| QuotientAir {
        instance: i,
        power: powers[i],
        has_setup: true,
    });
    let order = TraceOrder::from_trace_heights::<Felt, QuadFelt, _>(&airs, &ORIGINAL).unwrap();
    let plan = ProtocolGeometry::<Felt>::blinded::<QuadFelt, _>(
        &airs,
        order,
        &config.pcs,
        BlindingParams { log_h: 2 },
    )
    .unwrap();
    assert_eq!(plan.order.setup_instances(), [1, 2, 0, 3]);
    assert_eq!(plan.commitment_order(), [2, 0, 1, 3]);
    assert_eq!(plan.quotient_bound, 575);

    let setup_rows = airs.each_ref().map(|air| air.preprocessed_trace().unwrap());
    let public_values = setup_rows.each_ref().map(|rows| vec![rows.values[0]]);
    let setup_ldes = plan
        .order
        .setup_instances()
        .into_iter()
        .map(|i| {
            let shift = plan.pcs_max.lde_shift().exp_u64((64 / ORIGINAL[i]) as u64);
            config.dft.coset_lde_batch(setup_rows[i].clone(), 4, shift)
        })
        .collect();
    let setup: Committed<_, _, TestLmcs> =
        Committed::new(config.lmcs.build_aligned_tree(setup_ldes));
    let [main, aux] = [false, true].map(|auxiliary| {
        let ldes = plan
            .positions()
            .map(|position| {
                let i = position.instance;
                let rows = if auxiliary {
                    airs[i]
                        .build_aux_trace(&setup_rows[i], &public_values[i], &[], &[QuadFelt::ZERO])
                        .0
                        .flatten_to_base()
                } else {
                    setup_rows[i].clone()
                };
                let width = rows.width();
                blinded_trace_lde(
                    &config.dft,
                    rows,
                    &plan.airs[i],
                    plan.hiding_coefficients,
                    &mut |limbs| {
                        for (j, slot) in limbs.iter_mut().enumerate() {
                            *slot = airs[i]
                                .mask_coefficient(j / width, usize::from(auxiliary) + j % width);
                        }
                    },
                )
                .unwrap()
            })
            .collect();
        Committed::<_, _, TestLmcs>::new(config.lmcs.build_aligned_tree(ldes))
    });

    let aux_values = airs.each_ref().map(|air| vec![air.aux_value()]);
    let alpha = QuadFelt::new([Felt::TWO, Felt::ONE]);
    let beta = QuadFelt::new([Felt::ONE, Felt::TWO]);
    let evaluator = QuotientEvaluator {
        airs: &airs,
        main: &main,
        aux: &aux,
        preprocessed: Some(&setup),
        public_values: &public_values,
        randomness: &[QuadFelt::ZERO],
        aux_values: &aux_values,
        alpha,
    };
    for position in plan.positions() {
        let i = position.instance;
        let entry = &plan.airs[i];
        let (witness, public) = plan.quotient_sampling_domains(i);
        let values = evaluator.native_evals(position, &witness, &public, QuotientCosets::All);
        let log_size = log2_strict_u8(2 * entry.repeated_height()) + entry.log_quotient_degree();
        let points = TwoAdicSubgroup::<Felt>::new(log_size).points();
        assert_eq!(values.len(), points.len());
        for (&value, point) in values.iter().zip(points) {
            let y = point * entry.pcs_domain().lde_shift();
            assert_eq!(value, airs[i].quotient_at(y.into(), entry.physical_lift(), alpha));
        }
    }

    let grid = plan.aggregate_grid();
    let aggregate = evaluator.aggregate(
        &config.dft,
        beta,
        &grid,
        QuotientCosets::All,
        plan.positions(),
        |position| plan.quotient_sampling_domains(position.instance),
    );
    assert_eq!(aggregate.len(), grid.size());
    for (&value, x) in aggregate.iter().zip(grid.points()) {
        let expected = [2, 0, 1, 3].into_iter().fold(QuadFelt::ZERO, |sum, i| {
            let entry = &plan.airs[i];
            let y = x.exp_u64((64 / entry.repeated_height()) as u64);
            sum * beta + airs[i].quotient_at(y.into(), entry.physical_lift(), alpha)
        });
        assert_eq!(value, expected);
    }
    // The degree-nine constraint contributes degree 287 natively and degree 574 after lifting.
    let coeffs = config.dft.coset_idft_algebra(aggregate.clone(), grid.shift());
    assert_eq!(coeffs.iter().rposition(|c| !c.is_zero()), Some(574));
    // Differential check for the production layout across unequal native degrees and lifts.
    let chunks = plan.reconstruction.quotient_degree();
    let sparse = evaluator.aggregate(
        &config.dft,
        beta,
        &grid,
        QuotientCosets::ReconstructionAndExtra { chunks },
        plan.positions(),
        |position| plan.quotient_sampling_domains(position.instance),
    );
    let expected: Vec<_> = aggregate
        .chunks_exact(2 * chunks)
        .flat_map(|row| row.iter().step_by(2).chain(core::iter::once(&row[1])))
        .copied()
        .collect();
    assert_eq!(sparse, expected);
    let mut draws = 0;
    let quotient = commit_blinded_quotient(&config, sparse, &plan, &mut |limbs| {
        for slot in limbs {
            draws += 1;
            *slot = Felt::from_usize(draws);
        }
    })
    .unwrap();
    // Seven independent chunk masks and one full 128-coefficient DEEP mask (two limbs each).
    assert_eq!(draws, 2 * (7 * 4 + 128));
    assert_eq!(quotient.tree().widths(), [16, 2]);
    let mask_evals = quotient.evals_on_quotient_domain(1, &grid);
    for row in [0, 731] {
        let x = grid.point_at(row as u64);
        for limb in 0..2 {
            let expected: Felt =
                (0..128).map(|k| Felt::from_usize(2 * (7 * 4 + k) + limb + 1)).horner(x);
            assert_eq!(mask_evals.get(row, limb).unwrap(), expected);
        }
    }

    let trees = [setup.tree(), main.tree(), aux.tree(), quotient.tree()];
    let groups = trees.map(|tree| CommitmentGroup {
        public_stride: None,
        root: tree.root(),
        widths: tree.widths(),
        log_height: log2_strict_u8(tree.height()),
    });
    let mut challenger = test_challenger();
    for group in &groups {
        challenger.observe(group.root);
    }
    let mut prover = ProverTranscript::new(challenger.clone());
    let z: QuadFelt = plan.pcs_max.sample_ood_point(&mut prover);
    let omega_l = TwoAdicSubgroup::<Felt>::new(6).generator();
    let points = [z, z * omega_l];
    open_with_channel::<Felt, QuadFelt, TestLmcs, _, _, 2>(
        &config.pcs,
        &config.lmcs,
        &plan.pcs_max,
        points,
        &trees,
        true,
        0,
        &mut prover,
    );
    let (digest, transcript) = prover.finalize();
    let mut verifier = VerifierTranscript::from_data(challenger, &transcript);
    assert_eq!(z, plan.pcs_max.sample_ood_point::<QuadFelt>(&mut verifier));
    let opened = verify_aligned::<Felt, QuadFelt, TestLmcs, _, 2>(
        &config.pcs,
        &config.lmcs,
        &groups,
        &plan.pcs_max,
        points,
        true,
        &mut verifier,
    )
    .unwrap();
    assert_eq!(digest, verifier.finalize().unwrap());

    let mut folded = QuadFelt::ZERO;
    // In private commitment order, pair each AIR with its original-height setup slot.
    for (j, (i, setup)) in [(2, 1), (0, 2), (1, 0), (3, 3)].into_iter().enumerate() {
        let public = &opened[0][setup];
        let main = &opened[1][j];
        let aux = &opened[2][j];
        for (row, &point) in points.iter().enumerate() {
            let y = point.exp_u64((64 / plan.airs[i].repeated_height()) as u64);
            let t = point.exp_u64((64 / ORIGINAL[i]) as u64);
            let v = point.exp_u64(64) - QuadFelt::ONE;
            let p = airs[i].public_column(t);
            assert_eq!(public.get(row, 0).unwrap(), p);
            assert_eq!(main.get(row, 0).unwrap(), p + v * airs[i].mask(y, 0));
            for (limb, constant) in [Felt::from_usize(i + 2), Felt::ONE].into_iter().enumerate() {
                assert_eq!(
                    aux.get(row, limb).unwrap(),
                    QuadFelt::from(constant) + v * airs[i].mask(y, limb + 1)
                );
            }
        }
        let aux_local = row_to_packed_ext::<Felt, QuadFelt>(&aux.row_slice(0).unwrap()).unwrap()[0];
        let t = z.exp_u64((64 / ORIGINAL[i]) as u64);
        let local_diff = main.get(0, 0).unwrap() - public.get(0, 0).unwrap();
        let next_diff = main.get(1, 0).unwrap() - public.get(1, 0).unwrap();
        folded = folded * beta
            + airs[i].folded(t, local_diff, next_diff, aux_local - airs[i].aux_value(), alpha);
    }
    assert_eq!(opened[3].len(), 1);
    let chunks = row_to_packed_ext::<Felt, QuadFelt>(&opened[3][0].row_slice(0).unwrap()).unwrap();
    let q = plan.reconstruction.reconstruct_quotient(z, &chunks);
    assert_eq!(q, coeffs.iter().copied().horner(z));
    assert_eq!(folded, (z.exp_u64(64) - QuadFelt::ONE) * q);
}
