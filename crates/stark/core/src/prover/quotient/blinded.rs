//! Coefficient decomposition of the blinded quotient on the original reconstruction cosets.

use alloc::vec::Vec;

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{BasedVectorSpace, ExtensionField, HornerIter, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use thiserror::Error;

use super::commit_chunks_with_deep_mask;
use crate::{
    StarkConfig,
    blinding::BlindingPlan,
    domain::{Coset, EvaluationDomain},
    prover::commit::Committed,
};

/// Interpolate the full doubled grid, encode D correlated chunks, and commit an independent R.
pub(crate) fn commit_blinded_quotient<F, EF, SC>(
    config: &SC,
    aggregate_evals: Vec<EF>,
    plan: &BlindingPlan<F>,
    fill_random: &mut dyn FnMut(&mut [F]),
) -> Result<Committed<F, RowMajorMatrix<F>, SC::Lmcs>, BlindedQuotientError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let aggregate_grid = plan.aggregate_grid();
    assert_eq!(aggregate_grid.size(), aggregate_evals.len());
    let base_width = plan
        .reconstruction
        .quotient_degree()
        .checked_mul(EF::DIMENSION)
        .ok_or(BlindedQuotientError::MatrixTooLarge)?;
    let lde_len = plan
        .pcs_max
        .lde_height()
        .checked_mul(base_width)
        .filter(|&len| core::alloc::Layout::array::<F>(len).is_ok())
        .ok_or(BlindedQuotientError::MatrixTooLarge)?;

    let coeffs = config.dft().coset_idft_algebra(aggregate_evals, aggregate_grid.shift());
    let chunks = blinded_chunk_coefficients(
        &coeffs,
        &plan.reconstruction,
        plan.quotient_bound,
        plan.airs[0].hiding_coefficients(),
        fill_random,
    )?;
    drop(coeffs);
    let mut base = <EF as BasedVectorSpace<F>>::flatten_to_base(chunks.values);
    base.resize(lde_len, F::ZERO);
    let lde = config
        .dft()
        .coset_dft_batch(RowMajorMatrix::new(base, base_width), plan.pcs_max.lde_shift());
    Ok(commit_chunks_with_deep_mask::<F, EF, SC>(
        config,
        lde,
        &plan.pcs_max,
        fill_random,
    ))
}

/// For V_j = X^L − a_j, the jth chunk is Q mod V_j + V_j u_j. Its Lagrange selector
/// times V_j is c_j P, where P is the vanishing polynomial of the whole DL-point grid.
/// Setting Σ c_j u_j to the quotient of Q by P thus recovers Q everywhere.
fn blinded_chunk_coefficients<F: TwoAdicField, EF: ExtensionField<F>>(
    coeffs: &[EF],
    reconstruction: &EvaluationDomain<F>,
    quotient_bound: usize,
    hiding_coefficients: usize,
    fill_random: &mut dyn FnMut(&mut [F]),
) -> Result<RowMajorMatrix<EF>, BlindedQuotientError> {
    let l = reconstruction.trace_height();
    let d = reconstruction.quotient_degree();
    let dl = reconstruction.size();
    assert_eq!(dl.checked_mul(2), Some(coeffs.len()));
    assert!(quotient_bound <= dl + l && (1..=l).contains(&hiding_coefficients));
    if let Some(index) = coeffs[quotient_bound..].iter().rposition(|c| *c != EF::ZERO) {
        return Err(BlindedQuotientError::DegreeTooHigh {
            degree: quotient_bound + index,
            bound: quotient_bound,
        });
    }
    let mut chunks = RowMajorMatrix::new(EF::zero_vec(coeffs.len()), d);
    let coeffs = &coeffs[..quotient_bound];
    let basis = reconstruction.recomposition_inputs();
    // a_j = a_0 ζ^j and c_j = 1/(D a_j^(D−1)) = c_0 ζ^j.
    let nodes: Vec<_> = basis
        .shift_ratio
        .powers()
        .take(d)
        .map(|power| (basis.first_shift * power, basis.first_weight * power))
        .collect();
    let last_weight_inv = nodes[d - 1].1.inverse();

    let independent_width = d - 1;
    let mut limbs = F::zero_vec(hiding_coefficients * independent_width * EF::DIMENSION);
    if !limbs.is_empty() {
        fill_random(&mut limbs);
    }
    let masks = EF::reconstitute_from_base(limbs);
    let (low, high) = chunks.values.split_at_mut(dl);
    for (k, (remainders, updates)) in
        low.chunks_exact_mut(d).zip(high.chunks_exact_mut(d)).enumerate()
    {
        let (last, independent) = updates.split_last_mut().expect("D is positive");
        if k < hiding_coefficients {
            let start = k * independent_width;
            independent.copy_from_slice(&masks[start..start + independent_width]);
        }
        // P = X^(DL) − γ^(DL) and deg Q < (D+1)L ≤ 2DL, so the high slice is Q div P.
        let tail = coeffs.get(dl + k).copied().unwrap_or(EF::ZERO);
        let weighted: EF = independent.iter().zip(&nodes).map(|(&u, &(_, c))| u * c).sum();
        *last = (tail - weighted) * last_weight_inv;
        for ((slot, &update), &(node, _)) in remainders.iter_mut().zip(updates.iter()).zip(&nodes) {
            let remainder: EF = coeffs.iter().skip(k).step_by(l).copied().horner(node);
            *slot = remainder - update * node;
        }
    }
    Ok(chunks)
}

/// The computed quotient cannot be encoded within the selected bounds.
#[derive(Debug, Error)]
pub enum BlindedQuotientError {
    #[error("blinded quotient has degree {degree}, expected degree less than {bound}")]
    DegreeTooHigh { degree: usize, bound: usize },
    #[error("blinded quotient LDE exceeds the allocation limit")]
    MatrixTooLarge,
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use p3_field::{HornerIter, PrimeCharacteristicRing};
    use p3_matrix::dense::RowMajorMatrix;

    use super::{BlindedQuotientError, blinded_chunk_coefficients};
    use crate::{
        domain::Coset,
        testing::{
            canonical_domain,
            configs::goldilocks_poseidon2::{Felt, QuadFelt},
        },
    };

    fn chunk_value(chunks: &RowMajorMatrix<QuadFelt>, j: usize, x: QuadFelt) -> QuadFelt {
        chunks.row_slices().map(|row| row[j]).horner(x)
    }

    #[test]
    fn correlated_chunks_preserve_quotient_on_and_away_from_nodes() {
        let l = 4;
        let h = 2;
        let air_domain = canonical_domain::<Felt>(2, 4);
        for log_d in [0, 1, 3] {
            let reconstruction = air_domain.evaluation_domain(log_d);
            let d = reconstruction.quotient_degree();
            let dl = reconstruction.size();
            for degree in [l - 1, dl, dl + l - 1] {
                let mut coeffs = vec![QuadFelt::ZERO; 2 * dl];
                coeffs[degree] = QuadFelt::ONE;
                if degree != dl {
                    for (i, coefficient) in coeffs[..degree].iter_mut().enumerate() {
                        *coefficient =
                            QuadFelt::new([Felt::from_usize(2 * i + 1), Felt::from_usize(i + 3)]);
                    }
                }
                let [first, second] = [3, 11].map(|seed| {
                    let mut draws = 0;
                    let chunks = blinded_chunk_coefficients(
                        &coeffs,
                        &reconstruction,
                        degree + 1,
                        h,
                        &mut |limbs| {
                            for limb in limbs {
                                *limb = Felt::from_usize(seed + draws);
                                draws += 1;
                            }
                        },
                    )
                    .unwrap();
                    assert_eq!(draws, (d - 1) * h * 2);
                    chunks
                });
                assert_eq!(first == second, d == 1);
                for chunks in [&first, &second] {
                    for (i, x) in reconstruction.points().into_iter().enumerate() {
                        let x = QuadFelt::from(x);
                        let reference: QuadFelt = coeffs.iter().copied().horner(x);
                        assert_eq!(chunk_value(chunks, i % d, x), reference);
                    }
                    for z in [
                        QuadFelt::new([Felt::ONE, Felt::TWO]),
                        QuadFelt::new([Felt::from_u8(19), Felt::ONE]),
                    ] {
                        let opened: Vec<_> = (0..d).map(|j| chunk_value(chunks, j, z)).collect();
                        let reference: QuadFelt = coeffs.iter().copied().horner(z);
                        assert_eq!(reconstruction.reconstruct_quotient(z, &opened), reference);
                    }
                }
            }
        }
    }

    #[test]
    fn rejects_nonzero_tail_before_sampling_masks() {
        let reconstruction = canonical_domain::<Felt>(2, 4).evaluation_domain(1);
        let mut coeffs = vec![QuadFelt::ZERO; 2 * reconstruction.size()];
        coeffs[11] = QuadFelt::ONE;
        let result = blinded_chunk_coefficients(&coeffs, &reconstruction, 10, 1, &mut |_| {
            panic!("invalid degree must not consume randomness")
        });
        assert!(matches!(
            result,
            Err(BlindedQuotientError::DegreeTooHigh { degree: 11, bound: 10 })
        ));
    }
}
