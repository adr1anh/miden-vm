//! Coefficient decomposition of the blinded quotient on the original reconstruction cosets.

use alloc::vec::Vec;

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use thiserror::Error;

use super::commit_chunks_with_deep_mask;
use crate::{
    StarkConfig,
    domain::{Coset, EvaluationDomain},
    protocol::ProtocolGeometry,
    prover::commit::{Committed, coefficient_lde},
};

/// Encode the D reconstruction cosets and one supplementary coset, then commit the chunks and R.
pub(crate) fn commit_blinded_quotient<F, EF, SC>(
    config: &SC,
    aggregate_evals: Vec<EF>,
    plan: &ProtocolGeometry<F>,
    fill_random: &mut dyn FnMut(&mut [F]),
) -> Result<Committed<F, RowMajorMatrix<F>, SC::Lmcs>, BlindedQuotientError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let d = plan.reconstruction.quotient_degree();
    assert_eq!(aggregate_evals.len(), (d + 1) * plan.reconstruction.trace_height());
    let base_width = d.checked_mul(EF::DIMENSION).ok_or(BlindedQuotientError::MatrixTooLarge)?;
    plan.pcs_max
        .lde_height()
        .checked_mul(base_width)
        .filter(|&len| core::alloc::Layout::array::<F>(len).is_ok())
        .ok_or(BlindedQuotientError::MatrixTooLarge)?;

    let samples = RowMajorMatrix::new(aggregate_evals, d + 1);
    let chunks = blinded_chunk_coefficients(
        config.dft(),
        samples,
        &plan.reconstruction,
        plan.quotient_bound,
        plan.hiding_coefficients,
        fill_random,
    )?;
    let base = <EF as BasedVectorSpace<F>>::flatten_to_base(chunks.values);
    let lde = coefficient_lde(config.dft(), RowMajorMatrix::new(base, base_width), &plan.pcs_max);
    Ok(commit_chunks_with_deep_mask::<F, EF, SC>(
        config,
        lde,
        &plan.pcs_max,
        fill_random,
    ))
}

/// Pack the even cosets of the doubled grid and its first odd coset in place.
pub(super) fn select_quotient_cosets<EF: p3_field::Field>(
    mut evaluations: Vec<EF>,
    d: usize,
) -> RowMajorMatrix<EF> {
    let l = evaluations.len() / (2 * d);
    for k in 0..l {
        let src = k * (2 * d);
        let dst = k * (d + 1);
        let extra = evaluations[src + 1];
        for j in 0..d {
            evaluations[dst + j] = evaluations[src + 2 * j];
        }
        evaluations[dst + d] = extra;
    }
    evaluations.truncate(l * (d + 1));
    RowMajorMatrix::new(evaluations, d + 1)
}

/// Write Q(X) = sum_k X^k A_k(X^L). A length-L inverse transform on the coset sH_L
/// gives s^k A_k(s^L). The divided difference at all D+1 nodes is the leading coefficient
/// of A_k. This is exactly coefficient k of Q div P for P = product_j (X^L - a_j).
fn blinded_chunk_coefficients<F, EF, Dft>(
    dft: &Dft,
    samples: RowMajorMatrix<EF>,
    reconstruction: &EvaluationDomain<F>,
    quotient_bound: usize,
    hiding_coefficients: usize,
    fill_random: &mut dyn FnMut(&mut [F]),
) -> Result<RowMajorMatrix<EF>, BlindedQuotientError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    Dft: TwoAdicSubgroupDft<F>,
{
    let l = reconstruction.trace_height();
    let d = reconstruction.quotient_degree();
    let dl = reconstruction.size();
    assert_eq!(samples.width, d + 1);
    assert_eq!(samples.values.len(), l * (d + 1));
    debug_assert!((dl + 1..=dl + l).contains(&quotient_bound));
    let basis = reconstruction.recomposition_inputs();
    let extra_shift =
        reconstruction.shift() * F::two_adic_generator(usize::from(reconstruction.log_size()) + 1);
    let extra_node = extra_shift.exp_u64(l as u64);
    let inv_p = (extra_node.exp_u64(d as u64) - basis.first_shift.exp_u64(d as u64)).inverse();
    let nodes: Vec<_> = basis
        .shift_ratio
        .powers()
        .take(d)
        .map(|p| {
            let node = basis.first_shift * p;
            let weight = basis.first_weight * p;
            (node, weight, weight / (extra_node - node))
        })
        .collect();
    let inv_shifts: Vec<_> = reconstruction
        .generator()
        .inverse()
        .shifted_powers(reconstruction.shift_inverse())
        .take(d)
        .chain(core::iter::once(extra_shift.inverse()))
        .collect();
    let mut factors = alloc::vec![F::ONE; d + 1];
    let mut residues = dft.idft_algebra_batch(samples);
    let mut excessive_degree = None;
    for (k, row) in residues.rows_mut().enumerate() {
        for ((value, factor), &inv_shift) in row.iter_mut().zip(&mut factors).zip(&inv_shifts) {
            *value *= *factor;
            *factor *= inv_shift;
        }
        let (extra, original) = row.split_last_mut().expect("one supplementary coset");
        let correction: EF = original.iter().zip(&nodes).map(|(&r, &(_, _, c))| r * c).sum();
        *extra = *extra * inv_p - correction;
        if dl + k >= quotient_bound && *extra != EF::ZERO {
            excessive_degree = Some(dl + k);
        }
    }
    if let Some(degree) = excessive_degree {
        return Err(BlindedQuotientError::DegreeTooHigh { degree, bound: quotient_bound });
    }

    // The last mask solves sum_j weight_j u_j = Q div P. Every other u_j is independent.
    let mut chunks = RowMajorMatrix::new(EF::zero_vec(2 * dl), d);
    let (low, high) = chunks.values.split_at_mut(dl);
    let independent_width = d - 1;
    let mut limbs = F::zero_vec(hiding_coefficients * independent_width * EF::DIMENSION);
    if !limbs.is_empty() {
        fill_random(&mut limbs);
    }
    let masks = EF::reconstitute_from_base(limbs);
    let last_weight_inv = nodes[d - 1].1.inverse();
    for (k, ((lo, hi), row)) in low
        .chunks_exact_mut(d)
        .zip(high.chunks_exact_mut(d))
        .zip(residues.row_slices())
        .enumerate()
    {
        let (last, independent) = hi.split_last_mut().expect("D is positive");
        if k < hiding_coefficients {
            let start = k * independent_width;
            independent.copy_from_slice(&masks[start..start + independent_width]);
        }
        let weighted: EF = independent.iter().zip(&nodes).map(|(&u, &(_, c, _))| u * c).sum();
        *last = (row[d] - weighted) * last_weight_inv;
        for (((slot, &residue), &update), &(node, ..)) in
            lo.iter_mut().zip(row).zip(hi.iter()).zip(&nodes)
        {
            *slot = residue - update * node;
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

    use p3_dft::Radix2DitParallel;
    use p3_field::{HornerIter, PrimeCharacteristicRing};
    use p3_matrix::dense::RowMajorMatrix;

    use super::*;
    use crate::{
        domain::Coset,
        testing::{
            canonical_domain,
            configs::goldilocks_poseidon2::{Felt, QuadFelt},
        },
    };

    /// For V_j = X^L − a_j, the jth chunk is Q mod V_j + V_j u_j. Its Lagrange selector
    /// times V_j is c_j P, where P is the vanishing polynomial of the whole DL-point grid.
    /// Setting Σ c_j u_j to the quotient of Q by P thus recovers Q everywhere.
    fn reference_chunks<F: TwoAdicField, EF: ExtensionField<F>>(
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
            for ((slot, &update), &(node, _)) in
                remainders.iter_mut().zip(updates.iter()).zip(&nodes)
            {
                let remainder: EF = coeffs.iter().skip(k).step_by(l).copied().horner(node);
                *slot = remainder - update * node;
            }
        }
        Ok(chunks)
    }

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
            for degree in [l - 1, dl - 1, dl, dl + l - 1] {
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
                    let bound = (degree + 1).max(dl + 1);
                    let mut fill = |limbs: &mut [Felt]| {
                        for limb in limbs {
                            *limb = Felt::from_usize(seed + draws);
                            draws += 1;
                        }
                    };
                    let dft = Radix2DitParallel::default();
                    let evals = dft.coset_dft_algebra(coeffs.clone(), reconstruction.shift());
                    let chunks = blinded_chunk_coefficients(
                        &dft,
                        select_quotient_cosets(evals, d),
                        &reconstruction,
                        bound,
                        h,
                        &mut fill,
                    )
                    .unwrap();
                    assert_eq!(draws, (d - 1) * h * 2);
                    let mut n = 0;
                    let expected =
                        reference_chunks(&coeffs, &reconstruction, bound, h, &mut |limbs| {
                            for limb in limbs {
                                *limb = Felt::from_usize(seed + n);
                                n += 1;
                            }
                        })
                        .unwrap();
                    assert_eq!(chunks, expected);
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
        let dft = Radix2DitParallel::default();
        let evals = dft.coset_dft_algebra(coeffs, reconstruction.shift());
        let result = blinded_chunk_coefficients(
            &dft,
            select_quotient_cosets(evals, 2),
            &reconstruction,
            10,
            1,
            &mut |_| panic!("invalid degree must not consume randomness"),
        );
        assert!(matches!(
            result,
            Err(BlindedQuotientError::DegreeTooHigh { degree: 11, bound: 10 })
        ));
    }
}
