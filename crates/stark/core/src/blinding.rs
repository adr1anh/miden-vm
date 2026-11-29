//! Witness and quotient domains for a batch of blinded traces.

use alloc::vec::Vec;

use p3_challenger::CanObserve;
use p3_field::{Field, TwoAdicField};
use thiserror::Error;

use crate::{
    air::{LiftedAir, log2_strict_u8},
    domain::{DomainError, EvaluationDomain, LiftedDomain, log_quotient_degree},
    order::{ShapeError, TraceOrder},
    pcs::params::PcsParams,
};

/// The caller's coefficient budget for each private witness and independent quotient mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlindingParams {
    /// Base-two logarithm of the number of independent coefficients in each mask.
    pub log_h: u8,
}

impl BlindingParams {
    /// Compute the row count after physical repetition for an original power-of-two
    /// trace and the AIR's log quotient degree. Resource estimates can use this
    /// before allocating the witness. Invalid heights and arithmetic overflow return
    /// `None`; the full planner also checks the field and PCS domain limits.
    pub fn repeated_height(self, original_height: usize, log_quotient_degree: u8) -> Option<usize> {
        if original_height < 2 || !original_height.is_power_of_two() {
            return None;
        }
        let h = 1usize.checked_shl(self.log_h.into())?;
        repeated_shape(original_height, log_quotient_degree, h).map(|(height, _)| height)
    }

    /// Bind the profile even when two budgets induce the same commitment geometry.
    pub(crate) fn observe<F: Field, C: CanObserve<F>>(self, challenger: &mut C) {
        challenger.observe(F::from_u32(u32::from_be_bytes(*b"BLND")));
        challenger.observe(F::from_u8(self.log_h));
    }
}

/// Geometry for one AIR. The PCS trace subgroup has order `2M`, where `M` is the
/// number of rows after physical repetition of the original `N`-row trace.
#[derive(Debug)]
pub(crate) struct AirBlindingPlan<F: TwoAdicField> {
    original_height: usize,
    log_quotient_degree: u8,
    hiding_coefficients: usize,
    quotient_excess: usize,
    pcs_domain: LiftedDomain<F>,
}

impl<F: TwoAdicField> AirBlindingPlan<F> {
    pub(crate) fn original_height(&self) -> usize {
        self.original_height
    }

    pub(crate) fn repeated_height(&self) -> usize {
        self.pcs_domain.trace_height() / 2
    }

    pub(crate) fn physical_lift(&self) -> usize {
        self.repeated_height() / self.original_height
    }

    pub(crate) fn log_quotient_degree(&self) -> u8 {
        self.log_quotient_degree
    }

    pub(crate) fn hiding_coefficients(&self) -> usize {
        self.hiding_coefficients
    }

    /// The honest quotient has degree strictly below `D * M + quotient_excess`.
    pub(crate) fn quotient_excess(&self) -> usize {
        self.quotient_excess
    }

    pub(crate) fn pcs_domain(&self) -> &LiftedDomain<F> {
        &self.pcs_domain
    }
}

#[derive(Debug)]
pub(crate) struct BlindingPlan<F: TwoAdicField> {
    /// Entries indexed by the original statement's AIR index.
    pub(crate) airs: Vec<AirBlindingPlan<F>>,
    pub(crate) pcs_max: LiftedDomain<F>,
    /// The D cosets of height L defining the verifier's quotient reconstruction.
    pub(crate) reconstruction: EvaluationDomain<F>,
    /// The honestly aggregated quotient has degree strictly below this bound.
    pub(crate) quotient_bound: usize,
    /// Instance indices sorted by (repeated height, instance index).
    pub(crate) commitment_order: Vec<usize>,
}

impl<F: TwoAdicField> BlindingPlan<F> {
    /// Size the physical lifts for a supplied mask budget `h = 2^log_h`.
    /// `original_order` must describe the same AIRs, in the same instance order.
    pub(crate) fn new<EF, A: LiftedAir<F, EF>>(
        airs: &[A],
        original_order: &TraceOrder,
        log_h: u8,
        pcs_params: &PcsParams,
    ) -> Result<Self, BlindingPlanError> {
        if airs.len() != original_order.log_heights().len() {
            return Err(ShapeError::TraceCountMismatch {
                airs: airs.len(),
                heights: original_order.log_heights().len(),
            }
            .into());
        }

        let hiding_coefficients = 1usize
            .checked_shl(u32::from(log_h))
            .ok_or(BlindingPlanError::MaskSizeOverflow { log_h })?;
        let log_blowup = pcs_params.log_blowup();
        let mut shapes = Vec::with_capacity(airs.len());
        for (index, (air, &log_n)) in airs.iter().zip(original_order.log_heights()).enumerate() {
            let log_d = log_quotient_degree::<F, EF, A>(air);
            if log_d > log_blowup {
                return Err(DomainError::ConstraintDegreeTooHigh {
                    log_quotient: log_d,
                    log_blowup,
                }
                .into());
            }
            let n = 1usize << log_n;
            let (repeated_height, excess) = repeated_shape(n, log_d, hiding_coefficients)
                .ok_or(BlindingPlanError::LiftOverflow { air: index })?;
            // Compute log(2M) before materializing 2M. try_canonical checks host and field size.
            shapes.push((n, log_d, log2_strict_u8(repeated_height) + 1, excess));
        }

        let max_log_capacity = shapes
            .iter()
            .map(|&(_, _, log_capacity, _)| log_capacity)
            .max()
            .expect("TraceOrder requires at least one AIR");
        let pcs_max = LiftedDomain::try_canonical(max_log_capacity, log_blowup)?;
        // Both views have the same LDE order and canonical shift. AIR rotations use L
        // while PCS interpolation and FRI use coefficient capacity 2L.
        let air_max = LiftedDomain::try_canonical(max_log_capacity - 1, log_blowup + 1)?;
        let mut airs = Vec::with_capacity(shapes.len());
        let mut max_log_degree = 0;
        let mut quotient_bound = 0;
        for (original_height, log_quotient_degree, log_capacity, quotient_excess) in shapes {
            let pcs_domain = pcs_max.try_sub_domain(log_capacity)?;
            let entry = AirBlindingPlan {
                original_height,
                log_quotient_degree,
                hiding_coefficients,
                quotient_excess,
                pcs_domain,
            };
            let repeated_height = entry.repeated_height();
            let virtual_lift = air_max.trace_height() / repeated_height;
            // Q_i has degree at most D_i M_i + Δ_i − 1. Composing with X^ℓ_i
            // multiplies its degree by ℓ_i. All sizes below fit the validated 2BL
            // domain because Δ_i ≤ M_i and D_i ≤ B.
            let native_degree =
                (repeated_height << log_quotient_degree) + entry.quotient_excess() - 1;
            quotient_bound = quotient_bound.max(native_degree * virtual_lift + 1);
            max_log_degree = max_log_degree.max(log_quotient_degree);
            airs.push(entry);
        }
        let mut commitment_order: Vec<_> = (0..airs.len()).collect();
        commitment_order.sort_unstable_by_key(|&i| (airs[i].repeated_height(), i));
        Ok(Self {
            airs,
            pcs_max,
            reconstruction: air_max.evaluation_domain(max_log_degree),
            quotient_bound,
            commitment_order,
        })
    }

    /// All 2DL samples used by the prover's aggregate coset IFFT.
    pub(crate) fn aggregate_grid(&self) -> EvaluationDomain<F> {
        self.reconstruction
            .lifted()
            .evaluation_domain(self.reconstruction.log_quotient_degree() + 1)
    }
}

/// Under the degree envelope of at most D+1 full-degree factors and one lifted
/// transition factor, the quotient's excess coefficient count is
/// Δ = (D+1)(h−1) + 1 + m. We need Δ ≤ mN. After moving m to the right hand side,
/// rounding up by N−1 gives the least admissible lift before power-of-two rounding.
fn repeated_shape(n: usize, log_d: u8, h: usize) -> Option<(usize, usize)> {
    let d = 1usize.checked_shl(u32::from(log_d))?;
    let a = (d + 1).checked_mul(h - 1)?.checked_add(1)?;
    let m = a.div_ceil(n - 1).checked_next_power_of_two()?;
    Some((m.checked_mul(n)?, a.checked_add(m)?))
}

#[derive(Debug, Error)]
pub enum BlindingPlanError {
    #[error(transparent)]
    Shape(#[from] ShapeError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error("mask coefficient count 2^{log_h} does not fit in usize")]
    MaskSizeOverflow { log_h: u8 },
    #[error("blinded trace sizing overflows usize for AIR {air}")]
    LiftOverflow { air: usize },
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::testing::{
        configs::goldilocks_poseidon2::{Felt, QuadFelt},
        params::TEST_PCS_PARAMS,
        test_per_air_degree::PowerAir,
    };

    #[test]
    fn one_coefficient_mask_fits_the_smallest_trace() {
        let airs = [PowerAir { power: 9 }];
        let order = TraceOrder::from_log_heights::<Felt, QuadFelt, _>(&airs, vec![1]).unwrap();
        let plan =
            BlindingPlan::<Felt>::new::<QuadFelt, _>(&airs, &order, 0, &TEST_PCS_PARAMS).unwrap();
        let air = &plan.airs[0];
        assert_eq!(air.hiding_coefficients(), 1);
        assert_eq!(air.physical_lift(), 1);
        assert_eq!(air.repeated_height(), 2);
        assert_eq!(air.quotient_excess(), 2);
        assert_eq!(BlindingParams { log_h: 0 }.repeated_height(2, 3), Some(air.repeated_height()));
    }

    #[test]
    fn invalid_sizes_are_rejected_before_encoding() {
        let params = BlindingParams { log_h: 2 };
        for invalid_height in [0, 1, 3] {
            assert_eq!(params.repeated_height(invalid_height, 1), None);
        }
        assert_eq!(params.repeated_height(8, 3), Some(32));
        assert_eq!(params.repeated_height(8, u8::MAX), None);
        assert_eq!(BlindingParams { log_h: u8::MAX }.repeated_height(8, 3), None);
        let airs = [PowerAir { power: 9 }];
        let order = TraceOrder::from_log_heights::<Felt, QuadFelt, _>(&airs, vec![3]).unwrap();
        let plan = |log_h, params: &PcsParams| {
            BlindingPlan::<Felt>::new::<QuadFelt, _>(&airs, &order, log_h, params)
        };
        assert!(matches!(
            BlindingPlan::<Felt>::new::<QuadFelt, _>(&airs[..0], &order, 0, &TEST_PCS_PARAMS),
            Err(BlindingPlanError::Shape(ShapeError::TraceCountMismatch { .. }))
        ));
        assert!(matches!(
            plan(0, &PcsParams { log_blowup: 2, ..TEST_PCS_PARAMS }),
            Err(BlindingPlanError::Domain(DomainError::ConstraintDegreeTooHigh { .. }))
        ));
        assert!(matches!(
            plan(u8::MAX, &TEST_PCS_PARAMS),
            Err(BlindingPlanError::MaskSizeOverflow { .. })
        ));
        assert!(matches!(
            plan((usize::BITS - 1) as u8, &TEST_PCS_PARAMS),
            Err(BlindingPlanError::LiftOverflow { air: 0 })
        ));

        // The original N*B domain fits, but the doubled witness capacity exceeds the bound.
        let max_log = Felt::TWO_ADICITY.min(usize::BITS as usize - 1);
        let log_n = max_log as u8 - TEST_PCS_PARAMS.log_blowup();
        let order = TraceOrder::from_log_heights::<Felt, QuadFelt, _>(&airs, vec![log_n]).unwrap();
        assert!(matches!(
            BlindingPlan::<Felt>::new::<QuadFelt, _>(&airs, &order, 0, &TEST_PCS_PARAMS),
            Err(BlindingPlanError::Domain(DomainError::LdeOrderTooLarge { .. }))
        ));
    }
}
