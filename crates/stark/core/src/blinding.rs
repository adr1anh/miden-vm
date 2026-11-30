//! Witness and quotient domains for a batch of blinded traces.

use alloc::vec::Vec;

use p3_challenger::CanObserve;
use p3_field::{Field, TwoAdicField};
use thiserror::Error;

use crate::{
    air::{LiftedAir, log2_strict_u8},
    domain::{
        DomainError, EvaluationDomain, LiftedDomain, checked_log_lde_height, log_quotient_degree,
    },
    order::{ShapeError, TraceOrder},
    pcs::params::PcsParams,
};

/// The caller's coefficient budget for each private witness and independent quotient mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlindingParams {
    /// Base-two logarithm of the coefficient count per witness mask and per independent
    /// quotient-chunk mask. The DEEP mask uses the full batch PCS coefficient capacity.
    pub log_h: u8,
}

impl BlindingParams {
    /// Compute the row count after physical repetition for an original power-of-two
    /// trace and the AIR's log quotient degree. Resource estimates can use this
    /// before allocating the witness. Invalid heights and arithmetic overflow return
    /// `None`; the full planner also checks the field and PCS domain limits.
    pub fn repeated_height(self, original_height: usize, log_quotient_degree: u8) -> Option<usize> {
        let h = self.hiding_coefficients().ok()?;
        repeated_shape(original_height, log_quotient_degree, h).map(|(height, _)| height)
    }

    fn hiding_coefficients(self) -> Result<usize, BlindingPlanError> {
        1usize
            .checked_shl(self.log_h.into())
            .ok_or(BlindingPlanError::MaskSizeOverflow { log_h: self.log_h })
    }

    /// Bind the profile even when two budgets induce the same commitment geometry.
    pub(crate) fn observe<F: Field, C: CanObserve<F>>(self, challenger: &mut C) {
        challenger.observe(F::from_u32(u32::from_be_bytes(*b"BLND")));
        challenger.observe(F::from_u8(self.log_h));
    }
}

/// Numerical limits shared by proof planning and preallocation estimates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlindingSizing {
    hiding_coefficients: usize,
    log_blowup: u8,
    two_adicity: usize,
}

pub(crate) struct BlindedAirSize {
    original_height: usize,
    log_quotient_degree: u8,
    pub(crate) log_capacity: u8,
    quotient_excess: usize,
}

impl BlindingSizing {
    pub(crate) fn new<F: TwoAdicField>(
        blinding: BlindingParams,
        pcs: &PcsParams,
    ) -> Result<Self, BlindingPlanError> {
        let hiding_coefficients = blinding.hiding_coefficients()?;
        let log_blowup = pcs.log_blowup();
        checked_log_lde_height(0, log_blowup, F::TWO_ADICITY)?;
        Ok(Self {
            hiding_coefficients,
            log_blowup,
            two_adicity: F::TWO_ADICITY,
        })
    }

    pub(crate) fn log_quotient_degree<F: Field, EF, A: LiftedAir<F, EF>>(
        &self,
        air: &A,
    ) -> Result<u8, DomainError> {
        let log_quotient = log_quotient_degree::<F, EF, A>(air);
        if log_quotient > self.log_blowup {
            return Err(DomainError::ConstraintDegreeTooHigh {
                log_quotient,
                log_blowup: self.log_blowup,
            });
        }
        Ok(log_quotient)
    }

    /// Size the PCS coefficient capacity 2M and the excess above D·M quotient coefficients.
    pub(crate) fn air_size(
        &self,
        index: usize,
        original_height: usize,
        log_quotient_degree: u8,
    ) -> Result<BlindedAirSize, BlindingPlanError> {
        let (repeated_height, quotient_excess) =
            repeated_shape(original_height, log_quotient_degree, self.hiding_coefficients)
                .ok_or(BlindingPlanError::LiftOverflow { air: index })?;
        let log_capacity = log2_strict_u8(repeated_height) + 1;
        checked_log_lde_height(log_capacity, self.log_blowup, self.two_adicity)?;
        Ok(BlindedAirSize {
            original_height,
            log_quotient_degree,
            log_capacity,
            quotient_excess,
        })
    }
}

/// Geometry for one AIR. The PCS trace subgroup has order `2M`, where `M` is the
/// number of rows after physical repetition of the original `N`-row trace.
#[derive(Debug)]
pub(crate) struct AirBlindingPlan<F: TwoAdicField> {
    original_height: usize,
    log_quotient_degree: u8,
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

    pub(crate) fn pcs_domain(&self) -> &LiftedDomain<F> {
        &self.pcs_domain
    }
}

#[derive(Debug)]
pub(crate) struct BlindingPlan<F: TwoAdicField> {
    /// Entries indexed by the original statement's AIR index.
    pub(crate) airs: Vec<AirBlindingPlan<F>>,
    /// Coefficients per witness mask and per independent quotient mask in this batch.
    pub(crate) hiding_coefficients: usize,
    pub(crate) pcs_max: LiftedDomain<F>,
    /// The D cosets of height L defining the verifier's quotient reconstruction.
    pub(crate) reconstruction: EvaluationDomain<F>,
    /// The honestly aggregated quotient has degree strictly below this bound.
    pub(crate) quotient_bound: usize,
    /// Instance indices sorted by (repeated height, instance index).
    pub(crate) commitment_order: Vec<u8>,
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

        let sizing = BlindingSizing::new::<F>(BlindingParams { log_h }, pcs_params)?;
        let log_blowup = pcs_params.log_blowup();
        let mut shapes = Vec::with_capacity(airs.len());
        for (index, (air, &log_n)) in airs.iter().zip(original_order.log_heights()).enumerate() {
            let log_d = sizing.log_quotient_degree::<F, EF, A>(air)?;
            shapes.push(sizing.air_size(index, 1usize << log_n, log_d)?);
        }

        let max_log_capacity = shapes
            .iter()
            .map(|shape| shape.log_capacity)
            .max()
            .expect("TraceOrder requires at least one AIR");
        let pcs_max = LiftedDomain::try_canonical(max_log_capacity, log_blowup)?;
        // Both views have the same LDE order and canonical shift. AIR rotations use L
        // while PCS interpolation and FRI use coefficient capacity 2L.
        let air_max = LiftedDomain::try_canonical(max_log_capacity - 1, log_blowup + 1)?;
        let mut airs = Vec::with_capacity(shapes.len());
        let mut max_log_degree = 0;
        let mut quotient_bound = 0;
        for BlindedAirSize {
            original_height,
            log_quotient_degree,
            log_capacity,
            quotient_excess,
        } in shapes
        {
            let pcs_domain = pcs_max.try_sub_domain(log_capacity)?;
            let entry = AirBlindingPlan {
                original_height,
                log_quotient_degree,
                pcs_domain,
            };
            let repeated_height = entry.repeated_height();
            let virtual_lift = air_max.trace_height() / repeated_height;
            // Q_i has degree at most D_i M_i + Δ_i − 1. Composing with X^ℓ_i
            // multiplies its degree by ℓ_i. All sizes below fit the validated 2BL
            // domain because Δ_i ≤ M_i and D_i ≤ B.
            let native_degree = (repeated_height << log_quotient_degree) + quotient_excess - 1;
            quotient_bound = quotient_bound.max(native_degree * virtual_lift + 1);
            max_log_degree = max_log_degree.max(log_quotient_degree);
            airs.push(entry);
        }
        let mut commitment_order = original_order.instance_indices().to_vec();
        commitment_order.sort_unstable_by_key(|&i| (airs[usize::from(i)].repeated_height(), i));
        Ok(Self {
            airs,
            hiding_coefficients: sizing.hiding_coefficients,
            pcs_max,
            reconstruction: air_max.evaluation_domain(max_log_degree),
            quotient_bound,
            commitment_order,
        })
    }

    /// The witness grid has `2 Dᵢ Mᵢ` points. Raising each point to the physical lift
    /// `mᵢ = Mᵢ / Nᵢ` gives the `2 Dᵢ Nᵢ`-point grid for selectors and preprocessed columns.
    pub(crate) fn quotient_sampling_domains(
        &self,
        instance: usize,
    ) -> (EvaluationDomain<F>, EvaluationDomain<F>) {
        let air = &self.airs[instance];
        let sample = |height| {
            self.reconstruction
                .lifted()
                .try_sub_domain(log2_strict_u8(height))
                .expect("each original and repeated height divides the batch height")
                .evaluation_domain(air.log_quotient_degree() + 1)
        };
        (sample(air.repeated_height()), sample(air.original_height))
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
    if n < 2 || !n.is_power_of_two() {
        return None;
    }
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

    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::{
        domain::Coset,
        testing::{
            configs::goldilocks_poseidon2::{Felt, QuadFelt},
            params::TEST_PCS_PARAMS,
            test_per_air_degree::PowerAir,
        },
    };

    #[test]
    fn single_air_geometry() {
        // A single AIR has no virtual lift, so the aggregate quotient bound is D*M + excess.
        for (n, power, log_h, m, d, excess) in [
            (2, 9, 0, 1, 8, 2), // A one-coefficient mask fits the smallest trace.
            (8, 3, 2, 2, 2, 12),
            (32, 2, 2, 1, 1, 8),
            (8, 9, 2, 4, 8, 32),
            (16, 3, 2, 1, 2, 11),
            (64, 2, 2, 1, 1, 8),
        ] {
            let airs = [PowerAir { power }];
            let order = TraceOrder::from_trace_heights::<Felt, QuadFelt, _>(&airs, &[n]).unwrap();
            let plan =
                BlindingPlan::<Felt>::new::<QuadFelt, _>(&airs, &order, log_h, &TEST_PCS_PARAMS)
                    .unwrap();
            let air = &plan.airs[0];
            let repeated = m * n;
            assert_eq!(
                BlindingParams { log_h }.repeated_height(n, air.log_quotient_degree()),
                Some(repeated)
            );
            assert_eq!(plan.hiding_coefficients, 1 << log_h);
            assert_eq!(air.physical_lift(), m);
            assert_eq!(air.pcs_domain().trace_height(), 2 * repeated);
            assert_eq!(plan.quotient_bound, d * repeated + excess);

            let (native, original) = plan.quotient_sampling_domains(0);
            assert_eq!(native.size(), 2 * d * repeated);
            assert_eq!(original.size(), 2 * d * n);
            assert_eq!(native.point_at(1).exp_u64(m as u64), original.point_at(1));
            assert_eq!(plan.aggregate_grid(), native);
            assert_eq!(plan.reconstruction.size(), d * repeated);
            assert_eq!(plan.reconstruction.quotient_degree(), d);
            assert_eq!(plan.reconstruction.point_at(1), native.point_at(2));
        }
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
