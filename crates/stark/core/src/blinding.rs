//! Parameters and sizing bounds for blinded witnesses and quotients.

use p3_field::{Field, TwoAdicField};
use thiserror::Error;

use crate::{
    air::{LiftedAir, log2_strict_u8},
    domain::{DomainError, checked_log_lde_height, log_quotient_degree},
    order::ShapeError,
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
}

/// Numerical limits shared by proof planning and preallocation estimates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlindingSizing {
    pub(crate) hiding_coefficients: usize,
    log_blowup: u8,
    two_adicity: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct AirSize {
    pub(crate) original_height: usize,
    pub(crate) repeated_height: usize,
    pub(crate) log_quotient_degree: u8,
    pub(crate) log_capacity: u8,
    pub(crate) quotient_excess: usize,
}

/// A blinded polynomial has room for twice the physically repeated trace height.
pub(crate) fn log_blinded_capacity(
    air: usize,
    log_height: u8,
    log_lift: u8,
) -> Result<u8, ShapeError> {
    log_height
        .checked_add(log_lift)
        .and_then(|log_repeated| log_repeated.checked_add(1))
        .ok_or(ShapeError::LogCapacityOverflow { air })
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

    /// The smallest original power-of-two height for which the witness needs no repetition.
    pub(crate) fn minimum_unlifted_height(&self, log_degree: u8) -> Option<usize> {
        quotient_mask_excess(log_degree, self.hiding_coefficients)?
            .checked_add(1)?
            .checked_next_power_of_two()
    }

    /// Size the PCS coefficient capacity 2M and the excess above D·M quotient coefficients.
    pub(crate) fn air_size(
        &self,
        index: usize,
        original_height: usize,
        log_quotient_degree: u8,
    ) -> Result<AirSize, BlindingPlanError> {
        let (repeated_height, quotient_excess) =
            repeated_shape(original_height, log_quotient_degree, self.hiding_coefficients)
                .ok_or(BlindingPlanError::LiftOverflow { air: index })?;
        let log_capacity = log2_strict_u8(repeated_height) + 1;
        checked_log_lde_height(log_capacity, self.log_blowup, self.two_adicity)?;
        Ok(AirSize {
            original_height,
            repeated_height,
            log_quotient_degree,
            log_capacity,
            quotient_excess,
        })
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
    let a = quotient_mask_excess(log_d, h)?;
    let m = a.div_ceil(n - 1).checked_next_power_of_two()?;
    Some((m.checked_mul(n)?, a.checked_add(m)?))
}

/// Coefficients above the unmasked envelope, before adding the lifted transition factor.
fn quotient_mask_excess(log_degree: u8, h: usize) -> Option<usize> {
    let d = 1usize.checked_shl(u32::from(log_degree))?;
    (d + 1).checked_mul(h - 1)?.checked_add(1)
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
        order::TraceOrder,
        protocol::ProtocolGeometry,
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
            let plan = ProtocolGeometry::<Felt>::blinded::<QuadFelt, _>(
                &airs,
                order,
                &TEST_PCS_PARAMS,
                BlindingParams { log_h },
            )
            .unwrap();
            let air = &plan.airs[0];
            let repeated = m * n;
            assert_eq!(
                BlindingParams { log_h }.repeated_height(n, air.log_quotient_degree()),
                Some(repeated)
            );
            assert_eq!(plan.hiding_coefficients, 1 << log_h);
            assert_eq!(air.physical_lift(), m);
            assert_eq!(air.pcs_domain().base_height(), 2 * repeated);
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
    fn ordinary_geometry_uses_original_heights_and_reconstruction_grid() {
        let airs = [PowerAir { power: 2 }, PowerAir { power: 9 }];
        let order = TraceOrder::from_trace_heights::<Felt, QuadFelt, _>(&airs, &[32, 8]).unwrap();
        let plan =
            ProtocolGeometry::<Felt>::ordinary::<QuadFelt, _>(&airs, order, &TEST_PCS_PARAMS)
                .unwrap();
        assert_eq!(plan.commitment_order(), [1, 0]);
        assert!(!plan.is_zk());
        assert_eq!(plan.hiding_coefficients, 0);
        assert_eq!(plan.pcs_max.base_height(), 32);
        assert_eq!(plan.reconstruction.quotient_degree(), 8);
        assert_eq!(plan.quotient_bound, plan.reconstruction.size());
        assert_eq!(plan.aggregate_grid(), plan.reconstruction);
        for (instance, n, d) in [(0, 32, 1), (1, 8, 8)] {
            let air = &plan.airs[instance];
            assert_eq!(air.physical_lift(), 1);
            assert_eq!(air.pcs_domain().base_height(), n);
            let (witness, public) = plan.quotient_sampling_domains(instance);
            assert_eq!(witness, public);
            assert_eq!(witness.lifted(), air.pcs_domain());
            assert_eq!(witness.size(), d * n);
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
            ProtocolGeometry::<Felt>::blinded::<QuadFelt, _>(
                &airs,
                order.clone(),
                params,
                BlindingParams { log_h },
            )
        };
        assert!(matches!(
            ProtocolGeometry::<Felt>::blinded::<QuadFelt, _>(
                &airs[..0],
                order.clone(),
                &TEST_PCS_PARAMS,
                BlindingParams { log_h: 0 }
            ),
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
            ProtocolGeometry::<Felt>::blinded::<QuadFelt, _>(
                &airs,
                order,
                &TEST_PCS_PARAMS,
                BlindingParams { log_h: 0 }
            ),
            Err(BlindingPlanError::Domain(DomainError::LdeOrderTooLarge { .. }))
        ));
    }
}
