use alloc::vec::Vec;

use p3_field::{ExtensionField, TwoAdicField};

use crate::{
    air::{LiftedAir, MultiAir, Statement, log2_strict_u8},
    blinding::{AirSize, BlindingParams, BlindingPlanError, BlindingSizing},
    domain::{
        Coset, DomainError, EvaluationDomain, LiftedDomain, checked_log_lde_height,
        log_quotient_degree,
    },
    order::{AirPosition, ShapeError, TraceOrder},
    pcs::params::PcsParams,
    transcript::{Channel, TranscriptChallenger},
};

/// Native domains for one AIR. Its PCS capacity is M for ordinary witnesses and
/// 2M for blinded witnesses, where M counts rows after physical repetition.
#[derive(Debug)]
pub(crate) struct AirGeometry<F: TwoAdicField> {
    original_height: usize,
    repeated_height: usize,
    log_quotient_degree: u8,
    pcs_domain: LiftedDomain<F>,
}

impl<F: TwoAdicField> AirGeometry<F> {
    pub(crate) fn original_height(&self) -> usize {
        self.original_height
    }

    pub(crate) fn repeated_height(&self) -> usize {
        self.repeated_height
    }

    pub(crate) fn physical_lift(&self) -> usize {
        self.repeated_height / self.original_height
    }

    #[cfg(test)]
    pub(crate) fn log_quotient_degree(&self) -> u8 {
        self.log_quotient_degree
    }

    pub(crate) fn pcs_domain(&self) -> &LiftedDomain<F> {
        &self.pcs_domain
    }
}

/// Public geometry derived from the AIRs, original heights and selected profile.
/// Setup always follows original heights. Main and auxiliary matrices follow
/// witness heights, as do the auxiliary scalar claims on the wire.
#[derive(Debug)]
pub(crate) struct ProtocolGeometry<F: TwoAdicField> {
    pub(crate) order: TraceOrder,
    /// Entries in statement order.
    pub(crate) airs: Vec<AirGeometry<F>>,
    pub(crate) hiding_coefficients: usize,
    pub(crate) pcs_max: LiftedDomain<F>,
    /// The D cosets of height L used for quotient reconstruction in both profiles.
    pub(crate) reconstruction: EvaluationDomain<F>,
    /// Exclusive degree bound for the honest aggregate quotient.
    pub(crate) quotient_bound: usize,
}

impl<F: TwoAdicField> ProtocolGeometry<F> {
    /// The order must describe the same AIRs in instance order.
    pub(crate) fn ordinary<EF, A: LiftedAir<F, EF>>(
        airs: &[A],
        order: TraceOrder,
        pcs: &PcsParams,
    ) -> Result<Self, DomainError> {
        debug_assert_eq!(airs.len(), order.log_heights().len());
        let log_blowup = pcs.log_blowup();
        let pcs_max = LiftedDomain::try_canonical(order.max_log_height(), log_blowup)?;
        let size = |instance, log_height| AirSize {
            original_height: 1usize << log_height,
            repeated_height: 1usize << log_height,
            log_quotient_degree: log_quotient_degree::<F, EF, _>(&airs[instance]),
            log_capacity: log_height,
            quotient_excess: 0,
        };
        Self::from_sizes(order, size, pcs_max, 0)
    }

    pub(crate) fn blinded<EF, A: LiftedAir<F, EF>>(
        airs: &[A],
        order: TraceOrder,
        pcs: &PcsParams,
        params: BlindingParams,
    ) -> Result<Self, BlindingPlanError> {
        if airs.len() != order.log_heights().len() {
            return Err(ShapeError::TraceCountMismatch {
                airs: airs.len(),
                heights: order.log_heights().len(),
            }
            .into());
        }
        let sizing = BlindingSizing::new::<F>(params, pcs)?;
        let shapes: Vec<_> = airs
            .iter()
            .zip(order.log_heights())
            .enumerate()
            .map(|(index, (air, &log_n))| {
                let log_d = sizing.log_quotient_degree::<F, EF, A>(air)?;
                sizing.air_size(index, 1usize << log_n, log_d)
            })
            .collect::<Result<_, _>>()?;
        Self::with_lifted_sizes(airs, order, pcs, &shapes, sizing.hiding_coefficients)
    }

    /// Build verifier geometry solely from the declared heights and physical lifts. The
    /// number of random mask coefficients is an honest-prover parameter.
    pub(crate) fn from_log_lifts<EF, A: LiftedAir<F, EF>>(
        airs: &[A],
        order: TraceOrder,
        pcs: &PcsParams,
        log_lifts: &[u8],
    ) -> Result<Self, BlindingPlanError> {
        let shapes = airs
            .iter()
            .zip(order.log_heights())
            .zip(log_lifts)
            .enumerate()
            .map(|(i, ((air, &log_n), &log_lift))| {
                let log_capacity = log_n
                    .checked_add(log_lift)
                    .and_then(|log_m| log_m.checked_add(1))
                    .ok_or(BlindingPlanError::LiftOverflow { air: i })?;
                checked_log_lde_height(log_capacity, pcs.log_blowup(), F::TWO_ADICITY)?;
                Ok(AirSize {
                    original_height: 1usize << log_n,
                    repeated_height: 1usize << (log_capacity - 1),
                    log_quotient_degree: log_quotient_degree::<F, EF, _>(air),
                    log_capacity,
                    quotient_excess: 0,
                })
            })
            .collect::<Result<Vec<_>, BlindingPlanError>>()?;
        Self::with_lifted_sizes(airs, order, pcs, &shapes, 0)
    }

    fn with_lifted_sizes<EF, A: LiftedAir<F, EF>>(
        airs: &[A],
        mut order: TraceOrder,
        pcs: &PcsParams,
        shapes: &[AirSize],
        hiding_coefficients: usize,
    ) -> Result<Self, BlindingPlanError> {
        let mut log_lifts = Vec::with_capacity(shapes.len());
        for (i, (shape, air)) in shapes.iter().zip(airs).enumerate() {
            if shape.repeated_height > shape.original_height && !air.supports_physical_lift() {
                return Err(ShapeError::UnsupportedPhysicalLift { air: i }.into());
            }
            log_lifts.push(log2_strict_u8(shape.repeated_height / shape.original_height));
        }
        order.apply_log_lifts(&log_lifts);
        let max_log_capacity = shapes
            .iter()
            .map(|s| s.log_capacity)
            .max()
            .expect("TraceOrder requires at least one AIR");
        let pcs_max =
            LiftedDomain::try_canonical_with_extra_capacity(max_log_capacity, pcs.log_blowup(), 1)?;
        Ok(Self::from_sizes(order, |i, _| shapes[i], pcs_max, hiding_coefficients)?)
    }

    fn from_sizes(
        order: TraceOrder,
        size: impl Fn(usize, u8) -> AirSize,
        pcs_max: LiftedDomain<F>,
        hiding_coefficients: usize,
    ) -> Result<Self, DomainError> {
        // The views share an LDE order and shift. AIR rotations use L, while PCS uses
        // the coefficient capacity, which is doubled for blinded witnesses.
        let air_max = if order.is_zk() {
            LiftedDomain::try_canonical_with_extra_capacity(
                pcs_max.log_base_height() - 1,
                pcs_max.log_blowup() + 1,
                1,
            )?
        } else {
            pcs_max
        };
        let mut airs = Vec::with_capacity(order.log_heights().len());
        let mut max_log_degree = 0;
        let mut quotient_bound = 0;
        for (instance, &log_height) in order.log_heights().iter().enumerate() {
            let shape = size(instance, log_height);
            let pcs_domain = pcs_max.try_sub_domain(shape.log_capacity)?;
            if hiding_coefficients > 0 {
                // Composing the native quotient with X^ℓ multiplies its degree by ℓ.
                // Blinded sizing checked D_i ≤ B and the excess is at most M_i.
                let native_degree = (shape.repeated_height << shape.log_quotient_degree)
                    + shape.quotient_excess
                    - 1;
                let virtual_lift = air_max.base_height() / shape.repeated_height;
                quotient_bound = quotient_bound.max(native_degree * virtual_lift + 1);
            }
            max_log_degree = max_log_degree.max(shape.log_quotient_degree);
            airs.push(AirGeometry {
                original_height: shape.original_height,
                repeated_height: shape.repeated_height,
                log_quotient_degree: shape.log_quotient_degree,
                pcs_domain,
            });
        }
        let log_blowup = pcs_max.log_blowup();
        if max_log_degree > log_blowup {
            return Err(DomainError::ConstraintDegreeTooHigh {
                log_quotient: max_log_degree,
                log_blowup,
            });
        }
        let reconstruction = air_max.evaluation_domain(max_log_degree);
        if !order.is_zk() {
            quotient_bound = reconstruction.size();
        }
        Ok(Self {
            order,
            airs,
            hiding_coefficients,
            pcs_max,
            reconstruction,
            quotient_bound,
        })
    }

    pub(crate) fn is_zk(&self) -> bool {
        self.order.is_zk()
    }

    pub(crate) fn commitment_order(&self) -> &[u8] {
        self.order.instance_indices()
    }

    pub(crate) fn positions(&self) -> impl ExactSizeIterator<Item = AirPosition> + '_ {
        self.order.positions()
    }

    pub(crate) fn into_proof_shape(self) -> (Vec<u8>, Vec<u8>) {
        self.order.into_parts()
    }

    /// Sample the witness on s Dᵢ Mᵢ points. Raising those points to Mᵢ/Nᵢ
    /// gives the s Dᵢ Nᵢ-point grid for selectors and public setup.
    pub(crate) fn quotient_sampling_domains(
        &self,
        instance: usize,
    ) -> (EvaluationDomain<F>, EvaluationDomain<F>) {
        let air = &self.airs[instance];
        if !self.is_zk() {
            let domain = air.pcs_domain.evaluation_domain(air.log_quotient_degree);
            return (domain, domain);
        }
        let log_sampling_factor = air.log_quotient_degree + 1;
        let sample = |height| {
            self.reconstruction
                .lifted()
                .try_sub_domain(log2_strict_u8(height))
                .expect("each original and repeated height divides the batch height")
                .evaluation_domain(log_sampling_factor)
        };
        let witness = sample(air.repeated_height);
        let public = if air.repeated_height == air.original_height {
            witness
        } else {
            sample(air.original_height)
        };
        (witness, public)
    }

    pub(crate) fn aggregate_grid(&self) -> EvaluationDomain<F> {
        self.reconstruction
            .lifted()
            .evaluation_domain(self.reconstruction.log_quotient_degree() + u8::from(self.is_zk()))
    }
    /// Bind the opening layout, trusted public setup, statement inputs and original trace heights.
    pub(crate) fn observe_statement<EF, MA, C>(
        &self,
        challenger: &mut impl TranscriptChallenger<F, C>,
        statement: &Statement<F, EF, MA>,
        setup_root: Option<C>,
    ) where
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF>,
    {
        if let Some(root) = setup_root {
            challenger.observe(root);
        }
        statement.observe(challenger, self.order.log_heights());
        self.order.observe_shape::<F, _>(challenger);
    }
}

/// Sample outside the PCS domain, then advance one row on the global AIR trace.
pub(crate) fn opening_points<F: TwoAdicField, EF: ExtensionField<F>>(
    pcs_max: &LiftedDomain<F>,
    air_max: &LiftedDomain<F>,
    channel: &mut impl Channel<F = F>,
) -> [EF; 2] {
    let z: EF = pcs_max.sample_ood_point(channel);
    [z, z * air_max.base_subgroup().generator()]
}
