//! Shared domain and quotient-capacity checks before transcript work.

use alloc::{borrow::Cow, vec, vec::Vec};

use p3_field::TwoAdicField;

use crate::{
    air::{AirKernel, AnalysisError, ConstraintLayout, log2_strict_u8},
    domain::{DomainError, LiftedDomain},
    order::TraceOrder,
};

/// Derived proof geometry for an already shape-checked trace order.
///
/// Each per-AIR vector follows proof order except the inverse mapping from instance index to
/// fixed-table leaf.
pub(crate) struct ExecutionPlan<F: TwoAdicField> {
    pub preprocessed_trace_to_air: Vec<u8>,
    pub air_to_preprocessed_trace: Vec<Option<usize>>,
    pub log_quotient_degrees: Vec<u8>,
    pub max_log_quotient_degree: u8,
    pub max_lde_domain: LiftedDomain<F>,
    pub domains: Vec<LiftedDomain<F>>,
}

impl<F: TwoAdicField> ExecutionPlan<F> {
    pub fn new<A: AirKernel<F>>(
        airs: &[A],
        order: &TraceOrder,
        log_blowup: u8,
    ) -> Result<Self, DomainError> {
        Self::new_with_layouts(airs, order, log_blowup, drop)
    }

    /// Let the prover retain each assertion layout in proof order from the same analysis
    /// that supplied its quotient degree bound. Verification and parsing need only the bound.
    pub fn new_with_layouts<'a, A: AirKernel<F>>(
        airs: &'a [A],
        order: &TraceOrder,
        log_blowup: u8,
        mut emit: impl FnMut(Cow<'a, ConstraintLayout>),
    ) -> Result<Self, DomainError> {
        // Reject unsupported proof heights before looking up degree bounds or shifting by
        // a proof-supplied height. TraceOrder already checked the correspondence with the AIRs.
        let max_lde_domain = LiftedDomain::<F>::try_canonical(order.max_log_height(), log_blowup)?;
        let mut domains = Vec::with_capacity(order.len());
        let mut log_quotient_degrees = Vec::with_capacity(order.len());
        let mut max_log_quotient_degree = 0;
        let mut preprocessed_trace_to_air = Vec::new();
        let mut air_to_preprocessed_trace = vec![None; airs.len()];
        for &index in order.instance_indices() {
            let air = usize::from(index);
            let log_height = order.log_heights()[air];
            domains.push(max_lde_domain.try_sub_domain(log_height)?);

            // A proof can only use a supported height. The chunk count stays fixed across
            // those heights so that the same relation also has a fixed recursive layout.
            let descriptor = airs[air].descriptor();
            if descriptor.spec().preprocessed.is_some() {
                air_to_preprocessed_trace[air] = Some(preprocessed_trace_to_air.len());
                preprocessed_trace_to_air.push(index);
            }
            let analysis = descriptor.analysis();
            let chunks = analysis
                .quotient_degree_bound(log_height)
                .and_then(|degree| {
                    // A coefficient at degree d lies in chunk floor(d / height).
                    let chunks = analysis.raw_degrees().quotient_chunks()?;
                    ((degree >> log_height) < chunks).then_some(chunks)
                })
                .ok_or(DomainError::QuotientCapacity {
                    air,
                    source: AnalysisError::UnsupportedHeight { log_height },
                })?;
            let log_chunks = log2_strict_u8(chunks);
            log_quotient_degrees.push(log_chunks);
            max_log_quotient_degree = max_log_quotient_degree.max(log_chunks);
            emit(match descriptor {
                Cow::Borrowed(d) => Cow::Borrowed(d.analysis().layout()),
                Cow::Owned(d) => Cow::Owned(d.into_layout()),
            });
        }
        if max_log_quotient_degree > log_blowup {
            return Err(DomainError::ConstraintDegreeTooHigh {
                log_quotient: max_log_quotient_degree,
                log_blowup,
            });
        }
        Ok(Self {
            preprocessed_trace_to_air,
            air_to_preprocessed_trace,
            log_quotient_degrees,
            max_log_quotient_degree,
            max_lde_domain,
            domains,
        })
    }
}
