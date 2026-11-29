//! Lifted STARK verifier.
//!
//! This module provides:
//! - [`VerifierInstance::verify`](crate::VerifierInstance::verify): Verify a [`Statement`].
//!
//! Takes a challenger (consumed by value) and proof data, constructs the
//! verifier transcript internally, and returns a [`StarkDigest`] on success.
//! The caller must check that the digest matches the prover's digest.
//!
//! # Fiat-Shamir / transcript binding
//!
//! The caller must produce the same challenger state as the prover — see the
//! prover module-level docs for the full binding contract and recommended
//! pattern.
//!
//! The proof's per-AIR log trace heights are carried on [`StarkProofData`] (in
//! instance order); [`VerifierInstance::verify`](crate::VerifierInstance::verify)
//! observes the derived instance count and those heights at the protocol layer.
//! Callers must not pre-observe them.
//!
//! # Trace heights
//!
//! All trace heights must satisfy the protocol's shape checks. An AIR's main trace must also match
//! the fixed native height of its preprocessed trace, when present, as declared by
//! [`LiftedAir::log_preprocessed_height`].
//!
//! Applications that additionally require a specific trace size must check
//! [`StarkProofData::log_trace_heights`] against that requirement alongside successful
//! verification.
//!
//! # Transcript boundaries (strict consumption)
//!
//! [`VerifierInstance::verify`](crate::VerifierInstance::verify) finalizes the
//! transcript internally: it rejects proofs with trailing data (via
//! [`TranscriptError::TrailingData`]) and returns a binding digest that must
//! match the prover's digest.
//!
//! If you want to bundle extra data alongside the proof, you must manage
//! boundaries yourself (e.g. parse and validate that data first, then pass the
//! remaining transcript to
//! [`VerifierInstance::verify`](crate::VerifierInstance::verify)).

extern crate alloc;

pub(crate) mod constraints;
pub(crate) mod periodic;

use alloc::{vec, vec::Vec};
use core::marker::PhantomData;

use constraints::ConstraintFolder;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::Matrix;
use periodic::PeriodicPolys;
use thiserror::Error;

use crate::{
    StarkConfig,
    air::{BaseAir, InstanceError, LiftedAir, MultiAir, ReductionError, RowWindow, Statement},
    blinding::{BlindingParams, BlindingPlan, BlindingPlanError},
    domain::{Coset, DomainError, EvaluationDomain, LiftedDomain, log_quotient_degree},
    lmcs::Lmcs,
    order::{ShapeError, TraceOrder, to_instance_order},
    pcs::{
        DeepMaskLocation,
        verifier::{CommitmentGroup, PcsError, verify_aligned},
    },
    preprocessed::PreprocessedValidationError,
    proof::{StarkDigest, StarkProofData, quotient_mask_location},
    protocol::{observe_instance, opening_points},
    transcript::{Channel, TranscriptError, VerifierChannel, VerifierTranscript},
    util::packing::row_to_packed_ext,
};

// ============================================================================
// VerifierInstance
// ============================================================================

/// Verifier-side bundle: a [`StarkConfig`], a borrowed [`Statement`], and the
/// optional preprocessed commitment (a trusted setup input, not read from the
/// proof).
///
/// Construction validates preprocessed presence parity, so holding a
/// `VerifierInstance` guarantees the commitment is present exactly when the
/// AIRs declare preprocessed columns.
pub struct VerifierInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    config: &'a SC,
    statement: &'a Statement<F, EF, MA>,
    preprocessed_commitment: Option<<SC::Lmcs as Lmcs>::Commitment>,
    pub(crate) deep_mask: Option<DeepMaskLocation>,
    blinding: Option<BlindingParams>,
}

/// Public matrices are sorted by original height. Private matrices and scalar
/// messages are sorted by the height of the committed witness polynomial.
pub(crate) struct ProtocolGeometry<F: TwoAdicField> {
    pub(crate) original_order: TraceOrder,
    blinded_order: Option<Vec<u8>>,
    pub(crate) pcs_max: LiftedDomain<F>,
    pub(crate) reconstruction: EvaluationDomain<F>,
}

impl<F: TwoAdicField> ProtocolGeometry<F> {
    pub(crate) fn private_order(&self) -> &[u8] {
        if let Some(order) = &self.blinded_order {
            return order;
        }
        self.original_order.instance_indices()
    }

    pub(crate) fn private_airs<'a, A>(&self, airs: &'a [A]) -> Vec<&'a A> {
        self.private_order().iter().map(|&i| &airs[usize::from(i)]).collect()
    }

    pub(crate) fn into_proof_shape(self) -> (Vec<u8>, Vec<u8>) {
        let (heights, order) = self.original_order.into_parts();
        let order = self.blinded_order.unwrap_or(order);
        (heights, order)
    }
}

impl<'a, F, EF, MA, SC> VerifierInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    /// Bundle a config + statement with an optional preprocessed commitment.
    ///
    /// The commitment must be `Some` exactly when some AIR declares preprocessed
    /// columns; otherwise this errors with
    /// [`PreprocessedValidationError::PresenceMismatch`].
    pub fn new(
        config: &'a SC,
        statement: &'a Statement<F, EF, MA>,
        preprocessed_commitment: Option<<SC::Lmcs as Lmcs>::Commitment>,
    ) -> Result<Self, PreprocessedValidationError> {
        let expected = statement.airs().iter().any(|a| a.preprocessed_width() > 0);
        let actual = preprocessed_commitment.is_some();
        if expected != actual {
            return Err(PreprocessedValidationError::PresenceMismatch { expected, actual });
        }
        Ok(Self {
            config,
            statement,
            preprocessed_commitment,
            deep_mask: None,
            blinding: None,
        })
    }

    /// Expect an additive DEEP mask committed alongside the quotient chunks.
    /// This selects the layout for both verification and structured proof replay.
    /// The trace openings and auxiliary scalar messages retain their ordinary semantics.
    #[must_use]
    pub fn with_deep_mask(mut self) -> Self {
        self.deep_mask = Some(quotient_mask_location(self.preprocessed_commitment.is_some()));
        self
    }

    /// Expect blinded main, auxiliary and quotient polynomials. The caller
    /// supplies the mask budget and the root of the doubled public setup.
    pub fn new_blinded(
        config: &'a SC,
        statement: &'a Statement<F, EF, MA>,
        preprocessed_commitment: Option<<SC::Lmcs as Lmcs>::Commitment>,
        params: BlindingParams,
    ) -> Result<Self, PreprocessedValidationError> {
        let mut instance = Self::new(config, statement, preprocessed_commitment)?.with_deep_mask();
        instance.blinding = Some(params);
        Ok(instance)
    }

    /// Derive domains and both permutations from validated proof-carried original heights.
    pub(crate) fn geometry(
        &self,
        log_heights: Vec<u8>,
    ) -> Result<ProtocolGeometry<F>, VerifierError> {
        let airs = self.statement.airs();
        let original_order = TraceOrder::from_log_heights::<F, EF, _>(airs, log_heights)?;
        if let Some(params) = self.blinding {
            let plan =
                BlindingPlan::new::<EF, _>(airs, &original_order, params.log_h, self.config.pcs())
                    .map_err(|error| match error {
                        BlindingPlanError::Shape(shape) => VerifierError::Shape(shape),
                        BlindingPlanError::Domain(domain) => VerifierError::Domain(domain),
                        other => VerifierError::Blinding(other),
                    })?;
            // TraceOrder bounds the number of AIRs to 256 before constructing the plan.
            let order = plan.commitment_order.into_iter().map(|i| i as u8).collect();
            return Ok(ProtocolGeometry {
                original_order,
                blinded_order: Some(order),
                pcs_max: plan.pcs_max,
                reconstruction: plan.reconstruction,
            });
        }
        let log_blowup = self.config.pcs().log_blowup();
        let pcs_max = LiftedDomain::try_canonical(original_order.max_log_height(), log_blowup)?;
        let log_quotient = airs
            .iter()
            .map(log_quotient_degree::<F, EF, _>)
            .max()
            .expect("TraceOrder construction rejects empty AIR sets");
        if log_quotient > log_blowup {
            return Err(DomainError::ConstraintDegreeTooHigh { log_quotient, log_blowup }.into());
        }
        Ok(ProtocolGeometry {
            original_order,
            blinded_order: None,
            pcs_max,
            reconstruction: pcs_max.evaluation_domain(log_quotient),
        })
    }

    pub(crate) fn observe_statement(&self, order: &TraceOrder, challenger: &mut SC::Challenger) {
        if let Some(params) = self.blinding {
            params.observe::<F, _>(challenger);
        }
        observe_instance(
            challenger,
            self.statement,
            order,
            self.preprocessed_commitment().cloned(),
            self.deep_mask,
        );
    }

    /// Verify a proof against this instance.
    pub fn verify(
        &self,
        proof: &StarkProofData<F, EF, SC>,
        challenger: SC::Challenger,
    ) -> Result<StarkDigest<F, EF, SC>, VerifierError> {
        verify(self, proof, challenger)
    }

    /// Physical groups in PCS order, with logical (unpadded) matrix widths.
    /// Verification and transcript replay derive their OOD and query layouts from these groups.
    pub(crate) fn commitment_groups(
        &self,
        geometry: &ProtocolGeometry<F>,
        proof_ordered_airs: &[&MA::Air],
        roots: [<SC::Lmcs as Lmcs>::Commitment; 3],
    ) -> Vec<CommitmentGroup<<SC::Lmcs as Lmcs>::Commitment>> {
        let trace_order = &geometry.original_order;
        let full_log_height = geometry.pcs_max.log_lde_height();
        let mut commitments = Vec::with_capacity(4);
        if let Some(commitment) = self.preprocessed_commitment() {
            let preprocessed_trace_to_air =
                trace_order.preprocessed_air_for_trace_index::<F, EF, _>(self.statement.airs());
            let preprocessed_widths: Vec<usize> = preprocessed_trace_to_air
                .iter()
                .map(|&air_idx| self.statement.airs()[air_idx as usize].preprocessed_width())
                .collect();
            // The preprocessed tree is committed at its own setup-fixed depth, determined by the
            // tallest preprocessed trace. The PCS virtually lifts it to the max when shorter.
            let preprocessed_log_height = preprocessed_trace_to_air
                .iter()
                .map(|&air_idx| trace_order.log_heights()[air_idx as usize])
                .max()
                .expect("preprocessed group is non-empty when a commitment is present")
                + geometry.reconstruction.lifted().log_blowup();
            commitments.push(CommitmentGroup {
                root: commitment.clone(),
                widths: preprocessed_widths,
                log_height: preprocessed_log_height,
            });
        }
        let [main_commit, aux_commit, quotient_commit] = roots;
        let main_widths = proof_ordered_airs.iter().map(|air| air.width()).collect();
        let aux_widths =
            proof_ordered_airs.iter().map(|air| air.aux_width() * EF::DIMENSION).collect();
        let mut quotient_widths = vec![geometry.reconstruction.quotient_degree() * EF::DIMENSION];
        if self.deep_mask.is_some() {
            quotient_widths.push(EF::DIMENSION);
        }
        commitments.push(CommitmentGroup {
            root: main_commit,
            widths: main_widths,
            log_height: full_log_height,
        });
        commitments.push(CommitmentGroup {
            root: aux_commit,
            widths: aux_widths,
            log_height: full_log_height,
        });
        commitments.push(CommitmentGroup {
            root: quotient_commit,
            widths: quotient_widths,
            log_height: full_log_height,
        });
        commitments
    }

    /// Borrow the STARK configuration.
    pub fn config(&self) -> &SC {
        self.config
    }

    /// Borrow the wrapped air-crate statement.
    pub fn statement(&self) -> &Statement<F, EF, MA> {
        self.statement
    }

    /// Borrow the preprocessed commitment, if any.
    pub(crate) fn preprocessed_commitment(&self) -> Option<&<SC::Lmcs as Lmcs>::Commitment> {
        self.preprocessed_commitment.as_ref()
    }
}

/// Errors that can occur during verification.
///
/// Returned exclusively for runtime instance / proof-shape failures or
/// cryptographic verification failures. AIR structural correctness is
/// trusted — call [`crate::debug::assert_prover_setup`] (or
/// [`crate::air::debug::assert_multi_air_valid`]) from tests.
#[derive(Debug, Error)]
pub enum VerifierError {
    #[error(transparent)]
    Instance(#[from] InstanceError),
    #[error(transparent)]
    Shape(#[from] ShapeError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error(transparent)]
    Blinding(BlindingPlanError),
    #[error(transparent)]
    Pcs(#[from] PcsError),
    #[error(transparent)]
    Transcript(#[from] TranscriptError),
    #[error("external assertion evaluation failed: {0}")]
    Reduction(ReductionError),
    #[error("constraint mismatch: quotient * vanishing != folded constraints")]
    ConstraintMismatch,
    #[error("external assertion {assertion} is non-zero")]
    ExternalAssertionFailed {
        /// Index into the assertions vector returned by
        /// [`Statement::eval_external`].
        assertion: usize,
    },
}

/// Verify a [`Statement`].
///
/// The verifier reads per-AIR log trace heights from the proof (in caller
/// order, matching [`Statement::airs`]) and reconstructs the proof's AIR
/// ordering deterministically from those heights. The caller's challenger
/// must already be bound to protocol parameters and AIR configurations —
/// see the prover module-level docs. The statement's inputs are absorbed via
/// [`Statement::observe`], then the instance count and proof's log trace heights
/// are observed in instance order.
///
/// The verifier mirrors the prover's protocol:
///
/// 1. Validate runtime statement/proof shape data, absorb statement-owned inputs, and observe the
///    instance count plus log trace heights in instance order
/// 2. Receive commitments and sample challenges in the same order as the prover
/// 3. For each AIR (in proof order), evaluate constraints at the lifted OOD point yⱼ = z^{rⱼ}
/// 4. Accumulate folded constraints with β: acc = acc·β + foldedⱼ
/// 5. Check quotient identity: `acc == Q(z) * Z_{H_max}(z)`
/// 6. Evaluate [`Statement::eval_external`] with aux values reordered back to instance order
///
/// Lifting: for a trace of height nⱼ lifted by factor rⱼ, the committed
/// codeword encodes `p_lift(X) = p(X^{rⱼ})`; opening at `[z, z · h_max]`
/// yields the local/next row pair for the original trace domain.
///
/// **Statement-bound heights:** this function does not compare the proof's
/// declared heights against any caller expectation. If your statement fixes
/// trace dimensions, parse via
/// [`StarkProof::from_data`](crate::proof::StarkProof::from_data) using this instance and check
/// `proof.log_trace_heights()` before calling this. See the module-level docs for the full
/// contract.
///
/// # Trust contract
///
/// `verify` validates the runtime statement plus everything carried on the
/// proof; the AIR list is **trusted** (run
/// [`crate::air::debug::assert_multi_air_valid`] from tests).
///
/// ## Validated
/// - Same statement checks as [`prove`](crate::ProverInstance::prove) minus trace shape (no traces
///   here)
/// - Same `log_quotient_degree <= log_blowup` compat check
/// - Proof shape via the internal trace-order reconstruction from log heights
/// - Proof byte parsing (transcript channel)
/// - PCS / FRI / DEEP / LMCS / transcript / constraint identity
/// - External assertions from [`Statement::eval_external`]
/// - Preprocessed openings against the trusted commitment (via the PCS)
///
/// ## Trusted (NOT validated)
/// - AIR structural shape (same list as in [`prove`](crate::ProverInstance::prove))
fn verify<F, EF, MA, SC>(
    instance: &VerifierInstance<'_, F, EF, MA, SC>,
    proof: &StarkProofData<F, EF, SC>,
    mut challenger: SC::Challenger,
) -> Result<StarkDigest<F, EF, SC>, VerifierError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
{
    // --- Trust boundary (see doc-block above). -------------------------------
    let config = instance.config();
    let statement: &Statement<F, EF, MA> = instance.statement();
    let preprocessed_commitment = instance.preprocessed_commitment();
    let geometry = instance.geometry(proof.log_trace_heights.clone())?;
    let original_order = &geometry.original_order;
    let air_to_preprocessed_trace =
        original_order.preprocessed_trace_index_for_air::<F, EF, _>(statement.airs());
    let proof_ordered_airs = geometry.private_airs(statement.airs());
    let air_inputs = statement.air_inputs();
    let air_max = geometry.reconstruction.lifted();
    let max_trace_height = air_max.trace_height();

    instance.observe_statement(original_order, &mut challenger);
    let mut channel = VerifierTranscript::from_data(challenger, &proof.transcript);

    // 1. Receive main trace commitment
    let main_commit = channel.receive_commitment()?.clone();

    // 2. Sample randomness for aux traces
    let max_num_randomness =
        proof_ordered_airs.iter().map(|air| air.num_randomness()).max().unwrap_or(0);

    let randomness: Vec<EF> = (0..max_num_randomness)
        .map(|_| channel.sample_algebra_element::<EF>())
        .collect();

    // 3. Receive aux trace commitment
    let aux_commit = channel.receive_commitment()?.clone();

    // Receive aux values from the transcript (one EF element per aux value, per instance).
    // When no AIR has aux columns, each entry is empty so nothing is received.
    let all_aux_values: Vec<Vec<EF>> = proof_ordered_airs
        .iter()
        .map(|air| {
            let count = air.num_aux_values();
            (0..count)
                .map(|_| channel.receive_algebra_element::<EF>())
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;

    // 4. Sample constraint folding alpha and accumulation beta
    let alpha: EF = channel.sample_algebra_element::<EF>();
    let beta: EF = channel.sample_algebra_element::<EF>();

    // 5. Receive quotient commitment
    let quotient_commit = channel.receive_commitment()?.clone();

    // 6. Sample OOD point (outside max trace domain H and max LDE coset gK)
    let [z, z_next] = opening_points::<F, EF>(&geometry.pcs_max, air_max, &mut channel);

    let commitments = instance.commitment_groups(
        &geometry,
        &proof_ordered_airs,
        [main_commit, aux_commit, quotient_commit],
    );
    let s = preprocessed_commitment.is_some() as usize;
    let (preproc_g, main_g, aux_g, quot_g) =
        (preprocessed_commitment.is_some().then_some(0), s, s + 1, s + 2);

    // 8. Verify PCS openings (returns per-matrix RowMajorMatrix<EF>, truncated to original widths)
    let opened = verify_aligned::<F, EF, SC::Lmcs, _, 2>(
        config.pcs(),
        config.lmcs(),
        &commitments,
        &geometry.pcs_max,
        [z, z_next],
        instance.deep_mask,
        &mut channel,
    )?;

    // 9. Per-AIR constraint evaluation and beta accumulation.
    //
    // opened[g] has one matrix per AIR (for main/aux) or one matrix total (quotient).
    // Each matrix has N=2 rows: row 0 = local (z), row 1 = next (z·h).
    //
    // The private commitment order indexes both the AIR and its main/auxiliary openings.
    debug_assert_eq!(opened[main_g].len(), proof_ordered_airs.len());
    debug_assert_eq!(opened[aux_g].len(), proof_ordered_airs.len());
    let mut accumulated = EF::ZERO;

    for (j, air) in proof_ordered_airs.iter().enumerate() {
        let instance_idx = usize::from(geometry.private_order()[j]);
        // Selectors use the full lift L/N, including any physical repetition.
        let domain_j = air_max.try_sub_domain(original_order.log_heights()[instance_idx])?;

        // opened[main_g][j] is a 2-row RowMajorMatrix (local, next) already truncated.
        let main_window = RowWindow::from_view(&opened[main_g][j].as_view());

        // Extract aux trace opened values (reconstitute EF from base field components).
        // Row widths were validated against `air.aux_width() * EF::DIMENSION`
        // by `verify_aligned` upstream; reaching here with a mismatch would
        // indicate a framework bug.
        let aux_mat = &opened[aux_g][j];
        let aux_local = row_to_packed_ext::<F, EF>(&aux_mat.row_slice(0).expect("aux row 0"))
            .expect("aux row width should match: PCS verify_aligned validates this upstream");
        let aux_next = row_to_packed_ext::<F, EF>(&aux_mat.row_slice(1).expect("aux row 1"))
            .expect("aux row width should match: PCS verify_aligned validates this upstream");
        let aux_window = RowWindow::from_two_rows(&aux_local, &aux_next);

        // Selectors at the lifted OOD point yⱼ = z^{rⱼ} (encapsulated in LiftedDomain).
        let selectors = domain_j.selectors_at(z);

        // Periodic values: for a column with period p, eval_at computes z^{n/p}.
        // Using (max_trace_height, z) gives z^{max_n / p}, which equals
        // y_j^{n_j / p} = (z^{max_n/n_j})^{n_j/p} = z^{max_n/p}. This avoids
        // computing y_j = z^{r_j} explicitly.
        let periodic_polys = PeriodicPolys::new(&air.periodic_columns());
        let periodic_values = periodic_polys.eval_at::<EF>(max_trace_height, z);

        let aux_values_j = &all_aux_values[j];
        let num_rand = air.num_randomness();

        // Extract the opened preprocessed window when this AIR declares
        // preprocessed columns. The preprocessed trace index comes from the inverse
        // `air_to_preprocessed_trace` mapping; the opened matrix is a 2-row
        // `RowMajorMatrix` already truncated to the declared width by `verify_aligned`, so this
        // is a zero-copy view (mirrors the main window above).
        let preprocessed_window = match air_to_preprocessed_trace[instance_idx] {
            Some(preprocessed_trace_idx) => RowWindow::from_view(
                &opened[preproc_g.expect("preproc group present")][preprocessed_trace_idx]
                    .as_view(),
            ),
            None => RowWindow::from_two_rows(&[], &[]),
        };

        let mut folder = ConstraintFolder {
            main: main_window,
            preprocessed: preprocessed_window,
            aux: aux_window,
            randomness: &randomness[..num_rand],
            public_values: &air_inputs[instance_idx],
            periodic_values: &periodic_values,
            permutation_values: aux_values_j,
            selectors,
            alpha,
            accumulator: EF::ZERO,
            _phantom: PhantomData,
        };

        #[cfg(debug_assertions)]
        crate::air::debug::check_builder_shape(*air, &folder);
        let public_values: Vec<EF> =
            air_inputs[instance_idx].iter().copied().map(EF::from).collect();
        let data = air.prepare(crate::air::EvalInputs {
            public_values: &public_values,
            challenges: &randomness[..num_rand],
            aux_values: aux_values_j,
        });
        air.eval(&mut folder, &data);

        // Accumulate: acc = acc * beta + folded_j
        accumulated = accumulated * beta + folder.accumulator;
    }

    // 11. Evaluate the proof's external assertions. Aux values came off the
    // wire in proof order; reorder them back to instance order before handing
    // them to `eval_external`, which is defined in instance-order terms.
    let aux_views =
        to_instance_order(geometry.private_order(), all_aux_values.iter().map(Vec::as_slice));
    let assertions = statement
        .eval_external(&randomness, &aux_views, original_order.log_heights())
        .map_err(VerifierError::Reduction)?;
    for (k, assertion) in assertions.iter().enumerate() {
        if *assertion != EF::ZERO {
            return Err(VerifierError::ExternalAssertionFailed { assertion: k });
        }
    }

    // 12. Reconstruct Q(z) and check quotient identity Q(z) * Z_{H_max}(z)
    // The chunk matrix is the quotient group's only OOD source. Its first row opens at z.
    let quot_row = opened[quot_g][0].row_slice(0).expect("quotient row 0");
    let quotient_chunks = row_to_packed_ext::<F, EF>(&quot_row)
        .expect("quotient row width should match: PCS verify_aligned validates this upstream");
    let quotient_z = geometry.reconstruction.reconstruct_quotient::<EF>(z, &quotient_chunks);

    let vanishing = air_max.trace_subgroup().vanishing_at(z);
    if accumulated != quotient_z * vanishing {
        return Err(VerifierError::ConstraintMismatch);
    }

    // 13. Finalize transcript: check emptiness and return digest
    Ok(channel.finalize()?)
}
