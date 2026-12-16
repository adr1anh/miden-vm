//! Lifted STARK prover.
//!
//! This module provides:
//! - [`ProverInstance::prove`](crate::ProverInstance::prove): Prove one or more AIR instances with
//!   traces of (possibly) different heights.
//!
//! [`ProverInstance::prove`](crate::ProverInstance::prove) writes the proof into a
//! [`crate::transcript::ProverChannel`] (commitments, grinding witnesses,
//! and openings).
//!
//! # Fiat-Shamir / transcript binding (initial challenger state)
//!
//! This crate does **not** prescribe the *initial* transcript state. The caller
//! must bind protocol and AIR configuration data before calling
//! [`ProverInstance::prove`](crate::ProverInstance::prove). Both prover and verifier must produce
//! identical challenger states. Concretely, the caller **MUST** observe:
//!
//! 1. **Protocol parameters** — Bind the PCS geometry, the complete grinding schedule, and the
//!    application domain separator.
//!
//! 2. **AIR configurations** — The framework does not commit to the [`MultiAir::airs`] list. The
//!    caller MUST bind every AIR configuration into the challenger before calling
//!    [`ProverInstance::prove`](crate::ProverInstance::prove) /
//!    [`VerifierInstance::verify`](crate::VerifierInstance::verify). The AIR ordering on the wire
//!    is derived deterministically from the trace heights (stable sort on `(log_trace_height,
//!    instance_index)`), so callers do not need to commit to it separately as long as they commit
//!    to the AIR list and trace heights match.
//!
//! The statement's `air_inputs` and `aux_inputs` are absorbed automatically by
//! [`Statement::observe`](crate::air::Statement::observe), followed by protocol-level
//! absorption of the instance count and each AIR's log trace height in instance
//! order. Callers do not bind these themselves.
//!
//! ## Recommended pattern
//!
//! For a Miden configuration, pass the digest of the ordered AIR relation to the config factory.
//! [`protocol_challenger`](crate::config::protocol_challenger) then absorbs the protocol
//! parameters.
//!
//! ```ignore
//! let challenger = miden_stark::config::protocol_challenger(&config);
//! let prover_instance = ProverInstance::new(&config, prover_statement, None)?;
//! let (output, statement) = prover_instance.prove(challenger.clone())?;
//! let verifier_instance = VerifierInstance::new(&config, &statement, None)?;
//! let verifier_digest = verifier_instance.verify(&output.proof, challenger)?;
//! assert_eq!(output.digest, verifier_digest);
//! ```
//!
//! ## Multi-AIR binding example
//!
//! ```text
//! // Commit to AIRs in instance order — the proof's wire-format ordering is
//! // derived from the heights inside the framework, so binding the instance
//! // order is enough.
//! for air in statement.airs() {
//!     challenger.observe(air.commitment());
//! }
//! ```

extern crate alloc;

pub(crate) mod commit;
pub(crate) mod constraints;
pub(crate) mod periodic;
pub(crate) mod quotient;

use alloc::vec::Vec;

use commit::commit_traces;
use constraints::evaluate_constraints_into;
use p3_challenger::CanObserve;
use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
use periodic::PeriodicLde;
use thiserror::Error;
use tracing::{instrument, trace_span};

use crate::{
    StarkConfig,
    air::{
        AirKernel, AirWitness, AuxTraceInputs, InstanceError, MultiAir, ProverStatement,
        ReductionError, Statement,
    },
    domain::{Coset, DomainError},
    lmcs::Lmcs,
    order::TraceOrder,
    pcs::prover::open_with_channel,
    plan::ExecutionPlan,
    preprocessed::{Preprocessed, PreprocessedValidationError, validate_preprocessed},
    proof::{StarkOutput, StarkProofData},
    transcript::{Channel, ProverChannel, ProverTranscript},
};

// ============================================================================
// ProverInstance
// ============================================================================

/// Prover-side bundle containing a [`StarkConfig`], a statement with owned main
/// traces, and optional borrowed [`Preprocessed`] data.
///
/// Construction validates preprocessed presence parity (and, when present, the
/// bundle's shape against the AIRs and STARK config), so holding a
/// `ProverInstance` is a guarantee its preprocessed shape is consistent;
/// proving never re-checks it.
pub struct ProverInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    config: &'a SC,
    statement: Statement<F, EF, MA>,
    traces: Vec<RowMajorMatrix<F>>,
    preprocessed: Option<&'a Preprocessed<F, SC::Lmcs>>,
}

impl<'a, F, EF, MA, SC> ProverInstance<'a, F, EF, MA, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    /// Bundle a config + prover statement with an optional preprocessed bundle.
    ///
    /// `preprocessed` must be `Some` exactly when some AIR declares preprocessed
    /// columns; otherwise this errors with
    /// [`PreprocessedValidationError::PresenceMismatch`]. When both hold, the
    /// bundle's raw and committed shapes are validated against the AIRs and
    /// config.
    pub fn new(
        config: &'a SC,
        prover_statement: ProverStatement<F, EF, MA>,
        preprocessed: Option<&'a Preprocessed<F, SC::Lmcs>>,
    ) -> Result<Self, PreprocessedValidationError> {
        let expected = prover_statement
            .statement()
            .airs()
            .iter()
            .any(|a| a.kernel_spec().preprocessed_width() > 0);
        let actual = preprocessed.is_some();
        if expected != actual {
            return Err(PreprocessedValidationError::PresenceMismatch { expected, actual });
        }
        if let Some(p) = preprocessed {
            validate_preprocessed(config, &prover_statement, p)?;
        }
        let (statement, traces) = prover_statement.into_parts();
        Ok(Self { config, statement, traces, preprocessed })
    }

    /// Check constraints without consuming this instance or rebuilding any fixed matrices.
    ///
    /// Both passes and witness construction borrow the validated setup in AIR instance order.
    /// As in [`crate::check_constraints`], debug challenges omit the protocol commitments.
    ///
    /// # Panics
    /// Panics if a witness has invalid dimensions or any constraint fails.
    pub fn check_constraints(&self)
    where
        MA::Air: AirWitness<F>,
    {
        crate::debug::check_with_traces(
            &self.statement,
            &self.traces,
            Some(self.preprocessed.map(Preprocessed::raw_traces).unwrap_or_default()),
            self.config.challenger(),
        );
    }

    /// Consume this instance and return the proof with its verifier statement.
    ///
    /// For a Miden instance, initialize `challenger` with
    /// [`protocol_challenger(config)`](crate::config::protocol_challenger) using this instance's
    /// config.
    pub fn prove(
        self,
        challenger: SC::Challenger,
    ) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
    where
        MA::Air: AirWitness<F>,
        <MA::Air as AirKernel<F>>::Prepared<EF::ExtensionPacking>: Sync,
    {
        prove(self, challenger, false)
    }

    /// Benchmark the same proof by evaluating every AIR on the shared quotient domain.
    ///
    /// This only widens per-AIR evaluation to the already checked maximum. The constraints,
    /// mathematical degree bounds, commitment width and verifier remain unchanged.
    #[cfg(any(test, feature = "testing"))]
    pub fn prove_with_uniform_quotient(
        self,
        challenger: SC::Challenger,
    ) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
    where
        MA::Air: AirWitness<F>,
        <MA::Air as AirKernel<F>>::Prepared<EF::ExtensionPacking>: Sync,
    {
        prove(self, challenger, true)
    }

    /// Borrow the STARK configuration.
    pub fn config(&self) -> &SC {
        self.config
    }

    /// Borrow the verifier-side statement (the AIRs + public inputs).
    pub fn statement(&self) -> &Statement<F, EF, MA> {
        &self.statement
    }

    /// Consume the prover instance and return its verifier-side statement.
    pub fn into_statement(self) -> Statement<F, EF, MA> {
        self.statement
    }

    /// Commitment observed by the protocol when this statement uses fixed tables.
    pub fn preprocessed_commitment(&self) -> Option<<SC::Lmcs as Lmcs>::Commitment> {
        self.preprocessed.map(Preprocessed::commitment)
    }
}

/// Prove a [`ProverInstance`].
///
/// The caller's challenger must already be bound to protocol parameters and
/// AIR configurations — see the module-level docs. The statement's `air_inputs`
/// and `aux_inputs` are absorbed internally via
/// [`Statement::observe`](crate::air::Statement::observe); both prover and verifier
/// must carry the same statement.
///
/// # Trust contract
///
/// `prove` validates ONLY untrusted runtime inputs and returns typed
/// [`ProverError`] on failure. AIR structural correctness is the
/// implementer's contract — call [`crate::debug::assert_prover_setup`]
/// from your test harness to enforce it in debug builds.
///
/// ## Validated
/// - per AIR: `air.kernel_spec().num_public_values == statement.air_inputs()[i].len()`
/// - `statement.aux_inputs().len() <= multi_air.max_aux_inputs()`
/// - `prover_statement.traces().len() == statement.airs().len()` and `<= u8::MAX + 1`
/// - per AIR: `trace.width() == air.kernel_spec().main_width`
/// - per AIR: `trace.height().is_power_of_two()`
/// - per AIR: `trace.height() >= max periodic column length`
/// - Each quotient allocation covers the actual-height degree and fits the PCS blowup.
/// - LDE domain fits the field's two-adicity (via `LiftedDomain::try_canonical`)
/// - Preprocessed bundle presence, shape, and config-dependent LDE dimensions via `ProverInstance`
///   construction
///
/// ## AIR implementer responsibilities
/// - AIR structural shape (positive `aux_width`, power-of-two periodic columns, window size 2)
/// - [`AirWitness::build_aux_trace`] output dimensions are asserted before the auxiliary
///   commitment.
///
/// # Arguments
/// - `instance`: the config, the validated prover statement (AIRs, per-AIR `air_inputs`, and
///   per-AIR traces, all in instance order), and the optional preprocessed bundle
/// - `challenger`: Fiat-Shamir challenger pre-bound to protocol parameters and AIR configurations
///
/// # Returns
/// `Ok((StarkOutput { digest, proof }, statement))`, or a [`ProverError`] if validation fails.
#[instrument(target = "miden::vm::prove", level = "trace", name = "prove", skip_all)]
fn prove<F, EF, MA, SC>(
    instance: ProverInstance<'_, F, EF, MA, SC>,
    mut challenger: SC::Challenger,
    uniform_quotient: bool,
) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
    MA::Air: AirWitness<F>,
    <MA::Air as AirKernel<F>>::Prepared<EF::ExtensionPacking>: Sync,
{
    let ProverInstance { config, statement, traces, preprocessed } = instance;
    let airs = statement.airs();
    let air_inputs = statement.air_inputs();
    let trace_heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
    let trace_order = TraceOrder::from_trace_heights::<F, _>(airs, &trace_heights)
        .expect("prover setup and AIR contracts should ensure valid trace heights");

    let log_blowup = config.pcs().log_blowup();
    let mut layouts = Vec::with_capacity(airs.len());
    let ExecutionPlan {
        air_to_preprocessed_trace,
        mut log_quotient_degrees,
        max_log_quotient_degree: log_quotient_degree,
        max_lde_domain,
        domains: instance_domains,
        ..
    } = ExecutionPlan::new_with_layouts(airs, &trace_order, log_blowup, |layout| {
        layouts.push(layout);
    })?;
    if uniform_quotient {
        log_quotient_degrees.fill(log_quotient_degree);
    }
    let air_refs: Vec<&MA::Air> = airs.iter().collect();
    let proof_ordered_airs = trace_order.to_proof_order(&air_refs);

    let grinding = config.grinding();
    config.pcs().validate_domain(&max_lde_domain, grinding.pcs())?;
    grinding.validate_field::<F>()?;

    // Observe the preprocessed commitment first (when present); it is part of
    // the statement and binds Fiat-Shamir before any other instance data.
    if let Some(preprocessed) = preprocessed {
        challenger.observe(preprocessed.commitment());
    }

    // `Statement::observe` absorbs statement-owned inputs. The protocol then
    // binds the instance count and each log trace height in instance order.
    statement.observe(&mut challenger, trace_order.log_heights());
    trace_order.observe_shape::<F, _>(&mut challenger);

    let mut channel = ProverTranscript::new(challenger);

    // Pair the max LDE domain with the quotient degree. The `EvaluationDomain`
    // now flows through the constraint and quotient layers. Per-instance variants
    // are pre-built so the constraint loop just indexes into a `Vec`.
    let max_eval_domain = max_lde_domain.evaluation_domain(log_quotient_degree);
    let instance_eval_domains: Vec<_> = instance_domains
        .iter()
        .map(|d| d.evaluation_domain(log_quotient_degree))
        .collect();

    // Quotient evaluation coset: a sub-coset of the LDE coset where Q is evaluated
    // before being decomposed into D chunks and committed on the LDE coset itself.
    let max_quotient_height = max_eval_domain.size();

    // 1. Commit all main traces (trace order — ascending height).
    //
    // Clone with blowup × capacity so the DFT resize doesn't reallocate.
    let blowup = 1 << log_blowup as usize;
    let main_traces: Vec<_> = trace_order
        .instance_indices()
        .iter()
        .map(|&instance_idx| {
            let trace = &traces[instance_idx as usize];
            let src = &trace.values;
            let mut values = Vec::with_capacity(src.len() * blowup);
            #[cfg(feature = "concurrent")]
            if current_num_threads() == 1 {
                values.extend_from_slice(src);
            } else {
                // Indexed collection preserves row-major order while first-touching pages across
                // the Rayon pool.
                src.par_iter().copied().collect_into_vec(&mut values);
            }
            #[cfg(not(feature = "concurrent"))]
            values.extend_from_slice(src);
            RowMajorMatrix::new(values, trace.width())
        })
        .collect();
    let main_committed = trace_span!(target: "miden::vm::prove", "commit to main traces")
        .in_scope(|| commit_traces(config, &instance_domains, main_traces));
    channel.send_commitment(main_committed.root());

    // 2. Sample randomness, build aux traces, and commit them
    let max_num_randomness = proof_ordered_airs
        .iter()
        .map(|air| air.kernel_spec().num_challenges)
        .max()
        .unwrap_or(0);

    trace_span!(target: "miden::vm::prove", "auxiliary grind", bits = grinding.auxiliary())
        .in_scope(|| channel.grind(grinding.auxiliary()));
    let randomness: Vec<EF> = (0..max_num_randomness)
        .map(|_| channel.sample_algebra_element::<EF>())
        .collect();

    // Validate each witness before committing its columns or consuming its exports.
    let preprocessed_traces = preprocessed.map(Preprocessed::raw_traces);
    let aux_inputs = statement.aux_inputs();
    let (mut aux_traces_ef, mut all_aux_values): (Vec<_>, Vec<_>) =
        trace_span!(target: "miden::vm::prove", "build aux traces").in_scope(|| {
            airs.par_iter()
                .zip(traces.par_iter())
                .enumerate()
                .map(|(air_index, (air, main))| {
                    let spec = air.kernel_spec();
                    let num_randomness = spec.num_challenges;
                    debug_assert!(
                        randomness.len() >= num_randomness,
                        "AIR requested more aux randomness than the shared challenge pool contains",
                    );
                    let preprocessed_trace =
                        preprocessed_traces.and_then(|traces| traces[air_index].as_ref());
                    let aux = air.build_aux_trace(AuxTraceInputs {
                        main,
                        preprocessed: preprocessed_trace,
                        public_values: &air_inputs[air_index],
                        statement: aux_inputs,
                        challenges: &randomness[..num_randomness],
                    });
                    spec.assert_aux_shape(air_index, main.height(), &aux);
                    (aux.columns, aux.exports)
                })
                .unzip()
        });

    // Mirror the verifier's external assertion evaluation while aux values are
    // still in instance order. This is cheap and catches malformed statements
    // early; it could become a debug assertion if proving needs to skip this
    // verifier-side sanity check.
    let aux_views: Vec<&[EF]> = all_aux_values.iter().map(Vec::as_slice).collect();
    let assertions = statement
        .eval_external(&randomness, &aux_views, trace_order.log_heights())
        .map_err(ProverError::Reduction)?;
    for (k, assertion) in assertions.iter().enumerate() {
        if *assertion != EF::ZERO {
            return Err(ProverError::ExternalAssertionFailed { assertion: k });
        }
    }

    // Auxiliary trace construction is the last use of the main traces. Release
    // them before the quotient and opening phases.
    drop(traces);

    // External assertions are defined in instance-order terms; now reorder aux
    // traces and aux values to proof order for commitment and the prover loop.
    trace_order.reorder_to_proof_in_place(&mut aux_traces_ef);
    trace_order.reorder_to_proof_in_place(&mut all_aux_values);

    // Flatten EF -> F and commit aux traces
    let aux_traces: Vec<RowMajorMatrix<F>> = aux_traces_ef
        .into_iter()
        .map(|aux| {
            let base_width = aux.width() * EF::DIMENSION;
            let base_values = <EF as BasedVectorSpace<F>>::flatten_to_base(aux.values);
            RowMajorMatrix::new(base_values, base_width)
        })
        .collect();

    let aux_committed = trace_span!(target: "miden::vm::prove", "commit to aux traces")
        .in_scope(|| commit_traces(config, &instance_domains, aux_traces));
    channel.send_commitment(aux_committed.root());

    // Observe aux values into the transcript (binds to Fiat-Shamir state).
    // When no AIR has aux columns, each entry is empty so nothing is sent.
    for vals in &all_aux_values {
        for &val in vals {
            channel.send_algebra_element(val);
        }
    }

    // 3. Sample constraint folding alpha and accumulation beta
    trace_span!(target: "miden::vm::prove", "composition grind", bits = grinding.composition())
        .in_scope(|| channel.grind(grinding.composition()));
    let alpha: EF = channel.sample_algebra_element::<EF>();
    let beta: EF = channel.sample_algebra_element::<EF>();

    // 4. Evaluate constraints and accumulate quotient evaluations with beta folding.
    //
    // Per AIR (ascending height):
    //   1. Evaluate Q_j = (alpha-folded constraints) / Z_{H_j} on the native quotient domain
    //      (divide fused into the eval write).
    //   2. If D_j < D_max, upsample Q_j to the per-trace target domain.
    //   3. Cyclically extend the accumulator and Horner-fold: acc <- acc * beta + Q_j.
    //
    // Contributions supply the accumulator's storage, so reserving here would be discarded
    // on the first fold.
    let mut accumulator: Vec<EF> = Vec::new();

    trace_span!(target: "miden::vm::prove", "evaluate constraints").in_scope(|| {
        for (i, &air) in proof_ordered_airs.iter().enumerate() {
            let this_log_quotient_degree = log_quotient_degrees[i];
            let this_quotient_degree = 1usize << this_log_quotient_degree;

            // Per-AIR native quotient evaluation domain `gJ_j` (size n_j · D_j,
            // before upsampling to n_j · D_max).
            let this_quotient_eval_domain =
                instance_domains[i].evaluation_domain(this_log_quotient_degree);
            // Target after upsample to D_max (size n_j · D_max).
            let this_target_quotient_height = instance_eval_domains[i].size();

            // Truncate the committed LDE to the AIR's native quotient evaluation domain gJ_j.
            // Since B >= D_j, the committed LDE on gK (size N*B) contains gJ_j as a prefix in
            // bit-reversed storage, so this is a zero-copy view.
            let main_on_gj = main_committed.evals_on_quotient_domain(i, &this_quotient_eval_domain);
            let aux_on_gj = aux_committed.evals_on_quotient_domain(i, &this_quotient_eval_domain);

            // Preprocessed view: fetched only when this AIR declares preprocessed
            // columns. Resolve the committed trace via the inverse mapping
            // `air_to_preprocessed_trace[instance_idx]`; it shares the max-LDE coset with
            // the main trace, so `evals_on_quotient_domain` truncates it to this
            // AIR's quotient domain the same way.
            let preproc_on_gj = preprocessed.and_then(|p| {
                let instance_idx = trace_order.instance_indices()[i] as usize;
                air_to_preprocessed_trace[instance_idx].map(|preprocessed_trace_idx| {
                    p.committed().evals_on_quotient_domain(
                        preprocessed_trace_idx,
                        &this_quotient_eval_domain,
                    )
                })
            });

            let spec = air.kernel_spec();
            let periodic_lde =
                PeriodicLde::build(&this_quotient_eval_domain, spec.periodic_columns_matrix());

            let mut quotient_evals = EF::zero_vec(this_quotient_eval_domain.size());
            let aux_values_i = &all_aux_values[i];
            let inv_z_h = this_quotient_eval_domain.inv_vanishing_evals();

            tracing::debug_span!(target: "miden::vm::prove",
                "eval_instance",
                instance = i,
                native_height = this_quotient_eval_domain.size(),
                target_height = this_target_quotient_height,
                native_degree = this_quotient_degree,
                target_degree = 1 << log_quotient_degree as usize,
            )
            .in_scope(|| {
                evaluate_constraints_into::<F, EF, _>(
                    &mut quotient_evals,
                    air,
                    &main_on_gj,
                    preproc_on_gj.as_ref(),
                    &aux_on_gj,
                    &this_quotient_eval_domain,
                    alpha,
                    &randomness[..spec.num_challenges],
                    &air_inputs[trace_order.instance_indices()[i] as usize],
                    &periodic_lde,
                    &layouts[i],
                    aux_values_i,
                    &inv_z_h,
                );
            });

            if this_log_quotient_degree < log_quotient_degree {
                let added_bits = (log_quotient_degree - this_log_quotient_degree) as usize;
                quotient_evals = tracing::debug_span!(target: "miden::vm::prove",
                    "upsample_quotient",
                    instance = i,
                    from = this_quotient_eval_domain.size(),
                    to = this_target_quotient_height,
                )
                .in_scope(|| {
                    quotient::upsample_evals::<F, EF, _>(config.dft(), quotient_evals, added_bits)
                });
            }

            debug_assert_eq!(quotient_evals.len(), this_target_quotient_height);

            // Cyclically extend the running accumulator to the per-AIR target height and
            // Horner-fold this AIR's contribution in: acc <- acc * beta + Q_j.
            tracing::debug_span!(target: "miden::vm::prove",
                "cyclic_extend_and_accumulate",
                acc_len = accumulator.len(),
                target = this_target_quotient_height
            )
            .in_scope(|| {
                quotient::cyclic_extend_and_accumulate(&mut accumulator, quotient_evals, beta);
            });
        }
    });

    debug_assert_eq!(accumulator.len(), max_quotient_height);

    // 5. Commit quotient.
    let quotient_committed =
        trace_span!(target: "miden::vm::prove", "commit to quotient poly chunks")
            .in_scope(|| quotient::commit_quotient(config, accumulator, &max_eval_domain));
    channel.send_commitment(quotient_committed.root());

    // 6. Sample OOD point (outside H and gK)
    trace_span!(target: "miden::vm::prove", "OOD grind", bits = grinding.ood())
        .in_scope(|| channel.grind(grinding.ood()));
    let z: EF = max_lde_domain.sample_ood_point(&mut channel);
    let h = max_lde_domain.trace_subgroup().generator();
    let z_next = z * h;

    // 7. Open via PCS. The prover and verifier use the same group order:
    // `[preprocessed?, main, aux, quotient]`.
    let mut trees = Vec::with_capacity(4);
    if let Some(p) = preprocessed {
        trees.push(p.committed().tree());
    }
    trees.push(main_committed.tree());
    trees.push(aux_committed.tree());
    trees.push(quotient_committed.tree());

    trace_span!(target: "miden::vm::prove", "open").in_scope(|| {
        open_with_channel::<
            F,
            EF,
            SC::Lmcs,
            RowMajorMatrix<F>,
            _,
            { crate::security::NUM_OOD_POINTS as usize },
        >(
            *config.pcs(),
            grinding.pcs(),
            config.lmcs(),
            &max_lde_domain,
            [z, z_next],
            &trees,
            &mut channel,
        )
    });

    let (digest, transcript) = channel.finalize();
    let proof = StarkProofData {
        log_trace_heights: trace_order.log_heights().to_vec(),
        transcript,
    };
    Ok((StarkOutput { digest, proof }, statement))
}

/// Errors from proving — runtime validation failures of caller-supplied data.
/// The AIR's structural contract is trusted (see the crate-level trust model).
#[derive(Debug, Error)]
pub enum ProverError {
    #[error(transparent)]
    Parameters(#[from] crate::pcs::PcsParamsError),
    #[error(transparent)]
    Instance(#[from] InstanceError),
    #[error(transparent)]
    Domain(#[from] DomainError),
    #[error("external assertion evaluation failed: {0}")]
    Reduction(ReductionError),
    #[error("external assertion {assertion} is non-zero")]
    ExternalAssertionFailed {
        /// Index into the assertions vector returned by
        /// [`Statement::eval_external`](crate::air::Statement::eval_external).
        assertion: usize,
    },
}
