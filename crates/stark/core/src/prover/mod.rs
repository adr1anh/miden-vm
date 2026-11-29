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
//! 1. **Protocol parameters** — e.g. the STARK configuration, blowup factor, and any
//!    application-level domain separator.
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
//! Pre-seed the challenger so statement data stays out of the proof:
//!
//! ```ignore
//! // --- Bind protocol parameters + AIR configurations into Fiat-Shamir ---
//! let mut ch = Challenger::new(perm.clone());
//! ch.observe_slice(&b"MY_APP_V1".map(|b| F::from_u8(b)));  // domain separator
//! ch.observe(F::from_u8(config.pcs().log_blowup()));        // protocol parameters
//! // ... bind AIR configurations + air ordering (see below) ...
//!
//! // --- Prove ---
//! let prover_instance = ProverInstance::new(&config, prover_statement, None)?;
//! let (output, statement) = prover_instance.prove(ch)?;
//!
//! // --- Verify (identical binding + the same statement) ---
//! let mut ch = Challenger::new(perm);
//! ch.observe_slice(&b"MY_APP_V1".map(|b| F::from_u8(b)));
//! ch.observe(F::from_u8(config.pcs().log_blowup()));
//! let verifier_instance = VerifierInstance::new(&config, &statement, None)?;
//! let verifier_digest = verifier_instance.verify(&output.proof, ch)?;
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

pub(crate) mod blinded;
pub(crate) mod commit;
pub(crate) mod constraints;
pub(crate) mod periodic;
pub(crate) mod quotient;

use alloc::vec::Vec;

pub use blinded::{BlindedProverError, BlindedProverInstance};
pub use commit::BlindedTraceError;
use commit::{Committed, commit_traces};
use constraints::{evaluate_constraints_into, layout::get_constraint_layout};
use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
use periodic::PeriodicLde;
pub use quotient::blinded::BlindedQuotientError;
use rand::{
    CryptoRng,
    distr::{Distribution, StandardUniform},
};
use thiserror::Error;
use tracing::{instrument, trace_span};

use crate::{
    StarkConfig,
    air::{
        BaseAir, InstanceError, LiftedAir, MultiAir, ProverStatement, ReductionError, Statement,
    },
    domain::{Coset, DomainError, LiftedDomain, log_quotient_degree},
    lmcs::Lmcs,
    order::TraceOrder,
    pcs::{DeepMaskLocation, prover::open_with_channel},
    preprocessed::{Preprocessed, PreprocessedValidationError, validate_preprocessed_with_blowup},
    proof::{StarkOutput, StarkProofData, quotient_mask_location},
    transcript::{Channel, ProverChannel, ProverTranscript, TranscriptChallenger},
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
        Self::with_setup_blowup(config, prover_statement, preprocessed, config.pcs().log_blowup())
    }

    fn with_setup_blowup(
        config: &'a SC,
        prover_statement: ProverStatement<F, EF, MA>,
        preprocessed: Option<&'a Preprocessed<F, SC::Lmcs>>,
        log_blowup: u8,
    ) -> Result<Self, PreprocessedValidationError> {
        let expected =
            prover_statement.statement().airs().iter().any(|a| a.preprocessed_width() > 0);
        let actual = preprocessed.is_some();
        if expected != actual {
            return Err(PreprocessedValidationError::PresenceMismatch { expected, actual });
        }
        if let Some(p) = preprocessed {
            validate_preprocessed_with_blowup(config, &prover_statement, p, log_blowup)?;
        }
        let (statement, traces) = prover_statement.into_parts();
        Ok(Self { config, statement, traces, preprocessed })
    }

    /// Consume this instance and return the proof with its verifier statement.
    pub fn prove(
        self,
        challenger: SC::Challenger,
    ) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
    where
        <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
    {
        prove(self, challenger, None)
    }

    /// Prove with an independent random polynomial added to the DEEP composition.
    ///
    /// The quotient commitment includes the mask as a second matrix. Supply a privately seeded
    /// cryptographic RNG and verify with
    /// [`VerifierInstance::with_deep_mask`](crate::VerifierInstance::with_deep_mask).
    /// The underlying witness and quotient chunk encodings still expose their ordinary openings.
    pub fn prove_with_deep_mask(
        self,
        challenger: SC::Challenger,
        rng: &mut impl CryptoRng,
    ) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
    where
        <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
        StandardUniform: Distribution<F>,
    {
        prove(
            self,
            challenger,
            Some(&mut |limbs| {
                for limb in limbs {
                    *limb = StandardUniform.sample(rng);
                }
            }),
        )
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

    /// Commitment to the preprocessed tree, for the verifier's
    /// [`VerifierInstance::new`](crate::VerifierInstance::new); `None` when there
    /// is none.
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
/// - per AIR: `air.num_public_values() == statement.air_inputs()[i].len()`
/// - `statement.aux_inputs().len() <= multi_air.max_aux_inputs()`
/// - `prover_statement.traces().len() == statement.airs().len()` and `<= u8::MAX + 1`
/// - per AIR: `trace.width() == air.width()`
/// - per AIR: `trace.height().is_power_of_two()`
/// - per AIR: `trace.height() >= max periodic column length`
/// - per AIR: `log_quotient_degree(air) <= config.pcs().log_blowup()`
/// - LDE domain fits the field's two-adicity (via `LiftedDomain::try_canonical`)
/// - Preprocessed bundle presence, shape, and config-dependent LDE dimensions via `ProverInstance`
///   construction
///
/// ## Trusted (NOT validated)
/// - AIR structural shape (positive `aux_width`, power-of-two periodic columns, window size 2)
/// - [`crate::air::ProverStatement::build_aux_traces`] output dimensions — a malformed output is
///   caught by the LDE/commit (panic) or by verification, since the verifier re-derives these
///   shapes.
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
    challenger: SC::Challenger,
    fill_mask_coefficients: Option<&mut dyn FnMut(&mut [F])>,
) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    let ProverInstance { config, statement, traces, preprocessed } = instance;
    let airs = statement.airs();
    let air_inputs = statement.air_inputs();
    let trace_heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
    let trace_order = TraceOrder::from_trace_heights::<F, EF, _>(airs, &trace_heights)
        .expect("prover setup and AIR contracts should ensure valid trace heights");

    // Map each AIR to its preprocessed trace index. Only used when a preprocessed
    // tree is present.
    let air_to_preprocessed_trace = if preprocessed.is_some() {
        trace_order.preprocessed_trace_index_for_air::<F, EF, _>(airs)
    } else {
        Vec::new()
    };

    // Borrow each AIR and trace, then reorder both into ascending-height (proof)
    // order. AIRs are passed as `&MA::Air` (the existing constraint code expects
    // a reference); traces likewise via `&RowMajorMatrix<F>`.
    let air_refs: Vec<&MA::Air> = airs.iter().collect();
    let proof_ordered_airs = trace_order.to_proof_order(&air_refs);

    let log_blowup = config.pcs().log_blowup();
    let log_max_trace_height = trace_order.max_log_height();
    let max_lde_domain = LiftedDomain::<F>::try_canonical(log_max_trace_height, log_blowup)?;
    let instance_domains: Vec<_> = trace_order
        .log_heights_proof()
        .iter()
        .map(|&log_h| max_lde_domain.try_sub_domain(log_h))
        .collect::<Result<_, _>>()?;

    let mask = fill_mask_coefficients
        .as_ref()
        .map(|_| quotient_mask_location(preprocessed.is_some()));
    let mut channel = start_transcript(
        challenger,
        &statement,
        &trace_order,
        preprocessed.map(Preprocessed::commitment),
        mask,
    );

    // Infer per-AIR quotient degrees from symbolic analysis (per-AIR optimization).
    let log_quotient_degrees: Vec<u8> = proof_ordered_airs
        .iter()
        .map(|&air| log_quotient_degree::<F, EF, _>(air))
        .collect();
    let log_quotient_degree = log_quotient_degrees
        .iter()
        .copied()
        .max()
        .expect("TraceOrder construction rejects empty AIR sets");
    if log_quotient_degree > log_blowup {
        return Err(DomainError::ConstraintDegreeTooHigh {
            log_quotient: log_quotient_degree,
            log_blowup,
        }
        .into());
    }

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

    let AuxiliaryTraces {
        randomness,
        traces: mut aux_traces_ef,
        values: mut all_aux_values,
    } = build_auxiliary(
        &statement,
        &traces,
        preprocessed.map(Preprocessed::raw_traces),
        &trace_order,
        &mut channel,
    )?;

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

    // Pre-compute per-AIR constraint layouts.
    let layouts: Vec<_> = proof_ordered_airs
        .iter()
        .map(|&air| get_constraint_layout::<F, EF, _>(air))
        .collect();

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

            let periodic_lde =
                PeriodicLde::build(&this_quotient_eval_domain, air.periodic_columns_matrix());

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
                    &this_quotient_eval_domain.selectors(),
                    alpha,
                    &randomness[..air.num_randomness()],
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
        trace_span!(target: "miden::vm::prove", "commit to quotient poly chunks").in_scope(|| {
            if let Some(fill) = fill_mask_coefficients {
                quotient::commit_quotient_with_deep_mask(
                    config,
                    accumulator,
                    &max_eval_domain,
                    &max_lde_domain,
                    fill,
                )
            } else {
                quotient::commit_quotient(config, accumulator, &max_eval_domain)
            }
        });
    channel.send_commitment(quotient_committed.root());

    // 6. Sample OOD point (outside H and gK)
    let points = crate::protocol::opening_points(&max_lde_domain, &max_lde_domain, &mut channel);

    let output = open_proof(
        config,
        &trace_order,
        &max_lde_domain,
        points,
        OpeningCommitments {
            preprocessed: preprocessed.map(Preprocessed::committed),
            main: &main_committed,
            aux: &aux_committed,
            quotient: &quotient_committed,
        },
        mask,
        channel,
    );
    Ok((output, statement))
}

fn start_transcript<F, EF, MA, C, Ch>(
    mut challenger: Ch,
    statement: &Statement<F, EF, MA>,
    trace_order: &TraceOrder,
    setup_root: Option<C>,
    mask: Option<DeepMaskLocation>,
) -> ProverTranscript<F, C, Ch>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    Ch: TranscriptChallenger<F, C>,
{
    crate::protocol::observe_instance(&mut challenger, statement, trace_order, setup_root, mask);
    ProverTranscript::new(challenger)
}

struct AuxiliaryTraces<EF> {
    randomness: Vec<EF>,
    traces: Vec<RowMajorMatrix<EF>>,
    values: Vec<Vec<EF>>,
}

/// Construct auxiliary columns and validate scalar assertions at the original AIR heights.
fn build_auxiliary<F, EF, MA>(
    statement: &Statement<F, EF, MA>,
    traces: &[RowMajorMatrix<F>],
    preprocessed_traces: Option<&[Option<RowMajorMatrix<F>>]>,
    trace_order: &TraceOrder,
    channel: &mut impl ProverChannel<F = F>,
) -> Result<AuxiliaryTraces<EF>, ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    let airs = statement.airs();
    let max_num_randomness = airs.iter().map(|air| air.num_randomness()).max().unwrap_or(0);

    let randomness: Vec<EF> = (0..max_num_randomness)
        .map(|_| channel.sample_algebra_element::<EF>())
        .collect();

    // Build aux traces in instance order. The output shapes are trusted (see
    // trust contract above); a malformed output is caught downstream by the
    // LDE/commit or by verification.
    let air_inputs = statement.air_inputs();
    let aux_inputs = statement.aux_inputs();
    let (traces, values): (Vec<_>, Vec<_>) =
        trace_span!(target: "miden::vm::prove", "build aux traces").in_scope(|| {
            airs.par_iter()
                .zip(traces.par_iter())
                .enumerate()
                .map(|(air_index, (air, main))| {
                    let num_randomness = air.num_randomness();
                    debug_assert!(
                        randomness.len() >= num_randomness,
                        "AIR requested more aux randomness than the shared challenge pool contains",
                    );
                    let preprocessed_trace =
                        preprocessed_traces.and_then(|traces| traces[air_index].as_ref());
                    let (trace, values) = air.build_aux_trace_with_preprocessed(
                        main,
                        preprocessed_trace,
                        &air_inputs[air_index],
                        aux_inputs,
                        &randomness[..num_randomness],
                    );
                    debug_assert_eq!(trace.height(), main.height(), "aux trace height mismatch");
                    debug_assert_eq!(trace.width(), air.aux_width(), "aux trace width mismatch");
                    debug_assert_eq!(
                        values.len(),
                        air.num_aux_values(),
                        "aux values length mismatch"
                    );
                    (trace, values)
                })
                .unzip()
        });

    // Mirror the verifier's external assertion evaluation while aux values are
    // still in instance order. This is cheap and catches malformed statements
    // early; it could become a debug assertion if proving needs to skip this
    // verifier-side sanity check.
    let aux_views: Vec<&[EF]> = values.iter().map(Vec::as_slice).collect();
    let assertions = statement
        .eval_external(&randomness, &aux_views, trace_order.log_heights())
        .map_err(ProverError::Reduction)?;
    for (k, assertion) in assertions.iter().enumerate() {
        if *assertion != EF::ZERO {
            return Err(ProverError::ExternalAssertionFailed { assertion: k });
        }
    }

    Ok(AuxiliaryTraces { randomness, traces, values })
}

struct OpeningCommitments<'a, F: TwoAdicField, L: Lmcs<F = F>> {
    preprocessed: Option<&'a Committed<F, RowMajorMatrix<F>, L>>,
    main: &'a Committed<F, RowMajorMatrix<F>, L>,
    aux: &'a Committed<F, RowMajorMatrix<F>, L>,
    quotient: &'a Committed<F, RowMajorMatrix<F>, L>,
}

/// Open the commitment groups in wire order and store the original instance heights.
fn open_proof<F, EF, SC>(
    config: &SC,
    trace_order: &TraceOrder,
    pcs_domain: &LiftedDomain<F>,
    points: [EF; 2],
    commitments: OpeningCommitments<'_, F, SC::Lmcs>,
    mask: Option<DeepMaskLocation>,
    mut channel: ProverTranscript<F, <SC::Lmcs as Lmcs>::Commitment, SC::Challenger>,
) -> StarkOutput<F, EF, SC>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    let trees: Vec<_> = commitments
        .preprocessed
        .into_iter()
        .chain([commitments.main, commitments.aux, commitments.quotient])
        .map(Committed::tree)
        .collect();
    trace_span!(target: "miden::vm::prove", "open").in_scope(|| {
        open_with_channel::<F, EF, SC::Lmcs, RowMajorMatrix<F>, _, 2>(
            config.pcs(),
            config.lmcs(),
            pcs_domain,
            points,
            &trees,
            mask,
            &mut channel,
        )
    });

    let (digest, transcript) = channel.finalize();
    let proof = StarkProofData {
        log_trace_heights: trace_order.log_heights().to_vec(),
        transcript,
    };
    StarkOutput { digest, proof }
}

/// Errors from proving — runtime validation failures of caller-supplied data.
/// The AIR's structural contract is trusted (see the crate-level trust model).
#[derive(Debug, Error)]
pub enum ProverError {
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
