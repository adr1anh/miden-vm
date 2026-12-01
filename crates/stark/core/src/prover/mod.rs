//! Lifted STARK prover.
//!
//! [`ProverInstance::prove`] proves ordinary witnesses. [`ProverInstance::new_blinded`]
//! prepares a [`BlindedProverInstance`] whose [`prove`](BlindedProverInstance::prove) method
//! takes a private RNG. Both support AIR batches with different trace heights.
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
//!    [`VerifierInstance::verify`](crate::VerifierInstance::verify). Bind the AIRs in instance
//!    order. Both sides derive main and auxiliary commitment order from the AIRs, original trace
//!    heights, and protocol parameters.
//!
//! Both profiles bind the optional setup root, absorb public inputs via [`Statement::observe`],
//! then observe the length and contents of the public shape. It contains the original log trace
//! heights in instance order, followed in ZK mode by the physical lift exponents.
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
//! // ... bind AIR configurations in instance order (see below) ...
//!
//! // --- Prove ---
//! let prover_instance = ProverInstance::new(&config, prover_statement, None)?;
//! let (output, statement) = prover_instance.prove(ch)?;
//!
//! // --- Verify (identical binding + the same statement) ---
//! let mut ch = Challenger::new(perm);
//! ch.observe_slice(&b"MY_APP_V1".map(|b| F::from_u8(b)));
//! ch.observe(F::from_u8(config.pcs().log_blowup()));
//! // ... bind the same AIR configurations in instance order ...
//! let verifier_instance = VerifierInstance::new(&config, &statement, None)?;
//! let verifier_digest = verifier_instance.verify(&output.proof, ch)?;
//! assert_eq!(output.digest, verifier_digest);
//! ```
//!
//! ## Multi-AIR binding example
//!
//! ```text
//! // Bind the AIR configurations in the order the statement supplies them.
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
use commit::{Committed, OrdinaryEncoder};
use p3_field::{BasedVectorSpace, ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use p3_maybe_rayon::prelude::*;
pub use quotient::blinded::BlindedQuotientError;
use quotient::evaluation::{QuotientCosets, QuotientEvaluator};
use thiserror::Error;
use tracing::{instrument, trace_span};

use crate::{
    StarkConfig,
    air::{
        BaseAir, InstanceError, LiftedAir, MultiAir, ProverStatement, ReductionError, Statement,
    },
    domain::DomainError,
    lmcs::Lmcs,
    order::{TraceOrder, reorder_to_commitment},
    pcs::prover::open_with_channel,
    preprocessed::{Preprocessed, PreprocessedValidationError, validate_preprocessed_with_blowup},
    proof::{StarkOutput, StarkProofData},
    protocol::{ProtocolGeometry, opening_points},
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
        Self::with_setup_blowup(
            config,
            prover_statement,
            preprocessed,
            config.pcs().log_blowup() + u8::from(config.shared_preprocessed()),
        )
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
        prove(self, challenger)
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
) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), ProverError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
    MA: MultiAir<F, EF>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    let trace_heights: Vec<usize> = instance.traces.iter().map(Matrix::height).collect();
    let airs = instance.statement.airs();
    let order = TraceOrder::from_trace_heights::<F, EF, _>(airs, &trace_heights)
        .expect("prover setup and AIR contracts should ensure valid trace heights");
    let geometry = ProtocolGeometry::ordinary::<EF, _>(airs, order, instance.config.pcs())?;
    prove_rounds(instance, &geometry, challenger, OrdinaryEncoder)
}

trait Encode<F: TwoAdicField, EF: ExtensionField<F>, SC: StarkConfig<F, EF>> {
    type Error: From<ProverError>;

    fn commit_traces(
        &mut self,
        config: &SC,
        geometry: &ProtocolGeometry<F>,
        traces: impl DoubleEndedIterator<Item = RowMajorMatrix<F>> + ExactSizeIterator,
    ) -> Result<TraceCommitment<F, SC::Lmcs>, Self::Error>;

    fn commit_quotient(
        &mut self,
        config: &SC,
        geometry: &ProtocolGeometry<F>,
        evals: Vec<EF>,
    ) -> Result<TraceCommitment<F, SC::Lmcs>, Self::Error>;
}

fn prove_rounds<F, EF, MA, SC, E>(
    instance: ProverInstance<'_, F, EF, MA, SC>,
    geometry: &ProtocolGeometry<F>,
    mut challenger: SC::Challenger,
    mut encoder: E,
) -> Result<(StarkOutput<F, EF, SC>, Statement<F, EF, MA>), E::Error>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
    E: Encode<F, EF, SC>,
    <MA::Air as LiftedAir<F, EF>>::EvalData<F::Packing, EF::ExtensionPacking>: Sync,
{
    let ProverInstance { config, statement, traces, preprocessed } = instance;
    let order = &geometry.order;
    geometry.observe_statement(
        &mut challenger,
        &statement,
        preprocessed.map(Preprocessed::commitment),
    );
    let mut channel = ProverTranscript::new(challenger);

    let main_traces = geometry.commitment_order().iter().map(|&instance| {
        let trace = &traces[usize::from(instance)];
        if geometry.is_zk() {
            return trace.clone();
        }
        // Reserve LDE capacity while retaining the original rows for auxiliary construction.
        let mut values =
            Vec::with_capacity(trace.values.len() * (1usize << config.pcs().log_blowup()));
        #[cfg(feature = "concurrent")]
        if current_num_threads() > 1 {
            // First-touch the reserved pages across the Rayon pool in row-major order.
            trace.values.par_iter().copied().collect_into_vec(&mut values);
        } else {
            values.extend_from_slice(&trace.values);
        }
        #[cfg(not(feature = "concurrent"))]
        values.extend_from_slice(&trace.values);
        RowMajorMatrix::new(values, trace.width())
    });
    let main = trace_span!(target: "miden::vm::prove", "commit to main traces")
        .in_scope(|| encoder.commit_traces(config, geometry, main_traces))?;
    channel.send_commitment(main.root());

    let AuxiliaryTraces { randomness, traces: mut aux, values } = build_auxiliary(
        &statement,
        &traces,
        preprocessed.map(Preprocessed::raw_traces),
        order,
        &mut channel,
    )?;
    // Only the commitments and auxiliary scalars are needed for the remaining rounds.
    drop(traces);
    reorder_to_commitment(&mut aux, geometry.commitment_order());
    let aux_traces = aux.into_iter().map(|trace| {
        let width = trace.width() * EF::DIMENSION;
        let values = <EF as BasedVectorSpace<F>>::flatten_to_base(trace.values);
        RowMajorMatrix::new(values, width)
    });
    let aux = trace_span!(target: "miden::vm::prove", "commit to aux traces")
        .in_scope(|| encoder.commit_traces(config, geometry, aux_traces))?;
    channel.send_commitment(aux.root());
    for position in geometry.positions() {
        channel.send_algebra_slice(&values[position.instance]);
    }

    let alpha = channel.sample_algebra_element::<EF>();
    let beta = channel.sample_algebra_element::<EF>();
    let preprocessed = preprocessed.map(Preprocessed::committed);
    let evaluator = QuotientEvaluator {
        airs: statement.airs(),
        main: &main,
        aux: &aux,
        preprocessed,
        public_values: statement.air_inputs(),
        randomness: &randomness,
        aux_values: &values,
        alpha,
    };
    let evals = evaluator.aggregate(
        config.dft(),
        beta,
        &geometry.aggregate_grid(),
        if geometry.is_zk() {
            QuotientCosets::ReconstructionAndExtra {
                chunks: geometry.reconstruction.quotient_degree(),
            }
        } else {
            QuotientCosets::All
        },
        geometry.positions(),
        |position| geometry.quotient_sampling_domains(position.instance),
    );
    let quotient = trace_span!(target: "miden::vm::prove", "commit to quotient poly chunks")
        .in_scope(|| encoder.commit_quotient(config, geometry, evals))?;

    channel.send_commitment(quotient.root());
    let points = opening_points(&geometry.pcs_max, geometry.reconstruction.lifted(), &mut channel);
    let trees: Vec<_> = preprocessed
        .into_iter()
        .chain([&main, &aux, &quotient])
        .map(Committed::tree)
        .collect();
    trace_span!(target: "miden::vm::prove", "open").in_scope(|| {
        open_with_channel::<F, EF, SC::Lmcs, RowMajorMatrix<F>, _, 2>(
            config.pcs(),
            config.lmcs(),
            &geometry.pcs_max,
            points,
            &trees,
            geometry.is_zk(),
            u8::from(preprocessed.is_some() && config.shared_preprocessed() && !geometry.is_zk()),
            &mut channel,
        )
    });

    let (digest, transcript) = channel.finalize();
    let proof = StarkProofData {
        trace_shape: order.shape().to_vec(),
        transcript,
    };
    Ok((StarkOutput { digest, proof }, statement))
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
    let max_num_randomness = airs.iter().map(LiftedAir::num_randomness).max().unwrap_or(0);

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

type TraceCommitment<F, L> = Committed<F, RowMajorMatrix<F>, L>;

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
