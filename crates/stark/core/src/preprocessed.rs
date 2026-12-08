//! Preprocessed data: the fixed per-AIR matrices and their committed LDE tree.
//!
//! Preprocessed columns are *fixed circuit data* (lookup tables, selectors)
//! declared by [`LiftedAir::spec`], materialized by [`BaseAir::preprocessed_trace`] and committed
//! at setup. The prover holds the raw matrices plus their LDE tree (the
//! [`Preprocessed`] bundle, which can be borrowed across proofs); the
//! verifier holds a trusted [`SetupIdentity`] associating the fixed commitment with
//! ordered descriptors and the selected PCS blowup and LMCS alignment.
//!
//! [`Preprocessed::build`] caches the by-value [`BaseAir::preprocessed_trace`]
//! evals and builds the aligned LDE tree using the supplied STARK config. The
//! resulting bundle is tied to that config's PCS blowup and LMCS alignment.
//! `validate_preprocessed` checks a bundle against a prover statement and
//! config; it runs at [`ProverInstance::new`](crate::ProverInstance::new)
//! construction time, so the prover never re-checks the shape.

use alloc::vec::Vec;

use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, TwoAdicField};
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use thiserror::Error;
use tracing::trace_span;

use crate::{
    StarkConfig,
    air::{AirKernel, BaseAir, LiftedAir, MultiAir, ProverStatement, Statement, log2_strict_u8},
    domain::LiftedDomain,
    lmcs::{Lmcs, LmcsError, LmcsTree, tree_indices::TreeIndices},
    order::{ShapeError, TraceOrder},
    prover::commit::Committed,
};

/// Association of a trusted fixed-setup root with immutable AIR and PCS metadata.
///
/// This does not authenticate an arbitrary root, evaluator or fixed-matrix contents. The caller
/// supplies a trusted root; ordered fingerprints, blowup and alignment prevent accidentally
/// reusing it with different relation/configuration metadata. Execution allocation is deliberately
/// excluded, so a kernel may raise its quotient capacity while reusing the same fixed setup.
/// Only the commitment, never these fingerprints, is observed by the protocol transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupIdentity<C> {
    commitment: C,
    fingerprints: Vec<[u8; 32]>,
    log_blowup: u8,
    alignment: usize,
}

impl<C> SetupIdentity<C> {
    /// Associate an existing trusted root without constructing any fixed table.
    ///
    /// Optional setup presence is checked by the instance constructor. This constructor does not
    /// prove that `commitment` is the root of the declared matrices.
    pub fn new<F, EF, MA, SC>(commitment: C, statement: &Statement<F, EF, MA>, config: &SC) -> Self
    where
        F: TwoAdicField,
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF>,
        SC: StarkConfig<F, EF>,
        SC::Lmcs: Lmcs<Commitment = C>,
    {
        Self {
            commitment,
            fingerprints: statement
                .airs()
                .iter()
                .map(|kernel| kernel.descriptor().fingerprint())
                .collect(),
            log_blowup: config.pcs().log_blowup(),
            alignment: config.lmcs().alignment(),
        }
    }

    pub fn commitment(&self) -> &C {
        &self.commitment
    }

    /// Descriptor fingerprints in AIR instance order, including AIRs without fixed data.
    pub fn fingerprints(&self) -> &[[u8; 32]] {
        &self.fingerprints
    }

    pub fn log_blowup(&self) -> u8 {
        self.log_blowup
    }

    pub fn alignment(&self) -> usize {
        self.alignment
    }
}

// ============================================================================
// Preprocessed
// ============================================================================

/// Fixed per-AIR preprocessed data: the cached raw matrices plus their
/// committed LDE tree.
///
/// `traces[i]` is `Some` exactly when AIR `i` declares preprocessed columns;
/// the LDE tree commits one LDE trace per such AIR, in proof order. Built at
/// setup via [`Preprocessed::build`] and borrowed by prover instances.
///
/// Parameterized over the LMCS `L` rather than a full [`StarkConfig`] so the
/// value can be borrowed by prover instances with the same commitment type. The
/// bundle is still tied to the PCS blowup and LMCS alignment used at build time;
/// `validate_preprocessed` checks those config-dependent dimensions.
pub struct Preprocessed<F, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    /// Per-AIR raw preprocessed matrices in instance order; `None` where the
    /// AIR declares none. The cached [`BaseAir::preprocessed_trace`] evals —
    /// `preprocessed_trace` re-allocates on every call, so they are computed
    /// once here and retained for validation, auxiliary-trace construction,
    /// and `check_constraints`.
    traces: Vec<Option<RowMajorMatrix<F>>>,
    /// Committed LDE tree, one committed LDE trace per preprocessed AIR.
    committed: Committed<F, RowMajorMatrix<F>, L>,
    identity: SetupIdentity<L::Commitment>,
}

impl<F, L> Preprocessed<F, L>
where
    F: TwoAdicField,
    L: Lmcs<F = F>,
{
    /// Build the preprocessed bundle from a statement's AIRs, or `None` when no
    /// AIR declares preprocessed columns.
    ///
    /// Calls [`BaseAir::preprocessed_trace`] once per AIR (caching the by-value
    /// result), then LDEs the declared matrices — sorted height-ascending,
    /// tiebroken by AIR index, the committed trace order both sides reproduce —
    /// and builds the aligned tree.
    ///
    /// # Panics
    ///
    /// Panics if the trusted AIR's specification is invalid, the matrix storage, presence, width
    /// or height disagrees with its declaration, or the LDE order exceeds the field's two-adicity.
    pub fn build<EF, MA, C>(statement: &Statement<F, EF, MA>, config: &C) -> Option<Self>
    where
        EF: ExtensionField<F>,
        MA: MultiAir<F, EF>,
        C: StarkConfig<F, EF, Lmcs = L>,
    {
        let traces: Vec<Option<RowMajorMatrix<F>>> = statement
            .airs()
            .iter()
            .enumerate()
            .map(|(air_idx, air)| {
                let spec = air.spec();
                spec.validate().unwrap_or_else(|err| panic!("AIR {air_idx}: {err}"));
                let trace = air.preprocessed_trace();
                assert_eq!(
                    trace.is_some(),
                    spec.preprocessed.is_some(),
                    "preprocessed matrix presence for AIR {air_idx} differs from its declaration",
                );
                if let (Some(matrix), Some(fixed)) = (&trace, spec.preprocessed) {
                    assert_eq!(
                        matrix.width(),
                        fixed.width,
                        "preprocessed matrix width for AIR {air_idx} differs from its declaration",
                    );
                    assert_eq!(
                        matrix.values.len() % fixed.width,
                        0,
                        "preprocessed matrix for AIR {air_idx} has an incomplete row",
                    );
                    assert_eq!(
                        matrix.height(),
                        1usize << fixed.log_height,
                        "preprocessed matrix height for AIR {air_idx} differs from its declaration",
                    );
                }
                trace
            })
            .collect();
        if traces.iter().all(Option::is_none) {
            return None;
        }

        // Sort by (native height, AIR index), matching the preprocessed subset of proof order.
        // TraceOrder requires each preprocessed AIR's main trace height to equal the declared
        // height checked above. AIRs without preprocessing can vary in height without changing
        // this subset's order.
        let mut pairs: Vec<(usize, &RowMajorMatrix<F>)> = traces
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.as_ref().map(|m| (i, m)))
            .collect();
        pairs.sort_by_key(|(air_idx, m)| (m.height(), *air_idx));

        let log_blowup = config.pcs().log_blowup();
        let ldes: Vec<_> = pairs
            .into_iter()
            .map(|(air_idx, trace)| {
                let log_h = log2_strict_u8(trace.height());
                let coset_shift = LiftedDomain::<F>::canonical_lde_shift(log_h + log_blowup)
                    .expect("preprocessed LDE order exceeds field two-adicity");
                let width = trace.width();
                trace_span!(target: "miden::vm::prove", "preprocessed LDE", air = air_idx, log_height = log_h, width).in_scope(
                    || config.dft().coset_lde_batch(trace.clone(), log_blowup.into(), coset_shift),
                )
            })
            .collect();

        let committed: Committed<F, RowMajorMatrix<F>, L> =
            Committed::new(config.lmcs().build_aligned_tree(ldes));
        let identity = SetupIdentity::new(committed.root(), statement, config);
        Some(Self { traces, committed, identity })
    }

    /// Commitment observed by the proof transcript.
    pub fn commitment(&self) -> L::Commitment {
        self.committed.root()
    }

    /// Trusted setup metadata for [`crate::VerifierInstance::new`].
    pub fn identity(&self) -> &SetupIdentity<L::Commitment> {
        &self.identity
    }

    /// Raw setup traces in AIR instance order.
    pub(crate) fn raw_traces(&self) -> &[Option<RowMajorMatrix<F>>] {
        &self.traces
    }

    /// Build an LMCS batch opening for setup-fixed preprocessed rows.
    ///
    /// The returned proof opens the queried rows against [`Self::commitment`].
    /// Callers that need standalone row authentication can pair this proof with
    /// the preprocessed commitment supplied to their verifier instance.
    pub fn batch_proof<EF, C>(
        &self,
        config: &C,
        query_indices: impl IntoIterator<Item = usize>,
        query_log_height: u8,
    ) -> Result<L::BatchProof, LmcsError>
    where
        EF: ExtensionField<F>,
        C: StarkConfig<F, EF, Lmcs = L>,
    {
        let tree = self.committed.tree();
        let indices = TreeIndices::new(query_indices, query_log_height)?;
        config.lmcs().lifted_batch_proof(tree, &indices)
    }

    /// The committed LDE tree, for opening and per-AIR quotient-domain views.
    pub(crate) fn committed(&self) -> &Committed<F, RowMajorMatrix<F>, L> {
        &self.committed
    }
}

// ============================================================================
// Validation
// ============================================================================

/// Check an identity against kernel metadata and the selected fixed-setup configuration.
/// This never constructs fixed matrices or auxiliary witnesses.
pub(crate) fn validate_setup_identity<F, EF, K, SC>(
    config: &SC,
    kernels: &[K],
    identity: &SetupIdentity<<SC::Lmcs as Lmcs>::Commitment>,
) -> Result<(), PreprocessedValidationError>
where
    F: TwoAdicField,
    K: AirKernel<F, EF>,
    EF: ExtensionField<F>,
    SC: StarkConfig<F, EF>,
{
    if identity.fingerprints.len() != kernels.len() {
        return Err(PreprocessedValidationError::FingerprintCountMismatch {
            expected: kernels.len(),
            actual: identity.fingerprints.len(),
        });
    }
    for (air, (kernel, &actual)) in kernels.iter().zip(&identity.fingerprints).enumerate() {
        let expected = kernel.descriptor().fingerprint();
        if actual != expected {
            return Err(PreprocessedValidationError::FingerprintMismatch { air, expected, actual });
        }
    }
    let expected_blowup = config.pcs().log_blowup();
    if identity.log_blowup != expected_blowup {
        return Err(PreprocessedValidationError::BlowupMismatch {
            expected: expected_blowup,
            actual: identity.log_blowup,
        });
    }
    let expected_alignment = config.lmcs().alignment();
    if identity.alignment != expected_alignment {
        return Err(PreprocessedValidationError::AlignmentMismatch {
            expected: expected_alignment,
            actual: identity.alignment,
        });
    }
    Ok(())
}

/// Validate a [`Preprocessed`] bundle against a prover statement and STARK config:
/// per-AIR presence, raw matrix shape, committed LDE shape, and LMCS alignment.
///
/// Called by [`ProverInstance::new`](crate::ProverInstance::new) only when both
/// the AIRs declare preprocessed columns and a bundle is supplied; aggregate
/// presence parity is checked separately by the constructor.
pub(crate) fn validate_preprocessed<F, EF, MA, SC>(
    config: &SC,
    prover_statement: &ProverStatement<F, EF, MA>,
    preprocessed: &Preprocessed<F, SC::Lmcs>,
) -> Result<(), PreprocessedValidationError>
where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    SC: StarkConfig<F, EF>,
{
    let airs = prover_statement.statement().airs();
    let main_traces = prover_statement.traces();
    let log_blowup = config.pcs().log_blowup();

    if preprocessed.traces.len() != airs.len() {
        return Err(PreprocessedValidationError::RawTraceCountMismatch {
            expected: airs.len(),
            actual: preprocessed.traces.len(),
        });
    }

    let expected_alignment = config.lmcs().alignment();
    let actual_alignment = preprocessed.committed.tree().alignment();
    if actual_alignment != expected_alignment {
        return Err(PreprocessedValidationError::AlignmentMismatch {
            expected: expected_alignment,
            actual: actual_alignment,
        });
    }

    // Validate fixed preprocessing heights before reconstructing the table-to-AIR mapping.
    let heights: Vec<usize> = main_traces.iter().map(Matrix::height).collect();
    let trace_order = TraceOrder::from_trace_heights::<F, EF, _>(airs, &heights)?;
    let preprocessed_trace_to_air = trace_order.preprocessed_air_for_trace_index::<F, EF, _>(airs);
    let air_to_preprocessed_trace = trace_order.preprocessed_trace_index_for_air::<F, EF, _>(airs);

    // Raw cached matrices must line up with AIR declarations in instance order.
    for (air_idx, (air, raw_preprocessed)) in airs.iter().zip(&preprocessed.traces).enumerate() {
        let spec = air.spec();
        let expected_presence = spec.preprocessed.is_some();
        let actual_presence = raw_preprocessed.is_some();
        if actual_presence != expected_presence {
            return Err(PreprocessedValidationError::TracePresenceMismatch {
                air: air_idx,
                expected: expected_presence,
                actual: actual_presence,
            });
        }

        let Some(raw_preprocessed) = raw_preprocessed else {
            continue;
        };

        let trace = air_to_preprocessed_trace[air_idx]
            .expect("presence validation guarantees a declared preprocessed AIR");
        let expected_width = spec.preprocessed_width();
        let actual_width = raw_preprocessed.width();
        if actual_width != expected_width {
            return Err(PreprocessedValidationError::WidthMismatch {
                trace,
                air: air_idx,
                expected: expected_width,
                actual: actual_width,
            });
        }

        // The borrowed setup may have been built for an AIR with a different native height.
        let main = main_traces[air_idx].height();
        if raw_preprocessed.height() != main {
            return Err(PreprocessedValidationError::HeightMismatch {
                air: air_idx,
                main,
                preprocessed: raw_preprocessed.height(),
            });
        }
    }

    let committed_traces = preprocessed.committed.tree().leaves();
    if committed_traces.len() != preprocessed_trace_to_air.len() {
        return Err(PreprocessedValidationError::TreeLengthMismatch {
            expected: preprocessed_trace_to_air.len(),
            actual: committed_traces.len(),
        });
    }

    // A cached setup may have been built for different AIRs or PCS parameters. Check committed
    // widths against the current AIRs and LDE heights against the current main traces and blowup.
    for (preprocessed_trace_idx, &air_idx_u8) in preprocessed_trace_to_air.iter().enumerate() {
        let air_idx = air_idx_u8 as usize;
        let expected_width = airs[air_idx].preprocessed_width();
        let committed_trace = &committed_traces[preprocessed_trace_idx];
        let actual_width = committed_trace.width();
        if actual_width != expected_width {
            return Err(PreprocessedValidationError::WidthMismatch {
                trace: preprocessed_trace_idx,
                air: air_idx,
                expected: expected_width,
                actual: actual_width,
            });
        }

        let main_height = main_traces[air_idx].height();
        let expected_lde_height = main_height.checked_shl(u32::from(log_blowup)).ok_or(
            PreprocessedValidationError::LdeHeightOverflow {
                air: air_idx,
                main: main_height,
                log_blowup,
            },
        )?;
        let actual_lde_height = committed_trace.height();
        if actual_lde_height != expected_lde_height {
            return Err(PreprocessedValidationError::LdeHeightMismatch {
                trace: preprocessed_trace_idx,
                air: air_idx,
                log_blowup,
                expected: expected_lde_height,
                actual: actual_lde_height,
            });
        }
    }

    validate_setup_identity::<F, EF, _, _>(config, airs, preprocessed.identity())
}

/// Fixed setup presence, cached matrix shape and trusted relation or configuration mismatch.
#[derive(Debug, Error)]
pub enum PreprocessedValidationError {
    #[error("fixed setup has {actual} descriptor fingerprints, expected {expected}")]
    FingerprintCountMismatch { expected: usize, actual: usize },
    #[error("AIR {air}: fixed setup descriptor fingerprint differs from the selected kernel")]
    FingerprintMismatch {
        air: usize,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    #[error("fixed setup uses PCS log blowup {actual}, expected {expected}")]
    BlowupMismatch { expected: u8, actual: u8 },
    #[error(transparent)]
    Shape(#[from] ShapeError),
    #[error(
        "preprocessed setup presence mismatch: AIRs declare preprocessed columns = {expected}, setup supplied = {actual}"
    )]
    PresenceMismatch { expected: bool, actual: bool },
    #[error("raw preprocessed trace count {actual} does not match AIR count {expected}")]
    RawTraceCountMismatch { expected: usize, actual: usize },
    #[error(
        "AIR {air}: preprocessed trace presence mismatch: AIR declares preprocessed columns = {expected}, raw trace supplied = {actual}"
    )]
    TracePresenceMismatch { air: usize, expected: bool, actual: bool },
    #[error(
        "preprocessed setup alignment mismatch: config expects {expected}, setup uses {actual}"
    )]
    AlignmentMismatch { expected: usize, actual: usize },
    #[error(
        "preprocessed trace {trace} (AIR {air}) width mismatch: AIR declares {expected}, setup has {actual}"
    )]
    WidthMismatch {
        trace: usize,
        air: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "preprocessed trace count {actual} does not match the preprocessed-AIR count {expected}"
    )]
    TreeLengthMismatch { expected: usize, actual: usize },
    #[error(
        "AIR {air}: preprocessed matrix height ({preprocessed}) does not match main trace height ({main})"
    )]
    HeightMismatch {
        air: usize,
        main: usize,
        preprocessed: usize,
    },
    #[error(
        "AIR {air}: main trace height {main} overflows usize when shifted by log_blowup {log_blowup}"
    )]
    LdeHeightOverflow { air: usize, main: usize, log_blowup: u8 },
    #[error(
        "preprocessed trace {trace} (AIR {air}) LDE height mismatch for log_blowup {log_blowup}: expected {expected}, setup has {actual}"
    )]
    LdeHeightMismatch {
        trace: usize,
        air: usize,
        log_blowup: u8,
        expected: usize,
        actual: usize,
    },
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use alloc::vec;

    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::testing::{
        airs::miden::DummyMidenAir,
        configs::goldilocks_poseidon2::{Commitment, Felt, QuadFelt, TestMultiAir, test_config},
    };

    #[test]
    fn setup_association_checks_alignment_even_for_an_unchanged_commitment() {
        let config = test_config();
        let statement =
            Statement::new(TestMultiAir::new(vec![DummyMidenAir::new(9, 1)]), vec![], vec![])
                .unwrap();
        let root = Commitment::from([Felt::ZERO; 4]);
        let mut identity = SetupIdentity::new(root, &statement, &config);
        let expected = identity.alignment();
        identity.alignment += 1;
        assert!(matches!(
            validate_setup_identity::<Felt, QuadFelt, _, _>(&config, statement.airs(), &identity),
            Err(PreprocessedValidationError::AlignmentMismatch { expected: e, actual: a })
                if e == expected && a == expected + 1,
        ));
    }
}
