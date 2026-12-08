//! End-to-end tests for preprocessed traces on the stark-instance API.
//!
//! These exercise the real preprocessed path: the commitment is observed
//! first, the tree is opened via the PCS, and the per-AIR window is fed to the
//! constraint folders. Preprocessed content is served through
//! [`AirWitness::preprocessed_trace`]; the prover bundles it via
//! [`Preprocessed::build`] + [`ProverInstance::new`], and the verifier receives
//! the setup identity via [`VerifierInstance::new`] and native table heights from the AIRs.

use alloc::{sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

use p3_field::{Algebra, ExtensionField, Field, PackedValue, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    Preprocessed, PreprocessedValidationError, ProverInstance, ShapeError, VerifierError,
    VerifierInstance,
    air::{
        Air, AirKernel, AirSpec, AirWitness, AssertionSink, AuxTrace, AuxTraceInputs, Frame,
        Inputs, MultiAir, PreprocessedSpec, ProverStatement, Statement, log2_strict_u8,
    },
    check_constraints,
    pcs::params::PcsParams,
    proof::{StarkOutput, StarkProof},
    testing::configs::goldilocks_poseidon2::{
        Felt, Lmcs, PackedQuadFelt, QuadFelt, TestConfig, TestMultiAir, test_challenger,
        test_config,
    },
};

// ---------------------------------------------------------------------------
// AIR fixtures
// ---------------------------------------------------------------------------

/// Keep the declaration separate so tests can supply a malformed fixed matrix.
#[derive(Clone, Debug)]
struct FixedTable {
    preprocessed: RowMajorMatrix<Felt>,
    declared: PreprocessedSpec,
}

impl FixedTable {
    fn new(preprocessed: RowMajorMatrix<Felt>) -> Self {
        Self {
            declared: PreprocessedSpec {
                width: preprocessed.width(),
                log_height: log2_strict_u8(preprocessed.height()),
            },
            preprocessed,
        }
    }
}

#[derive(Clone, Debug)]
enum TestAir {
    /// No fixed columns. The main trace squares at each step.
    Squaring,
    /// The main trace starts at the fixed column's first value and follows its increments.
    RowCounter(FixedTable),
}

impl Air<Felt> for TestAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            main_width: 1,
            aux_width: 1,
            num_public_values: 0,
            num_challenges: 1,
            num_exports: 0,
            preprocessed: match self {
                Self::Squaring => None,
                Self::RowCounter(table) => Some(table.declared),
            },
            periodic_columns: Default::default(),
        }
    }

    fn eval<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
    ) {
        let main = frame.main.current[0].clone();
        let next = frame.main.next[0].clone();
        match self {
            Self::Squaring => sink.when(frame.transition()).assert_eq(next, main.square()),
            Self::RowCounter(_) => {
                let fixed = frame.preprocessed.current[0].clone();
                sink.when(frame.first_row()).assert_eq(main.clone(), fixed.clone());
                sink.when(frame.transition())
                    .assert_eq(next - main, frame.preprocessed.next[0].clone() - fixed);
            },
        }
        sink.when(frame.first_row())
            .assert_eq_ext(frame.aux.current[0].clone(), inputs.challenge(0));
    }
}

impl AirWitness<Felt> for TestAir {
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        match self {
            Self::Squaring => None,
            Self::RowCounter(table) => Some(table.preprocessed.clone()),
        }
    }

    fn build_aux_trace<EF: ExtensionField<Felt>>(
        &self,
        inputs: AuxTraceInputs<'_, Felt, EF>,
    ) -> AuxTrace<EF> {
        AuxTrace {
            columns: RowMajorMatrix::new(vec![inputs.challenges[0]; inputs.main.height()], 1),
            exports: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// MultiAir + helpers
// ---------------------------------------------------------------------------

fn row_index_trace(height: usize) -> RowMajorMatrix<Felt> {
    RowMajorMatrix::new((0..height).map(|r| Felt::from_u64(r as u64)).collect(), 1)
}

fn shifted_row_index_trace(height: usize) -> RowMajorMatrix<Felt> {
    RowMajorMatrix::new((0..height).map(|r| Felt::from_u64((r + 1) as u64)).collect(), 1)
}

/// Trace satisfying [`TestAir::Squaring`]'s `next == local²` transition.
fn squaring_trace(height: usize) -> RowMajorMatrix<Felt> {
    let mut values = Vec::with_capacity(height);
    let mut current = Felt::from_u64(2);
    for _ in 0..height {
        values.push(current);
        current = current * current;
    }
    RowMajorMatrix::new(values, 1)
}

/// Build a prover statement with fixed public inputs for the fixture AIRs.
fn prover_statement<A: AirKernel<Felt>>(
    airs: Vec<A>,
    traces: Vec<RowMajorMatrix<Felt>>,
) -> ProverStatement<Felt, QuadFelt, TestMultiAir<A>> {
    let inputs = airs
        .iter()
        .enumerate()
        .filter_map(|(i, air)| {
            let count = air.kernel_spec().num_public_values;
            (count != 0).then(|| (i, vec![Felt::from_usize(i + 3); count]))
        })
        .collect();
    let statement = Statement::new(TestMultiAir { airs }, inputs, vec![]).expect("statement");
    ProverStatement::new(statement, traces).expect("prover statement")
}

fn row_counter_statement(
    traces: Vec<RowMajorMatrix<Felt>>,
) -> ProverStatement<Felt, QuadFelt, TestMultiAir<TestAir>> {
    let airs = traces.iter().cloned().map(FixedTable::new).map(TestAir::RowCounter).collect();
    prover_statement(airs, traces)
}

type TestOutput = StarkOutput<Felt, QuadFelt, TestConfig>;
type TestPreprocessed = Preprocessed<Felt, Lmcs>;

fn prove_with_preprocessed<MA>(
    config: &TestConfig,
    ps: ProverStatement<Felt, QuadFelt, MA>,
) -> (TestOutput, TestPreprocessed, Statement<Felt, QuadFelt, MA>)
where
    MA: MultiAir<Felt, QuadFelt>,
    MA::Air: AirWitness<Felt>,
    <MA::Air as AirKernel<Felt>>::Prepared<PackedQuadFelt>: Sync,
{
    let preprocessed = Preprocessed::build(ps.statement(), config).expect("has preprocessed");
    let prover_instance =
        ProverInstance::new(config, ps, Some(&preprocessed)).expect("valid preprocessed setup");
    let (output, statement) = prover_instance.prove(test_challenger()).expect("prove succeeds");
    (output, preprocessed, statement)
}

fn verify_and_reparse<MA>(
    config: &TestConfig,
    statement: &Statement<Felt, QuadFelt, MA>,
    output: &TestOutput,
    preprocessed: &TestPreprocessed,
) where
    MA: MultiAir<Felt, QuadFelt>,
{
    let verifier_instance =
        VerifierInstance::new(config, statement, Some(preprocessed.identity().clone()))
            .expect("valid preprocessed setup");
    let digest = verifier_instance
        .verify(&output.proof, test_challenger())
        .expect("verify succeeds");
    assert_eq!(output.digest, digest);

    let (_, reparse_digest) =
        StarkProof::from_data(&verifier_instance, &output.proof, test_challenger())
            .expect("preprocessed transcript re-parse should succeed");
    assert_eq!(output.digest, reparse_digest);
}

fn prove_verify_reparse<MA>(ps: ProverStatement<Felt, QuadFelt, MA>)
where
    MA: MultiAir<Felt, QuadFelt>,
    MA::Air: AirWitness<Felt>,
    <MA::Air as AirKernel<Felt>>::Prepared<PackedQuadFelt>: Sync,
{
    let config = test_config();
    let (output, preprocessed, statement) = prove_with_preprocessed(&config, ps);
    verify_and_reparse(&config, &statement, &output, &preprocessed);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn single_air_with_preprocessed() {
    let height = 8;
    let ps = row_counter_statement(vec![row_index_trace(height)]);
    let config = test_config();
    let (output, preprocessed, statement) = prove_with_preprocessed(&config, ps);
    verify_and_reparse(&config, &statement, &output, &preprocessed);

    let missing_commitment = VerifierInstance::new(&config, &statement, None);
    assert!(
        matches!(
            missing_commitment,
            Err(PreprocessedValidationError::PresenceMismatch { expected: true, actual: false })
        ),
        "preprocessed statements require the setup commitment",
    );
}

#[test]
fn mixed_airs_preprocessed_at_index_1() {
    let height = 8;
    let ps = prover_statement(
        vec![TestAir::Squaring, TestAir::RowCounter(FixedTable::new(row_index_trace(height)))],
        vec![squaring_trace(height), row_index_trace(height)],
    );

    prove_verify_reparse(ps);
}

#[test]
fn rejects_width_mismatch() {
    let height = 8;
    let mut table = FixedTable::new(row_index_trace(height));
    table.declared.width = 2;
    let ps = prover_statement(vec![TestAir::RowCounter(table)], vec![row_index_trace(height)]);
    let config = test_config();

    let setup = row_counter_statement(vec![row_index_trace(height)]);
    let preprocessed = Preprocessed::build(setup.statement(), &config).expect("has preprocessed");
    let result = ProverInstance::new(&config, ps, Some(&preprocessed));
    assert!(
        matches!(
            result,
            Err(PreprocessedValidationError::WidthMismatch { expected: 2, actual: 1, .. })
        ),
        "expected WidthMismatch {{ expected: 2, actual: 1 }}",
    );
}

#[test]
fn rejects_height_mismatch() {
    // Preprocessed matrix height (4) differs from the main trace height (8).
    let ps = prover_statement(
        vec![TestAir::RowCounter(FixedTable::new(row_index_trace(4)))],
        vec![row_index_trace(8)],
    );
    let config = test_config();

    let preprocessed = Preprocessed::build(ps.statement(), &config).expect("has preprocessed");
    let result = ProverInstance::new(&config, ps, Some(&preprocessed));
    assert!(
        matches!(
            result,
            Err(PreprocessedValidationError::Shape(ShapeError::PreprocessedHeightMismatch {
                air: 0,
                log_trace_height: 3,
                log_preprocessed_height: 2,
            }))
        ),
        "main trace height must match the AIR's fixed preprocessing height",
    );
}

#[test]
fn rejects_setup_with_different_preprocessed_height() {
    let config = test_config();
    let setup_statement = row_counter_statement(vec![row_index_trace(4)]);
    let setup =
        Preprocessed::build(setup_statement.statement(), &config).expect("has preprocessed");
    let ps = row_counter_statement(vec![row_index_trace(8)]);
    assert!(matches!(
        ProverInstance::new(&config, ps, Some(&setup)),
        Err(PreprocessedValidationError::HeightMismatch { air: 0, main: 8, preprocessed: 4 })
    ));
}

#[test]
fn rejects_log_blowup_mismatch() {
    let height = 8;
    let ps = row_counter_statement(vec![row_index_trace(height)]);
    let build_config = test_config();
    let preprocessed =
        Preprocessed::build(ps.statement(), &build_config).expect("has preprocessed");

    let mut proving_config = test_config();
    proving_config.pcs = PcsParams::new(2, 2, 2, 2).expect("valid PCS params");
    assert!(matches!(
        VerifierInstance::new(
            &proving_config,
            ps.statement(),
            Some(preprocessed.identity().clone())
        ),
        Err(PreprocessedValidationError::BlowupMismatch { expected: 2, actual: 3 }),
    ));
    let result = ProverInstance::new(&proving_config, ps, Some(&preprocessed));
    assert!(
        matches!(
            result,
            Err(PreprocessedValidationError::LdeHeightMismatch {
                log_blowup: 2,
                expected: 32,
                actual: 64,
                ..
            })
        ),
        "expected LdeHeightMismatch for setup built with a different log_blowup",
    );
}

#[test]
fn rejects_a_different_relation_with_identical_fixed_geometry() {
    let config = test_config();
    let original = row_counter_statement(vec![row_index_trace(4)]);
    let setup = Preprocessed::build(original.statement(), &config).unwrap();
    let counted = CountedAir::new(TestAir::RowCounter(FixedTable::new(row_index_trace(4))));
    let changed = prover_statement(vec![counted.clone()], vec![row_index_trace(4)]);
    assert!(matches!(
        VerifierInstance::new(&config, changed.statement(), Some(setup.identity().clone())),
        Err(PreprocessedValidationError::FingerprintMismatch { air: 0, .. }),
    ));
    assert!(matches!(
        ProverInstance::new(&config, changed, Some(&setup)),
        Err(PreprocessedValidationError::FingerprintMismatch { air: 0, .. }),
    ));
    assert_eq!(counted.materializations.load(Ordering::Relaxed), 0);

    let extra = row_counter_statement(vec![row_index_trace(4), row_index_trace(4)]);
    assert!(matches!(
        VerifierInstance::new(&config, extra.statement(), Some(setup.identity().clone())),
        Err(PreprocessedValidationError::FingerprintCountMismatch { expected: 2, actual: 1 }),
    ));
}

#[test]
fn rejects_reassigned_preprocessed_tables() {
    let config = test_config();
    let intended = row_counter_statement(vec![row_index_trace(4), row_index_trace(8)]);
    let intended_setup =
        Preprocessed::build(intended.statement(), &config).expect("has preprocessed");
    let reassigned = row_counter_statement(vec![row_index_trace(8), row_index_trace(4)]);
    let (output, reassigned_setup, statement) = prove_with_preprocessed(&config, reassigned);

    // Sorting by height gives the same committed tree, although the AIR owners differ.
    assert_eq!(intended_setup.commitment(), reassigned_setup.commitment());
    assert!(matches!(
        VerifierInstance::new(&config, &statement, Some(intended_setup.identity().clone())),
        Err(PreprocessedValidationError::FingerprintMismatch { air: 0, .. }),
    ));
    verify_and_reparse(&config, &statement, &output, &reassigned_setup);

    let verifier = VerifierInstance::new(
        &config,
        intended.statement(),
        Some(intended_setup.identity().clone()),
    )
    .expect("valid intended setup");
    for result in [
        verifier.verify(&output.proof, test_challenger()).map(|_| ()),
        StarkProof::from_data(&verifier, &output.proof, test_challenger()).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(VerifierError::Shape(ShapeError::PreprocessedHeightMismatch {
                air: 0,
                log_trace_height: 3,
                log_preprocessed_height: 2,
            }))
        ));
    }
}

#[test]
fn rejects_reassigned_equal_height_preprocessed_tables() {
    let config = test_config();
    let tables = [row_index_trace(4), shifted_row_index_trace(4)];
    let intended = row_counter_statement(tables.to_vec());
    let intended_setup =
        Preprocessed::build(intended.statement(), &config).expect("has preprocessed");
    let reassigned = row_counter_statement(tables.into_iter().rev().collect());
    let (output, reassigned_setup, statement) = prove_with_preprocessed(&config, reassigned);

    // Equal heights preserve AIR-index order, so exchanging table contents changes the root.
    assert_ne!(intended_setup.commitment(), reassigned_setup.commitment());
    verify_and_reparse(&config, &statement, &output, &reassigned_setup);

    let verifier = VerifierInstance::new(
        &config,
        intended.statement(),
        Some(intended_setup.identity().clone()),
    )
    .expect("valid intended setup");
    assert!(matches!(
        verifier.verify(&output.proof, test_challenger()),
        Err(VerifierError::Pcs(_))
    ));
}

#[test]
#[should_panic(expected = "preprocessed matrix width for AIR 0 differs from its declaration")]
fn setup_rejects_incorrect_declared_width() {
    let mut table = FixedTable::new(row_index_trace(4));
    table.declared.width = 2;
    let statement =
        Statement::new(TestMultiAir { airs: vec![TestAir::RowCounter(table)] }, vec![], vec![])
            .expect("statement");
    Preprocessed::build(&statement, &test_config());
}

#[test]
#[should_panic(expected = "preprocessed matrix for AIR 0 has an incomplete row")]
fn setup_rejects_incomplete_storage_before_height_division() {
    let mut table = FixedTable::new(row_index_trace(4));
    table.declared.width = 2;
    table.preprocessed.width = 2;
    table.preprocessed.values.resize(9, Felt::ZERO);
    let statement =
        Statement::new(TestMultiAir { airs: vec![TestAir::RowCounter(table)] }, vec![], vec![])
            .expect("statement");
    Preprocessed::build(&statement, &test_config());
}

#[test]
#[should_panic(expected = "preprocessed matrix height for AIR 0 differs from its declaration")]
fn setup_rejects_incorrect_declared_height() {
    let mut table = FixedTable::new(row_index_trace(4));
    table.declared.log_height = 3;
    let statement =
        Statement::new(TestMultiAir { airs: vec![TestAir::RowCounter(table)] }, vec![], vec![])
            .expect("statement");
    Preprocessed::build(&statement, &test_config());
}

#[test]
fn reuses_setup_with_equal_table_heights_and_variable_main_height() {
    let config = test_config();
    let airs = vec![
        TestAir::Squaring,
        TestAir::RowCounter(FixedTable::new(row_index_trace(4))),
        TestAir::RowCounter(FixedTable::new(shifted_row_index_trace(4))),
    ];
    let statement =
        Statement::new(TestMultiAir { airs: airs.clone() }, vec![], vec![]).expect("statement");
    let setup = Preprocessed::build(&statement, &config).expect("has preprocessed");
    for height in [2, 4, 8] {
        let ps = prover_statement(
            airs.clone(),
            vec![squaring_trace(height), row_index_trace(4), shifted_row_index_trace(4)],
        );
        let (output, statement) = ProverInstance::new(&config, ps, Some(&setup))
            .expect("valid setup")
            .prove(test_challenger())
            .expect("prove succeeds");
        verify_and_reparse(&config, &statement, &output, &setup);
    }
}

#[test]
fn rejects_wrong_trusted_preprocessed_commitment() {
    let height = 8;
    let ps = row_counter_statement(vec![row_index_trace(height)]);
    let config = test_config();
    let (output, _preprocessed, statement) = prove_with_preprocessed(&config, ps);

    let wrong_ps = row_counter_statement(vec![shifted_row_index_trace(height)]);
    let wrong_preprocessed =
        Preprocessed::build(wrong_ps.statement(), &config).expect("has preprocessed");
    let verifier_instance =
        VerifierInstance::new(&config, &statement, Some(wrong_preprocessed.identity().clone()))
            .expect("presence is valid");

    assert!(
        verifier_instance.verify(&output.proof, test_challenger()).is_err(),
        "verification must reject a proof checked against the wrong trusted setup commitment",
    );
}

#[test]
fn preprocessed_with_short_nonlinear_air() {
    // The two-row squaring trace has a nonzero quotient. On wide SIMD targets this
    // checks that a partial pack writes its output, including without preprocessed columns.
    let ps = prover_statement(
        vec![TestAir::Squaring, TestAir::RowCounter(FixedTable::new(row_index_trace(8)))],
        vec![squaring_trace(2), row_index_trace(8)],
    );

    prove_verify_reparse(ps);
}

#[test]
fn preprocessed_shorter_than_max_trace() {
    // The tallest AIR (TestAir::Squaring, height 8) has no preprocessed columns, so the
    // tallest preprocessed trace (RowCounter, height 4) sits below the max trace
    // height. The PCS virtually lifts the shorter preprocessed tree.
    let ps = prover_statement(
        vec![TestAir::Squaring, TestAir::RowCounter(FixedTable::new(row_index_trace(4)))],
        vec![squaring_trace(8), row_index_trace(4)],
    );

    prove_verify_reparse(ps);
}

#[test]
fn preprocessed_much_shorter_than_max_trace() {
    // Larger lift ratio: the preprocessed tree (height 2) is folded by 4 at query
    // time against a max trace height of 8.
    let ps = prover_statement(
        vec![TestAir::Squaring, TestAir::RowCounter(FixedTable::new(row_index_trace(2)))],
        vec![squaring_trace(8), row_index_trace(2)],
    );

    prove_verify_reparse(ps);
}

#[test]
fn preprocessed_multiple_heights_below_max() {
    // Two preprocessed AIRs at heights 2 and 4 (so the preprocessed tree lifts
    // internally to 4), under a taller non-preprocessed AIR at height 8. Exercises
    // both within-tree lifting and the global query fold.
    let ps = prover_statement(
        vec![
            TestAir::Squaring,
            TestAir::RowCounter(FixedTable::new(row_index_trace(4))),
            TestAir::RowCounter(FixedTable::new(row_index_trace(2))),
        ],
        vec![squaring_trace(8), row_index_trace(4), row_index_trace(2)],
    );

    prove_verify_reparse(ps);
}

/// Record auxiliary-builder and evaluator calls during proving and constraint checks.
#[derive(Clone, Debug)]
struct CountedAir {
    extra_column: bool,
    inner: TestAir,
    specs: Arc<AtomicUsize>,
    materializations: Arc<AtomicUsize>,
    aux_calls: Arc<AtomicUsize>,
    borrowed_address: Arc<AtomicUsize>,
    preparations: Arc<AtomicUsize>,
    prepared_evaluations: Arc<AtomicUsize>,
    max_batch_evaluations: Arc<AtomicUsize>,
}

impl CountedAir {
    fn new(inner: TestAir) -> Self {
        Self {
            inner,
            extra_column: false,
            specs: Arc::new(AtomicUsize::new(0)),
            materializations: Arc::new(AtomicUsize::new(0)),
            aux_calls: Arc::new(AtomicUsize::new(0)),
            borrowed_address: Arc::new(AtomicUsize::new(0)),
            preparations: Arc::new(AtomicUsize::new(0)),
            prepared_evaluations: Arc::new(AtomicUsize::new(0)),
            max_batch_evaluations: Arc::new(AtomicUsize::new(0)),
        }
    }
}

// Intentionally has no Default. Only the kernel can construct valid pass data.
struct CountedEvalData<E> {
    value: E,
    evaluations: AtomicUsize,
}

impl AirKernel<Felt> for CountedAir {
    fn kernel_spec(&self) -> AirSpec<'_, Felt> {
        self.specs.fetch_add(1, Ordering::Relaxed);
        AirSpec {
            num_public_values: 1,
            num_exports: 1,
            ..self.inner.spec()
        }
    }

    type Prepared<E> = CountedEvalData<E>;

    fn prepare<B: Algebra<Felt>, E: Algebra<B>>(
        &self,
        inputs: crate::air::UniformInputs<'_, B, E>,
    ) -> Self::Prepared<E> {
        self.preparations.fetch_add(1, Ordering::Relaxed);
        CountedEvalData {
            value: inputs.challenges[0].square()
                + inputs.exports[0].clone() * inputs.public_values[0].clone(),
            evaluations: AtomicUsize::new(0),
        }
    }

    fn eval_row<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
        data: &Self::Prepared<S::ExtExpr>,
    ) {
        self.prepared_evaluations.fetch_add(1, Ordering::Relaxed);
        let count = data.evaluations.fetch_add(1, Ordering::Relaxed) + 1;
        self.max_batch_evaluations.fetch_max(count, Ordering::Relaxed);
        // Compare the cached expression with an independent evaluation.
        sink.assert_eq_ext(
            data.value.clone(),
            inputs.challenge(0).square() + inputs.export(0) * inputs.public(0),
        );
        self.inner.eval(frame, inputs, sink);
    }
}

impl AirWitness<Felt> for CountedAir {
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        self.materializations.fetch_add(1, Ordering::Relaxed);
        self.inner.preprocessed_trace()
    }

    fn build_aux_trace<EF: ExtensionField<Felt>>(
        &self,
        inputs: AuxTraceInputs<'_, Felt, EF>,
    ) -> AuxTrace<EF> {
        let AuxTraceInputs { main, preprocessed, challenges, .. } = inputs;
        let spec = self.kernel_spec();
        assert_eq!(preprocessed.is_some(), spec.preprocessed.is_some());
        if let Some(trace) = preprocessed {
            assert_eq!(trace.height(), main.height());
            assert_eq!(trace.width(), spec.preprocessed_width());
        }
        self.borrowed_address.store(
            preprocessed.map_or(0, |trace| trace.values.as_ptr() as usize),
            Ordering::Relaxed,
        );
        self.aux_calls.fetch_add(1, Ordering::Relaxed);
        let mut aux = self.inner.build_aux_trace(inputs);
        if self.extra_column {
            aux.columns = RowMajorMatrix::new(vec![EF::ZERO; 2 * main.height()], 2);
        }
        aux.exports = vec![challenges[0].double() + EF::from_usize(main.height())];
        aux
    }
}

#[test]
fn symbolic_capture_prepares_non_default_data_once() {
    let air = CountedAir::new(TestAir::Squaring);
    let captured = crate::air::record_kernel::<Felt, Felt>(&air).unwrap();
    let counts = captured.descriptor().analysis().counts();
    // The wrapper checks the cached expression in addition to the two inner constraints.
    assert_eq!(counts, crate::air::ConstraintCounts { base: 1, ext: 2 });
    assert_eq!(air.preparations.load(Ordering::Relaxed), 1);
    assert_eq!(air.prepared_evaluations.load(Ordering::Relaxed), 1);
    assert_eq!(air.aux_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn plan_derives_layout_capacity_and_fixed_mapping_from_one_capture() {
    let airs = [CountedAir::new(TestAir::RowCounter(FixedTable::new(row_index_trace(4))))];
    let order = crate::order::TraceOrder::from_trace_heights::<Felt, _>(&airs, &[4]).unwrap();
    let before = airs[0].specs.load(Ordering::Relaxed);
    let mut layouts = Vec::new();
    let plan = crate::plan::ExecutionPlan::<Felt>::new_with_layouts(&airs, &order, 3, |layout| {
        layouts.push(layout);
    })
    .unwrap();
    assert_eq!(layouts.len(), 1);
    assert_eq!(plan.preprocessed_trace_to_air, [0]);
    assert_eq!(plan.air_to_preprocessed_trace, [Some(0)]);
    assert_eq!(airs[0].specs.load(Ordering::Relaxed) - before, 1);
    assert_eq!(airs[0].prepared_evaluations.load(Ordering::Relaxed), 1);
    assert_eq!(airs[0].materializations.load(Ordering::Relaxed), 0);
}

#[test]
fn mismatched_pass_inputs_are_rejected_before_preparation() {
    let air = CountedAir::new(TestAir::Squaring);
    // Each uniform input has exactly one element. Extra entries would otherwise be ignored
    // by this AIR's preparation, which only reads index zero.
    for [public, challenges, aux] in [[2, 1, 1], [1, 2, 1], [1, 1, 2]] {
        let result = std::panic::catch_unwind(|| {
            crate::air::EvaluationSession::bind(
                &air,
                crate::air::UniformInputs {
                    public_values: &[Felt::ONE; 2][..public],
                    challenges: &[QuadFelt::ONE; 2][..challenges],
                    exports: &[QuadFelt::ONE; 2][..aux],
                },
            );
        });
        assert!(result.is_err());
        assert_eq!(air.preparations.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn inspecting_declared_shapes_does_not_build_fixed_matrices_or_witnesses() {
    let air = CountedAir::new(TestAir::RowCounter(FixedTable::new(row_index_trace(4))));
    let spec = air.kernel_spec().into_owned();
    assert_eq!(spec.preprocessed, Some(PreprocessedSpec { width: 1, log_height: 2 }));
    assert_eq!((spec.num_public_values, spec.num_challenges, spec.num_exports), (1, 1, 1));
    let collection = TestMultiAir { airs: vec![air.clone()] };
    crate::air::debug::assert_multi_air_valid::<Felt, QuadFelt, _>(&collection);
    assert_eq!(air.materializations.load(Ordering::Relaxed), 0);
    assert_eq!(air.aux_calls.load(Ordering::Relaxed), 0);
    assert_eq!(air.preparations.load(Ordering::Relaxed), 0);
}

#[test]
fn standalone_checker_rejects_height_before_building_fixed_tables() {
    let air = CountedAir::new(TestAir::RowCounter(FixedTable::new(row_index_trace(4))));
    let ps = prover_statement(vec![air.clone()], vec![row_index_trace(8)]);
    let result = std::panic::catch_unwind(|| check_constraints(&ps, test_challenger()));
    assert!(result.is_err());
    assert_eq!(air.materializations.load(Ordering::Relaxed), 0);
}

#[test]
fn prover_reuses_setup_and_evaluation_data() {
    // Include a missing table and different heights in an instance order unlike proof order.
    // The largest trace spans multiple parallel row batches.
    let airs: Vec<_> = [
        TestAir::Squaring,
        TestAir::RowCounter(FixedTable::new(row_index_trace(4))),
        TestAir::RowCounter(FixedTable::new(row_index_trace(2))),
    ]
    .into_iter()
    .map(CountedAir::new)
    .collect();
    let make_statement = || {
        prover_statement(
            airs.clone(),
            vec![squaring_trace(1024), row_index_trace(4), row_index_trace(2)],
        )
    };
    let config = test_config();
    let first = make_statement();
    let preprocessed = Preprocessed::build(first.statement(), &config).expect("has preprocessed");
    let original_addresses: Vec<_> = preprocessed
        .raw_traces()
        .iter()
        .map(|trace| trace.as_ref().map_or(0, |trace| trace.values.as_ptr() as usize))
        .collect();
    for ps in [first, make_statement()] {
        let prover = ProverInstance::new(&config, ps, Some(&preprocessed)).expect("valid setup");
        let (output, statement) = prover.prove(test_challenger()).expect("prove");
        verify_and_reparse(&config, &statement, &output, &preprocessed);
        for (air, &address) in airs.iter().zip(&original_addresses) {
            assert_eq!(
                air.borrowed_address.load(Ordering::Relaxed),
                address,
                "reuse the original allocation in instance order, including absent slots"
            );
        }
    }
    for (air, height) in airs.iter().zip([1024usize, 4, 2]) {
        assert_eq!(air.materializations.load(Ordering::Relaxed), 1, "generate only during setup");
        assert_eq!(air.aux_calls.load(Ordering::Relaxed), 2, "both proofs build auxiliary traces");
        let quotient_rows = height << crate::log_quotient_degree(air);
        let packed_rows = quotient_rows.div_ceil(<Felt as Field>::Packing::WIDTH);
        assert_eq!(
            air.max_batch_evaluations.load(Ordering::Relaxed),
            packed_rows,
            "all packed rows must share one prepared value",
        );
    }

    // A local check after both proofs must also borrow the original fixed matrices.
    let prover = ProverInstance::new(&config, make_statement(), Some(&preprocessed)).unwrap();
    prover.check_constraints();
    for (air, &address) in airs.iter().zip(&original_addresses) {
        assert_eq!(air.materializations.load(Ordering::Relaxed), 1);
        assert_eq!(air.aux_calls.load(Ordering::Relaxed), 3);
        assert_eq!(air.borrowed_address.load(Ordering::Relaxed), address);
    }
}

#[test]
#[should_panic(expected = "aux trace width mismatch")]
fn checker_rejects_unused_auxiliary_column() {
    let mut air = CountedAir::new(TestAir::Squaring);
    air.extra_column = true;
    let statement = prover_statement(vec![air], vec![squaring_trace(4)]);
    let config = test_config();
    ProverInstance::new(&config, statement, None).unwrap().check_constraints();
}

#[test]
#[should_panic(expected = "aux trace width mismatch")]
fn prover_rejects_unused_auxiliary_column() {
    let mut air = CountedAir::new(TestAir::Squaring);
    air.extra_column = true;
    let statement = prover_statement(vec![air], vec![squaring_trace(4)]);
    let config = test_config();
    ProverInstance::new(&config, statement, None)
        .unwrap()
        .prove(test_challenger())
        .unwrap();
}

#[test]
fn constraint_checker_uses_prover_hooks() {
    for (inner, main) in [
        (TestAir::Squaring, squaring_trace(4)),
        (TestAir::RowCounter(FixedTable::new(row_index_trace(4))), row_index_trace(4)),
    ] {
        let height = main.height();
        let air = CountedAir::new(inner);
        let statement = prover_statement(vec![air.clone()], vec![main]);
        check_constraints(&statement, test_challenger());

        assert_eq!(air.materializations.load(Ordering::Relaxed), 1, "reuse one setup trace");
        assert_eq!(air.aux_calls.load(Ordering::Relaxed), 1, "use the cached setup hook");
        assert_eq!(air.preparations.load(Ordering::Relaxed), 2, "prepare once per checking pass");
        assert_eq!(
            air.prepared_evaluations.load(Ordering::Relaxed),
            2 * height,
            "both the base and full passes must use the prepared evaluator",
        );
    }
}
