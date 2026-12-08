//! Debug helpers for lifted AIRs.
//!
//! Two flavours of helpers live here:
//!
//! - **Structural assertion** ([`assert_prover_setup`]) — a panic-based check over
//!   [`crate::air::debug::assert_multi_air_valid`]. Call it from tests / setup; the prover and
//!   verifier hot paths trust the AIR's structural contract.
//! - **Constraint checker** ([`check_constraints`]) — evaluates AIR constraints row-by-row on
//!   concrete trace values and panics on the first nonzero constraint. It derives deterministic
//!   debug challenges; it does not replay the prover transcript.

extern crate alloc;

use alloc::{vec, vec::Vec};

use p3_challenger::{CanObserve, CanSample};
use p3_field::{ExtensionField, Field};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    air::{
        AirFrame, AirKernel, AirWitness, AssertionSink, AuxTraceInputs, MultiAir, ProverStatement,
        Rows, Selectors, Statement, debug::assert_multi_air_valid,
    },
    order::TraceOrder,
};

// ============================================================================
// Structural assertions (over crate::air::debug)
// ============================================================================

/// Assert the AIR's structural contract via [`assert_multi_air_valid`].
///
/// Only the *trusted* structural contract is asserted here. The AIR ↔ PCS
/// compatibility bound (`log_quotient_degree <= log_blowup`) is a validated
/// runtime input — prover and verifier surface it as
/// [`DomainError::ConstraintDegreeTooHigh`](crate::DomainError) — so it is not
/// re-checked here.
///
/// The preprocessed bundle's shape (tree presence, per-trace width, per-AIR
/// height) is validated at [`ProverInstance::new`](crate::ProverInstance::new)
/// construction time, so it is not re-checked here.
pub fn assert_prover_setup<F, EF, MA>(prover_statement: &ProverStatement<F, EF, MA>)
where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    assert_multi_air_valid::<F, EF, MA>(prover_statement.statement().multi_air());
}

// ============================================================================
// Public API
// ============================================================================

/// Evaluate AIR constraints against concrete trace values and panic on failure.
///
/// Base-field constraints are checked before auxiliary-trace construction, whose builders may
/// assume valid selectors. The full constraint check then uses the constructed auxiliary traces.
/// Each AIR sees its own public-input slice from the [`ProverStatement`].
///
/// Uses [`AirKernel::prepare`], [`AirKernel::eval_row`], and
/// [`AirWitness::build_aux_trace`], matching the prover's entry points. Each
/// preprocessed trace is shared by the auxiliary builder and both constraint-checking passes.
/// If the fixed setup is already built, use
/// [`ProverInstance::check_constraints`](crate::ProverInstance::check_constraints) to borrow its
/// matrices instead of constructing them again.
///
/// Derives auxiliary-trace challenges from the supplied challenger using only
/// statement-owned data plus the instance count and log trace heights. This is
/// a local constraint debugger: it intentionally skips protocol commitments
/// (including any preprocessed setup commitment), so sampled challenges need
/// not match a full proof transcript produced by
/// [`ProverInstance::prove`](crate::ProverInstance::prove).
///
/// # Panics
///
/// - If trace dimensions don't match their AIR
/// - If any constraint evaluates to nonzero on any row
pub fn check_constraints<F, EF, MA, Ch>(
    prover_statement: &ProverStatement<F, EF, MA>,
    challenger: Ch,
) where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    MA::Air: AirWitness<F>,
    Ch: CanObserve<F> + CanSample<F>,
{
    check_with_traces(prover_statement.statement(), prover_statement.traces(), None, challenger);
}

/// A prover supplies its validated matrices in instance order, or an empty slice if
/// there are no fixed columns. Standalone checks build them after shape validation.
pub(crate) fn check_with_traces<F, EF, MA, Ch>(
    statement: &Statement<F, EF, MA>,
    traces: &[RowMajorMatrix<F>],
    fixed: Option<&[Option<RowMajorMatrix<F>>]>,
    mut challenger: Ch,
) where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
    MA::Air: AirWitness<F>,
    Ch: CanObserve<F> + CanSample<F>,
{
    let airs = statement.airs();
    let air_inputs = statement.air_inputs();
    let aux_inputs = statement.aux_inputs();
    assert!(!airs.is_empty(), "no instances provided");
    assert_eq!(airs.len(), traces.len(), "airs and traces counts must match");

    // Seed deterministic debug challenges from statement/height observations only.
    // Do not observe setup/trace commitments or replay the prover transcript here.
    let trace_heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
    let trace_order = TraceOrder::from_trace_heights::<F, _>(airs, &trace_heights)
        .expect("trace heights must satisfy the AIR contracts");
    statement.observe(&mut challenger, trace_order.log_heights());
    trace_order.observe_shape::<F, _>(&mut challenger);
    let max_num_randomness =
        airs.iter().map(|air| air.kernel_spec().num_challenges).max().unwrap_or(0);
    let challenges: Vec<EF> = (0..max_num_randomness)
        .map(|_| EF::from_basis_coefficients_fn(|_| challenger.sample()))
        .collect();

    let mut aux_traces = Vec::with_capacity(airs.len());
    let mut aux_values_per_air = Vec::with_capacity(airs.len());
    let owned;
    let tables = match fixed {
        Some(tables) => tables,
        None => {
            owned = airs.iter().map(AirWitness::preprocessed_trace).collect::<Vec<_>>();
            &owned
        },
    };
    let preprocessed = |i: usize| tables.get(i).and_then(Option::as_ref);
    for (i, (air, main)) in airs.iter().zip(traces.iter()).enumerate() {
        let spec = air.kernel_spec();
        let num_randomness = spec.num_challenges;
        spec.assert_fixed_shape(i, preprocessed(i));
        // Auxiliary builders may assume selectors are boolean. Check base-field constraints
        // first so malformed witnesses fail an AIR constraint before reaching those assumptions.
        check_single_trace(
            air,
            main,
            preprocessed(i),
            None,
            &vec![EF::ZERO; spec.num_exports],
            &air_inputs[i],
            &challenges,
            i,
        );
        let aux = air.build_aux_trace(AuxTraceInputs {
            main,
            preprocessed: preprocessed(i),
            public_values: &air_inputs[i],
            statement: aux_inputs,
            challenges: &challenges[..num_randomness],
        });
        spec.assert_aux_shape(i, main.height(), &aux);
        aux_traces.push(aux.columns);
        aux_values_per_air.push(aux.exports);
    }

    // Mirror the verifier's external-assertion check: the cross-AIR
    // interactions must hold for these aux values and public inputs. Each
    // assertion is a concrete value, so a zero-check is exact.
    let aux_views: Vec<&[EF]> = aux_values_per_air.iter().map(Vec::as_slice).collect();
    let assertions = statement
        .eval_external(&challenges, &aux_views, trace_order.log_heights())
        .expect("eval_external failed during check_constraints");
    for (k, assertion) in assertions.iter().enumerate() {
        assert_eq!(*assertion, EF::ZERO, "external assertion {k} is non-zero");
    }

    for (i, ((air, main), (aux_trace, aux_values))) in airs
        .iter()
        .zip(traces.iter())
        .zip(aux_traces.iter().zip(aux_values_per_air.iter()))
        .enumerate()
    {
        check_single_trace(
            air,
            main,
            preprocessed(i),
            Some(aux_trace),
            aux_values,
            &air_inputs[i],
            &challenges,
            i,
        );
    }
}

/// Check constraints row by row, or only base-field constraints when no auxiliary trace is
/// supplied.
#[allow(clippy::too_many_arguments)]
fn check_single_trace<F, EF, A>(
    air: &A,
    main: &RowMajorMatrix<F>,
    preprocessed: Option<&RowMajorMatrix<F>>,
    aux_trace: Option<&RowMajorMatrix<EF>>,
    aux_values: &[EF],
    public_values: &[F],
    challenges: &[EF],
    instance_index: usize,
) where
    F: Field,
    EF: ExtensionField<F>,
    A: AirKernel<F>,
{
    let height = main.height();

    let spec = air.kernel_spec();
    let periodic_matrix = spec.periodic_columns_matrix();
    let dummy_aux_row = vec![EF::ZERO; spec.aux_width];
    let challenges = &challenges[..spec.num_challenges];
    let session = crate::air::EvaluationSession::bind(
        air,
        crate::air::UniformInputs {
            public_values,
            challenges,
            exports: aux_values,
        },
    );
    for row in 0..height {
        let next_row = (row + 1) % height;

        // Main trace rows.
        let main_current = main.row_slice(row).unwrap();
        let main_next = main.row_slice(next_row).unwrap();

        // Aux trace rows.
        let aux_current = aux_trace.map(|trace| trace.row_slice(row).unwrap());
        let aux_next = aux_trace.map(|trace| trace.row_slice(next_row).unwrap());

        // Periodic values for this row via modulo indexing into the periodic table.
        let periodic_row = periodic_matrix.as_ref().map(|m| m.row_slice(row % m.height()).unwrap());
        let periodic_values: &[F] = periodic_row.as_deref().unwrap_or(&[]);

        // Preprocessed rows (empty window when the AIR declares none).
        let preprocessed_current = preprocessed.map(|m| m.row_slice(row).unwrap());
        let preprocessed_next = preprocessed.map(|m| m.row_slice(next_row).unwrap());

        let frame = AirFrame {
            main: Rows { current: &main_current, next: &main_next },
            preprocessed: Rows {
                current: preprocessed_current.as_deref().unwrap_or(&[]),
                next: preprocessed_next.as_deref().unwrap_or(&[]),
            },
            aux: Rows {
                current: aux_current.as_deref().unwrap_or(&dummy_aux_row),
                next: aux_next.as_deref().unwrap_or(&dummy_aux_row),
            },
            periodic: periodic_values,
            selectors: Selectors {
                first: F::from_bool(row == 0),
                last: F::from_bool(row == height - 1),
                transition: F::from_bool(row != height - 1),
            },
        };
        session.eval(
            &frame,
            &mut DebugConstraintSink::<F, EF> {
                instance_index,
                row_index: row,
                check_extension_constraints: aux_trace.is_some(),
                fields: core::marker::PhantomData,
            },
        );
    }
}

/// Check base assertions immediately and extension assertions once the auxiliary trace exists.
struct DebugConstraintSink<F, EF> {
    instance_index: usize,
    row_index: usize,
    check_extension_constraints: bool,
    fields: core::marker::PhantomData<(F, EF)>,
}

impl<F: Field, EF: ExtensionField<F>> AssertionSink for DebugConstraintSink<F, EF> {
    type F = F;
    type Expr = F;
    type ExtExpr = EF;

    fn emit_base(&mut self, value: F) {
        assert_eq!(
            value,
            F::ZERO,
            "constraint not satisfied at instance {}, row {}",
            self.instance_index,
            self.row_index
        );
    }

    fn emit_ext(&mut self, value: EF) {
        if self.check_extension_constraints {
            assert_eq!(
                value,
                EF::ZERO,
                "ext constraint not satisfied at instance {}, row {}",
                self.instance_index,
                self.row_index
            );
        }
    }
}
