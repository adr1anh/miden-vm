//! [`LiftedAir`] declares the layout, [`AirKernel`] evaluates the relation, [`ProverAir`]
//! constructs its auxiliary witness, and [`MultiAir`] describes a collection of relations and their
//! cross-AIR behavior.

use alloc::{borrow::Cow, boxed::Box, vec::Vec};

use p3_air::BaseAir;
use p3_challenger::CanObserve;
use p3_field::{Algebra, ExtensionField, Field, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;

use crate::air::{
    AirDescriptor, AirSpec, AssertionSink, Frame, Inputs, LiftedAirBuilder, PreprocessedSpec,
    UniformInputs,
    symbolic::{
        AirLayout, SymbolicAirBuilder, SymbolicExpression, SymbolicExpressionExt, eval_air,
    },
};

/// Trace layout for the lifted STARK protocol.
///
/// The protocol requires a positive auxiliary width. Only [`ProverAir`] implementations
/// need to construct the corresponding trace.
///
/// # Type Parameters
/// - `F`: Base field
/// - `EF`: Extension field (for aux trace challenges and aux values)
pub trait LiftedAir<F: Field, EF>: Sync + BaseAir<F> {
    /// Describe the relation without building fixed matrices or auxiliary witnesses.
    ///
    /// Implementations must agree with the individual layout accessors. The default borrows
    /// periodic definitions when available and requires a height for every fixed table.
    fn spec(&self) -> AirSpec<'_, F> {
        let width = self.preprocessed_width();
        let log_height = self.log_preprocessed_height();
        assert_eq!(width > 0, log_height.is_some(), "inconsistent preprocessed dimensions");
        AirSpec {
            main_width: self.width(),
            aux_width: self.aux_width(),
            num_public_values: self.num_public_values(),
            num_challenges: self.num_randomness(),
            num_exports: self.num_aux_values(),
            preprocessed: log_height.map(|log_height| PreprocessedSpec { width, log_height }),
            periodic_columns: self.periodic_columns(),
        }
    }

    /// Log2 of the fixed native height of this AIR's preprocessed matrix, or `None` if it has none.
    ///
    /// Return `None` when [`BaseAir::preprocessed_width`] is zero. Otherwise return
    /// `Some(log_height)`, where `log_height` is at least 1 and `2^log_height` equals the height of
    /// the matrix returned by [`BaseAir::preprocessed_trace`].
    /// This AIR's main and preprocessed traces must have the same native height. Shape validation
    /// enforces this equality before deriving the committed table order. Return the log height
    /// without constructing the matrix.
    fn log_preprocessed_height(&self) -> Option<u8> {
        None
    }

    /// Maximum periodic-column length, or `0` if there are none. A trace's height
    /// must be at least this, so it is the per-AIR lower bound on trace height.
    ///
    /// The default derives it from [`periodic_columns`](BaseAir::periodic_columns),
    /// asserting each column is a non-empty power of two. Override to return it
    /// directly when known statically; the override is cross-checked by
    /// [`crate::air::debug::assert_multi_air_valid`].
    fn max_periodic_length(&self) -> usize {
        self.periodic_columns()
            .iter()
            .map(|col| {
                assert!(
                    !col.is_empty() && col.len().is_power_of_two(),
                    "periodic column length must be a positive power of two, got {}",
                    col.len(),
                );
                col.len()
            })
            .max()
            .unwrap_or(0)
    }

    /// Number of extension-field challenges required for the auxiliary trace.
    fn num_randomness(&self) -> usize;

    /// Number of extension-field columns in the auxiliary trace.
    fn aux_width(&self) -> usize;

    /// Number of extension-field aux values committed to the Fiat-Shamir transcript.
    ///
    /// Returned by [`build_aux_trace`](ProverAir::build_aux_trace) alongside the aux trace
    /// matrix; the count is independent of [`aux_width`](Self::aux_width) (the number
    /// of aux trace columns). Exposed to constraints as *permutation values* via
    /// [`PermutationAirBuilder::permutation_values`](crate::air::PermutationAirBuilder::permutation_values).
    fn num_aux_values(&self) -> usize;

    /// Return the [`AirLayout`] describing this AIR's dimensions.
    ///
    /// This is the single source of truth for building symbolic or layout builders.
    fn air_layout(&self) -> AirLayout {
        self.spec().layout()
    }
}

/// Evaluate a relation with state prepared once for a fixed set of uniform inputs.
///
/// Verification and symbolic capture require evaluation, independently of whether this type
/// can construct an auxiliary witness. The prover additionally requires [`ProverAir`].
///
/// # Evaluation
///
/// Constraint structure and input indexing must depend only on the AIR configuration and declared
/// dimensions. Preparation and evaluation must preserve the constraints and their order across
/// scalar, packed, and symbolic expression types. Symbolic preparation must retain input
/// dependencies in its expressions so degree analysis and constraint capture see the complete
/// relation.
///
/// The default [`constraint_degree`](Self::constraint_degree) evaluates symbolically with the
/// declared dimensions. Use [`crate::air::debug::check_builder_shape`] to check that a concrete
/// builder has matching dimensions before evaluation.
pub trait AirKernel<F: Field, EF>: LiftedAir<F, EF> {
    /// Data shared by row evaluations with the same inputs. Use `()` when no preparation is needed.
    type Prepared<B: Algebra<F>, E: Algebra<B>>;

    /// Checked assertion layout and quotient degree bounds for this kernel's immutable
    /// configuration.
    ///
    /// Generated kernels may borrow the descriptor emitted alongside their evaluator. An
    /// override must preserve the exact input addresses, assertion order and arithmetic of
    /// [`Self::eval`]. The default records a symbolic pass over the base field.
    fn descriptor(&self) -> Cow<'_, AirDescriptor<F>>
    where
        Self: Sized,
        F: TwoAdicField,
    {
        let recording =
            self.capture::<F>().expect("trusted AIR must have a valid symbolic recording");
        Cow::Owned(recording.descriptor)
    }

    /// Record a relation once for compilation or structural comparisons.
    ///
    /// Frame-based sources can emit symbolic expressions directly. Custom builder-based
    /// kernels retain the same input addressing and assertion order through the importer.
    fn capture<SEF: ExtensionField<F>>(
        &self,
    ) -> Result<super::Capture<F, SEF>, super::DescriptorError>
    where
        Self: Sized,
        F: TwoAdicField,
        SymbolicExpressionExt<F, SEF>: Algebra<SEF>,
    {
        let spec = self.spec();
        spec.validate()?;
        let mut builder = SymbolicAirBuilder::<F, SEF>::new(spec.layout());
        eval_air(self, &mut builder);
        super::capture_recording(spec, &builder)
    }

    /// Prepare data for a pass over this AIR's constraints.
    ///
    /// The input lengths are [`num_public_values`](BaseAir::num_public_values),
    /// [`num_randomness`](LiftedAir::num_randomness), and
    /// [`num_aux_values`](LiftedAir::num_aux_values). Call once per evaluation batch, using the
    /// same expression types as its builders. The data can be reused while the AIR
    /// configuration and all input values remain unchanged. The parallel prover requires its
    /// packed `Prepared` to be `Sync`. Kernels without cached expressions return `()` explicitly.
    fn prepare<B: Algebra<F>, E: Algebra<B>>(
        &self,
        inputs: UniformInputs<'_, B, E>,
    ) -> Self::Prepared<B, E>;

    /// Evaluate all constraints using data from [`prepare`](Self::prepare).
    ///
    /// The data must have been prepared for this AIR configuration and the public values,
    /// auxiliary challenges, and auxiliary values exposed by `builder`.
    fn eval<AB: LiftedAirBuilder<F = F>>(
        &self,
        builder: &mut AB,
        data: &Self::Prepared<AB::Expr, AB::ExprEF>,
    );

    /// Evaluate one concrete row with the inputs and prepared data bound to this pass.
    ///
    /// The default forwards to [`eval`](Self::eval) through a borrowed row builder.
    /// Generated kernels can consume the frame directly. Both paths must emit the same
    /// assertions in the same order, including when `eval` is used for symbolic capture.
    fn eval_row<S: AssertionSink<F = F>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
        prepared: &Self::Prepared<S::Expr, S::ExtExpr>,
    ) where
        EF: ExtensionField<F>,
        S::Expr: Copy + Send + Sync,
        S::ExtExpr: Algebra<EF> + Copy + Send + Sync,
    {
        self.eval(&mut super::session::RowBuilder::<EF, S>::new(frame, inputs, sink), prepared);
    }

    /// Symbolic constraint degree multiples, split into base-field and
    /// extension-field maxima (see [`ConstraintDegrees`]).
    ///
    /// These raw multiples are useful for security analysis and diagnostics. Quotient
    /// sizing uses [`AirAnalysis::max_quotient_chunks`](super::AirAnalysis::max_quotient_chunks)
    /// because transition selectors can raise the degree without changing the raw multiple.
    fn constraint_degree(&self) -> ConstraintDegrees
    where
        Self: Sized,
    {
        ConstraintDegrees::from_air::<F, EF, Self>(self)
    }
}

/// Borrowed inputs for a single AIR's auxiliary witness, in instance order.
///
/// `preprocessed` borrows the setup table exactly when this AIR declares fixed columns.
/// `public_values` belongs to this AIR, while `statement` contains the shared statement inputs.
/// `challenges` is the prefix of the shared challenges requested by this AIR.
pub struct AuxTraceInputs<'a, F, EF> {
    pub main: &'a RowMajorMatrix<F>,
    pub preprocessed: Option<&'a RowMajorMatrix<F>>,
    pub public_values: &'a [F],
    pub statement: &'a [F],
    pub challenges: &'a [EF],
}

impl<F, EF> Copy for AuxTraceInputs<'_, F, EF> {}

impl<F, EF> Clone for AuxTraceInputs<'_, F, EF> {
    fn clone(&self) -> Self {
        *self
    }
}

/// Constructed auxiliary columns and exported boundary values, in source-declared order.
#[derive(Debug)]
pub struct AuxTrace<EF> {
    pub columns: RowMajorMatrix<EF>,
    pub exports: Vec<EF>,
}

/// Construct concrete auxiliary witnesses for proving and local constraint checks.
///
/// Symbolic capture and verification only require [`AirKernel`]. Implement this trait
/// when the AIR also knows how to produce its auxiliary columns and exports.
pub trait ProverAir<F: Field, EF>: LiftedAir<F, EF> {
    /// Build [`LiftedAir::aux_width`] columns at the main trace's height and return
    /// [`LiftedAir::num_aux_values`] exports in their declared order.
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, F, EF>) -> AuxTrace<EF>;
}

/// Symbolic constraint degree multiples, split by constraint kind.
///
/// `base` is the maximum degree multiple over the base-field constraints and
/// `ext` over the extension-field constraints (each `0` if the AIR has none of
/// that kind). Consumers that need a single value take [`max`](Self::max).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ConstraintDegrees {
    /// Max degree multiple over base-field constraints (`0` if there are none).
    pub base: usize,
    /// Max degree multiple over extension-field constraints (`0` if there are none).
    pub ext: usize,
}

impl ConstraintDegrees {
    /// Compute symbolic constraint degree multiples from an AIR.
    pub fn from_air<F, EF, A>(air: &A) -> Self
    where
        F: Field,
        A: AirKernel<F, EF>,
    {
        let mut builder = SymbolicAirBuilder::<F>::new(air.air_layout());
        eval_air(air, &mut builder);

        let base = builder
            .base_constraints()
            .iter()
            .map(SymbolicExpression::degree_multiple)
            .max()
            .unwrap_or(0);
        let ext = builder
            .extension_constraints()
            .iter()
            .map(SymbolicExpressionExt::degree_multiple)
            .max()
            .unwrap_or(0);
        Self { base, ext }
    }

    /// The combined degree multiple: the larger of [`base`](Self::base) and
    /// [`ext`](Self::ext).
    pub fn max(&self) -> usize {
        self.base.max(self.ext)
    }
}

/// Symbolic constraint counts, split by constraint kind.
///
/// Soundness of the constraint-batching round scales with how many constraints are folded into the
/// composition polynomial, so a security estimate needs the count alongside
/// [`ConstraintDegrees`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ConstraintCounts {
    /// Number of base-field constraints.
    pub base: usize,
    /// Number of extension-field constraints.
    pub ext: usize,
}

impl ConstraintCounts {
    /// Compute symbolic constraint counts from an AIR.
    pub fn from_air<F, EF, A>(air: &A) -> Self
    where
        F: Field,
        A: AirKernel<F, EF>,
    {
        let mut builder = SymbolicAirBuilder::<F>::new(air.air_layout());
        eval_air(air, &mut builder);

        Self {
            base: builder.base_constraints().len(),
            ext: builder.extension_constraints().len(),
        }
    }

    /// Total number of constraints folded into the composition polynomial.
    pub fn total(&self) -> usize {
        self.base + self.ext
    }
}

/// Boxed error returned by [`MultiAir::eval_external`].
pub type ReductionError = Box<dyn core::error::Error + Send + Sync>;

// ============================================================================
// MultiAir trait
// ============================================================================

/// Trusted statement definition for a multi-AIR proof.
///
/// A `MultiAir` owns the AIR instances and defines the cross-AIR assertions and
/// Fiat-Shamir binding hook for the statement.
///
/// Methods take `&self` so an impl can carry the AIRs and any protocol-level
/// state (closures, lookup tables, shared parameters). Because the AIRs are
/// owned here, a `MultiAir` is constructed per proof.
///
/// The framework defines instance order as the position of an AIR within
/// [`Self::airs`]. Every per-AIR slice elsewhere on [`Statement`](crate::air::Statement) /
/// [`ProverStatement`](crate::air::ProverStatement) uses the same ordering.
///
/// # Structural contract
///
/// Prover/verifier hot paths assume the structural invariants checked by
/// [`crate::air::debug::assert_multi_air_valid`]. In particular, `airs()` must be
/// non-empty and each AIR's dimensions and periodic columns must be well-formed.
/// Public inputs are stored in instance order, with each AIR's slice sized
/// by [`BaseAir::num_public_values`].
pub trait MultiAir<F, EF>
where
    F: Field,
    EF: ExtensionField<F>,
{
    /// AIR type. Heterogeneous AIRs are expressed via caller-defined enum wrappers.
    type Air: AirKernel<F, EF>;

    /// The AIRs in instance order — the single source of that ordering.
    fn airs(&self) -> &[Self::Air];

    /// Combined quotient width for memory budgeting across all supported trace heights.
    ///
    /// Compiled relations can return this maximum directly from their static geometry to
    /// avoid initializing every descriptor during a budget query. An override must agree
    /// with the maximum of the individual AIRs. Returns zero for an empty relation and
    /// `None` if any AIR lacks a representable capacity.
    fn max_quotient_chunks(&self) -> Option<usize>
    where
        F: TwoAdicField,
    {
        self.airs().iter().try_fold(0, |max, air| {
            Some(max.max(air.descriptor().analysis().max_quotient_chunks()?))
        })
    }

    /// Upper bound on the extra statement inputs accepted by
    /// [`Self::eval_external`].
    ///
    /// These inputs are public/verifier-visible, but are separate from each AIR's
    /// `air_inputs` and are unrelated to aux trace columns. They are
    /// available only to the statement-level cross-AIR assertions. Validated by
    /// [`Statement::new`](crate::air::Statement::new) before any cryptographic work.
    /// Default `0`; implementations that consume `aux_inputs` must override so
    /// the budget matches the schema their `eval_external` decodes.
    fn max_aux_inputs(&self) -> usize {
        0
    }

    /// Evaluate statement-level cross-AIR assertions.
    ///
    /// Returns one value per assertion expression. Each expression is expected
    /// to vanish for a valid statement; the prover/verifier accept only if every
    /// returned value is zero. Implementations should return `Ok(Vec::new())`
    /// when the statement has no cross-AIR assertions.
    ///
    /// An implementation could perform zero checks internally, but returning
    /// assertion expression values keeps this hook close to the AIR constraint
    /// model: build the algebraic expression for each assertion, then let the
    /// protocol batch or individually assert those expressions equal zero. This
    /// also keeps the logic usable by a future symbolic-expression pipeline that
    /// extracts the assertion polynomials.
    ///
    /// # Arguments
    /// - `challenges`: shared extension-field challenge pool; each AIR consumes the prefix of
    ///   length `air.num_randomness()`.
    /// - `air_inputs`: public inputs per AIR in instance order, with lengths validated by
    ///   [`Statement::new`](crate::air::Statement::new).
    /// - `aux_inputs`: the extra inputs from the [`Statement`](crate::air::Statement).
    /// - `aux_values`, `log_trace_heights`: parallel per-AIR slices in instance order.
    ///   `aux_values[i]` and `log_trace_heights[i]` both describe `self.airs()[i]`. The protocol
    ///   derives proof order by stable-sorting instance indices by `(log_trace_height,
    ///   instance_index)`.
    ///
    /// Default: refuses to be called with non-empty `aux_inputs`; otherwise
    /// emits no assertions.
    fn eval_external(
        &self,
        challenges: &[EF],
        air_inputs: &[Vec<F>],
        aux_inputs: &[F],
        aux_values: &[&[EF]],
        log_trace_heights: &[u8],
    ) -> Result<Vec<EF>, ReductionError> {
        if !aux_inputs.is_empty() {
            return Err("default `eval_external` received non-empty `aux_inputs` — override \
                 `eval_external` to consume them"
                .into());
        }
        let _ = (challenges, air_inputs, aux_values, log_trace_heights);
        Ok(Vec::new())
    }

    /// Absorb statement-owned public inputs into the Fiat-Shamir challenger.
    ///
    /// The default order is the total public-input count, public inputs flattened in instance
    /// order, `max_aux_inputs()`, `aux_inputs.len()`, then `aux_inputs`. The protocol
    /// observes the instance count and `log_trace_heights` separately after this
    /// hook, but passes the heights here so custom bindings can include AIR
    /// metadata that depends on the prover-chosen trace ordering or heights.
    /// See [`Statement::observe`](crate::air::Statement::observe) for a runnable
    /// example of the default binding sequence.
    ///
    /// # Soundness gap (TODO)
    ///
    /// The default binds inputs but does NOT canonically bind the `MultiAir`
    /// itself — neither its AIR collection nor `eval_external` logic — into
    /// Fiat-Shamir. Until the symbolic-graph binding lands (tracked in
    /// <https://github.com/0xMiden/crypto/issues/970>), callers MUST observe the
    /// `MultiAir`'s AIR configurations into the challenger before calling the
    /// prover or verifier.
    fn observe<C: CanObserve<F>>(
        &self,
        challenger: &mut C,
        air_inputs: &[Vec<F>],
        aux_inputs: &[F],
        log_trace_heights: &[u8],
    ) {
        crate::air::StatementEncoding {
            num_public_values: air_inputs.iter().map(Vec::len).sum(),
            max_aux_inputs: self.max_aux_inputs(),
            num_aux_inputs: aux_inputs.len(),
            num_airs: self.airs().len(),
        }
        .observe(challenger, air_inputs.iter().flatten().copied(), aux_inputs);
        let _ = log_trace_heights;
    }
}
