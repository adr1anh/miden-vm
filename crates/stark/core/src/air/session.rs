//! Prepared execution for concrete constraint evaluation passes.

use core::marker::PhantomData;

use p3_field::{Algebra, ExtensionField, Field};

use super::{
    AirBuilder, AirFrame, AirKernel, AssertionSink, ExtensionBuilder, PermutationAirBuilder, Rows,
    UniformInputs,
};

/// One evaluation pass over an AIR with fixed public values, challenges and boundary values.
///
/// The row builder receives the same input slices as preparation. Neither a separately prepared
/// value nor a second AIR is supplied when evaluating a row. Only the row and its assertion
/// storage vary across the pass.
pub(crate) struct EvaluationSession<'a, F, EF, A, B, E>
where
    F: Field,
    A: AirKernel<F, EF>,
    B: Algebra<F>,
    E: Algebra<B>,
{
    air: &'a A,
    inputs: UniformInputs<'a, B, E>,
    data: A::Prepared<B, E>,
}

impl<'a, F, EF, A, B, E> EvaluationSession<'a, F, EF, A, B, E>
where
    F: Field,
    A: AirKernel<F, EF>,
    B: Algebra<F>,
    E: Algebra<B>,
{
    pub(crate) fn bind(air: &'a A, inputs: UniformInputs<'a, B, E>) -> Self {
        // Statements and witness construction already establish these dimensions. Check the
        // per-AIR slices before preparation can index them, once per pass.
        assert_eq!(inputs.public_values.len(), air.num_public_values());
        assert_eq!(inputs.challenges.len(), air.num_randomness());
        assert_eq!(inputs.exports.len(), air.num_aux_values());
        Self { air, inputs, data: air.prepare(inputs) }
    }

    #[inline]
    pub(crate) fn eval<S>(&self, frame: &AirFrame<'_, B, E>, sink: &mut S)
    where
        EF: ExtensionField<F>,
        B: Copy + Send + Sync,
        E: Algebra<EF> + Copy + Send + Sync,
        S: AssertionSink<F = F, Expr = B, ExtExpr = E>,
    {
        #[cfg(debug_assertions)]
        super::debug::check_builder_shape(
            self.air,
            &RowBuilder::<EF, S>::new(frame, self.inputs, sink),
        );
        self.air.eval_row(frame, self.inputs, sink, &self.data);
    }
}

/// Project a bound pass onto the builder interface used by compiled and custom kernels.
/// Only the session can supply uniform inputs. The sink owns just the folding state.
pub(super) struct RowBuilder<'a, EF, S: AssertionSink> {
    frame: &'a AirFrame<'a, S::Expr, S::ExtExpr>,
    inputs: UniformInputs<'a, S::Expr, S::ExtExpr>,
    sink: &'a mut S,
    extension: PhantomData<EF>,
}

impl<'a, EF, S: AssertionSink> RowBuilder<'a, EF, S> {
    pub(super) fn new(
        frame: &'a AirFrame<'a, S::Expr, S::ExtExpr>,
        inputs: UniformInputs<'a, S::Expr, S::ExtExpr>,
        sink: &'a mut S,
    ) -> Self {
        Self {
            frame,
            inputs,
            sink,
            extension: PhantomData,
        }
    }
}

impl<'a, EF, S: AssertionSink> AirBuilder for RowBuilder<'a, EF, S>
where
    S::Expr: Copy + Send + Sync,
{
    type F = S::F;
    type Expr = S::Expr;
    type Var = S::Expr;
    type MainWindow = Rows<'a, S::Expr>;
    type PreprocessedWindow = Rows<'a, S::Expr>;
    type PublicVar = S::Expr;
    type PeriodicVar = S::Expr;

    fn main(&self) -> Self::MainWindow {
        self.frame.main
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.frame.preprocessed
    }
    fn is_first_row(&self) -> Self::Expr {
        self.frame.first_row()
    }
    fn is_last_row(&self) -> Self::Expr {
        self.frame.last_row()
    }
    fn is_transition(&self) -> Self::Expr {
        self.frame.transition()
    }
    fn public_values(&self) -> &[Self::PublicVar] {
        self.inputs.public_values
    }
    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.frame.periodic
    }
    fn assert_zero<I: Into<Self::Expr>>(&mut self, value: I) {
        self.sink.emit_base(value.into());
    }
    fn assert_zeros<const N: usize, I: Into<Self::Expr>>(&mut self, values: [I; N]) {
        self.sink.assert_zeros(values);
    }
}

impl<EF, S: AssertionSink> ExtensionBuilder for RowBuilder<'_, EF, S>
where
    EF: ExtensionField<S::F>,
    S::Expr: Copy + Send + Sync,
    S::ExtExpr: Algebra<EF> + Copy + Send + Sync,
{
    type EF = EF;
    type ExprEF = S::ExtExpr;
    type VarEF = S::ExtExpr;

    fn assert_zero_ext<I: Into<Self::ExprEF>>(&mut self, value: I) {
        self.sink.emit_ext(value.into());
    }
}

impl<'a, EF, S: AssertionSink> PermutationAirBuilder for RowBuilder<'a, EF, S>
where
    EF: ExtensionField<S::F>,
    S::Expr: Copy + Send + Sync,
    S::ExtExpr: Algebra<EF> + Copy + Send + Sync,
{
    type MP = Rows<'a, S::ExtExpr>;
    type RandomVar = S::ExtExpr;
    type PermutationVar = S::ExtExpr;

    fn permutation(&self) -> Self::MP {
        self.frame.aux
    }
    fn permutation_randomness(&self) -> &[Self::RandomVar] {
        self.inputs.challenges
    }
    fn permutation_values(&self) -> &[Self::PermutationVar] {
        self.inputs.exports
    }
}
