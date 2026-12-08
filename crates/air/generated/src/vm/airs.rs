//! Production VM AIR adapters backed by build-generated evaluators.

use alloc::{borrow::Cow, vec::Vec};

use miden_air_definitions::vm as source;
use miden_core::{
    Felt,
    field::{Algebra, ExtensionField},
    utils::RowMajorMatrix,
};
use miden_stark::{
    air::{
        AirKernel, AuxTrace, AuxTraceInputs, BaseAir, ConstraintDegrees, LiftedAir,
        LiftedAirBuilder, ProverAir, UniformInputs,
    },
    lookup,
};

use super::generated;

mod descriptors {
    include!(concat!(env!("OUT_DIR"), "/descriptors.rs"));
}

include!(concat!(env!("OUT_DIR"), "/degrees.rs"));

/// Production evaluator for an authored VM AIR.
///
/// Constraint evaluation and degrees use build-generated code. Trace metadata, auxiliary-trace
/// construction, and lookup interactions delegate to the authored definition.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MidenAir(pub source::MidenAir);

impl MidenAir {
    pub const CORE: Self = Self(source::MidenAir::CORE);
    pub const CHIPLETS: Self = Self(source::MidenAir::CHIPLETS);
    pub const EIDOS_COMPRESSION: Self = Self(source::MidenAir::EIDOS_COMPRESSION);
    pub const AND8_LOOKUP: Self = Self(source::MidenAir::AND8_LOOKUP);

    pub const fn instance_index(self) -> usize {
        self.0.instance_index()
    }
    pub const fn name(self) -> &'static str {
        self.0.name()
    }
    /// Lookup fractions emitted per row, one entry per auxiliary lookup column.
    ///
    /// Available without naming a lookup builder, so callers that only need the shape — such as
    /// the security estimator — do not have to pick an unrelated builder type to read it.
    pub fn column_shape(self) -> &'static [usize] {
        self.0.column_shape()
    }

    pub const fn file_token(self) -> &'static str {
        self.0.file_token()
    }
}

impl BaseAir<Felt> for MidenAir {
    fn width(&self) -> usize {
        self.0.width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        self.0.preprocessed_trace()
    }
    fn preprocessed_width(&self) -> usize {
        self.0.preprocessed_width()
    }
    fn num_public_values(&self) -> usize {
        BaseAir::<Felt>::num_public_values(&self.0)
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Felt>]> {
        self.0.periodic_columns()
    }
}
impl<EF: ExtensionField<Felt>> LiftedAir<Felt, EF> for MidenAir {
    fn log_preprocessed_height(&self) -> Option<u8> {
        LiftedAir::<Felt, EF>::log_preprocessed_height(&self.0)
    }

    fn num_randomness(&self) -> usize {
        LiftedAir::<Felt, EF>::num_randomness(&self.0)
    }

    fn aux_width(&self) -> usize {
        LiftedAir::<Felt, EF>::aux_width(&self.0)
    }

    fn num_aux_values(&self) -> usize {
        LiftedAir::<Felt, EF>::num_aux_values(&self.0)
    }
}

impl<EF: ExtensionField<Felt>> AirKernel<Felt, EF> for MidenAir {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = Vec<E>;

    fn prepare<B: Algebra<Felt>, E: Algebra<B>>(&self, inputs: UniformInputs<'_, B, E>) -> Vec<E> {
        let challenges = inputs.challenges;
        match self.0 {
            source::MidenAir::Core => generated::precompute_core::<B, E>(challenges).into(),
            source::MidenAir::Chiplets => generated::precompute_chiplets::<B, E>(challenges).into(),
            source::MidenAir::EidosCompression => {
                generated::precompute_eidos_compression::<B, E>(challenges).into()
            },
            source::MidenAir::And8Lookup => {
                generated::precompute_and8_lookup::<B, E>(challenges).into()
            },
        }
    }

    fn eval<AB: LiftedAirBuilder<F = Felt>>(
        &self,
        builder: &mut AB,
        terms: &Self::Prepared<AB::Expr, AB::ExprEF>,
    ) {
        match self.0 {
            source::MidenAir::Core => generated::eval_core(builder, terms),
            source::MidenAir::Chiplets => generated::eval_chiplets(builder, terms),
            source::MidenAir::EidosCompression => generated::eval_eidos_compression(builder, terms),
            source::MidenAir::And8Lookup => generated::eval_and8_lookup(builder, terms),
        }
    }

    fn descriptor(&self) -> Cow<'_, miden_stark::air::AirDescriptor<Felt>> {
        Cow::Borrowed(descriptors::get(*self))
    }

    fn constraint_degree(&self) -> ConstraintDegrees {
        generated_degrees(*self)
    }
}

impl<EF: ExtensionField<Felt>> ProverAir<Felt, EF> for MidenAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, EF>) -> AuxTrace<EF> {
        self.0.build_aux_trace(inputs)
    }
}

impl<LB> lookup::LookupAir<LB> for MidenAir
where
    LB: lookup::LookupBuilder<F = Felt>,
    source::MidenAir: lookup::LookupAir<LB>,
{
    fn column_shape(&self) -> &[usize] {
        MidenAir::column_shape(*self)
    }
    fn max_message_width(&self) -> usize {
        <source::MidenAir as lookup::LookupAir<LB>>::max_message_width(&self.0)
    }
    fn num_bus_ids(&self) -> usize {
        <source::MidenAir as lookup::LookupAir<LB>>::num_bus_ids(&self.0)
    }
    fn eval(&self, frame: &lookup::LookupFrame<'_, LB>, builder: &mut LB) {
        <source::MidenAir as lookup::LookupAir<LB>>::eval(&self.0, frame, builder)
    }
    fn eval_boundary<B>(&self, builder: &mut B)
    where
        B: lookup::BoundaryBuilder<F = LB::F, EF = LB::EF>,
    {
        <source::MidenAir as lookup::LookupAir<LB>>::eval_boundary(&self.0, builder)
    }
}
