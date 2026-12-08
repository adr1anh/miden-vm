//! Production VM AIR adapters backed by build-generated evaluators.

use alloc::borrow::Cow;

use miden_air_definitions::vm::{self as source, MidenAir as Source};
use miden_core::{
    Felt,
    field::{Algebra, ExtensionField},
    utils::RowMajorMatrix,
};
use miden_stark::{
    air::{AirKernel, AirWitness, AuxTrace, AuxTraceInputs, ConstraintDegrees, UniformInputs},
    lookup,
};

use super::generated;

mod descriptors {
    include!(concat!(env!("OUT_DIR"), "/descriptors.rs"));
}

/// Production evaluator for an authored VM AIR.
///
/// Constraint evaluation, degrees, and metadata use generated code. Auxiliary-trace
/// construction and lookup interactions delegate to the authored definition.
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

crate::kernel::define_dispatch!(MidenAir, Source, VmPrepared;
    Core => (precompute_core, eval_core, CORE_PREPARED_TERMS),
    Chiplets => (precompute_chiplets, eval_chiplets, CHIPLETS_PREPARED_TERMS),
    EidosCompression => (precompute_eidos_compression, eval_eidos_compression, EIDOS_COMPRESSION_PREPARED_TERMS),
    And8Lookup => (precompute_and8_lookup, eval_and8_lookup, AND8_LOOKUP_PREPARED_TERMS),
);

impl AirWitness<Felt> for MidenAir {
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        self.0.preprocessed_trace()
    }

    fn build_aux_trace<EF: ExtensionField<Felt>>(
        &self,
        inputs: AuxTraceInputs<'_, Felt, EF>,
    ) -> AuxTrace<EF> {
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
    fn eval(&self, frame: &lookup::LookupFrame<'_, LB::Expr>, builder: &mut LB) {
        <source::MidenAir as lookup::LookupAir<LB>>::eval(&self.0, frame, builder)
    }
    fn eval_boundary<B>(&self, builder: &mut B)
    where
        B: lookup::BoundaryBuilder<F = LB::F>,
    {
        <source::MidenAir as lookup::LookupAir<LB>>::eval_boundary(&self.0, builder)
    }
}
