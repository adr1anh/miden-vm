//! Authored VM AIR contracts and canonical instance dispatch.

use alloc::borrow::Cow;

use miden_core::{Felt, field::ExtensionField, utils::RowMajorMatrix};
use miden_stark::{
    air::{
        AirKernel, AirSpec, AuxTrace, AuxTraceInputs, LiftedAir, PreprocessedSpec, ProverAir,
        ReductionError,
    },
    lookup::{BoundaryBuilder, Challenges, LookupAir, LookupFrame, build_logup_aux_trace},
};
use p3_field::Algebra;

use crate::vm::{
    constraints::lookup::{chiplet_air::ChipletLookupBuilder, main_air::MainLookupBuilder},
    inputs::{AUX_KERNEL_DIGESTS, NUM_PUBLIC_VALUES},
    trace,
};

mod and8_lookup;
mod boundary;
mod chiplets;
mod core_air;
mod eidos_compression;

pub use and8_lookup::And8LookupAir;
pub use chiplets::ChipletsAir;
pub use core_air::CoreAir;
pub use eidos_compression::EidosCompressionAir;

// MIDEN AIR BUILDER
// ================================================================================================

/// Assertion sink for ordinary VM constraints over the Miden base field.
pub trait NativeMidenAirBuilder: miden_stark::air::AssertionSink<F = Felt> {}
impl<T: miden_stark::air::AssertionSink<F = Felt>> NativeMidenAirBuilder for T {}

/// Combined LogUp width used by constraint test harnesses: 4 core columns, 4 chiplet
/// columns, and the byte-pair table column. Standalone Eidos compression tests size their aux
/// matrix from the AIR directly.
pub const LOGUP_AUX_TRACE_WIDTH: usize = 9;

// MIDEN AIR
// ================================================================================================

/// AIR instance identifier for the Miden multi-AIR statement.
///
/// [`MultiAir::Air`](miden_stark::air::MultiAir) is a single associated type, so every
/// instance in the multi-AIR proof must have the same type. This enum identifies which concrete
/// AIR logic to dispatch to.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MidenAir {
    Core,
    Chiplets,
    EidosCompression,
    And8Lookup,
}

impl MidenAir {
    pub const CORE: Self = Self::Core;
    pub const CHIPLETS: Self = Self::Chiplets;
    pub const EIDOS_COMPRESSION: Self = Self::EidosCompression;
    pub const AND8_LOOKUP: Self = Self::And8Lookup;

    pub const fn instance_index(self) -> usize {
        match self {
            Self::Core => 0,
            Self::Chiplets => 1,
            Self::EidosCompression => 2,
            Self::And8Lookup => 3,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Core => "Core",
            Self::Chiplets => "Chiplets",
            Self::EidosCompression => "EidosCompression",
            Self::And8Lookup => "And8Lookup",
        }
    }

    /// Lookup fractions emitted per row, one entry per auxiliary lookup column.
    ///
    /// Available without naming a lookup builder, so callers that only need the shape — such as
    /// the security estimator — do not have to pick an unrelated builder type to read it.
    pub fn column_shape(self) -> &'static [usize] {
        match self {
            Self::Core => CoreAir.lookup_column_shape(),
            Self::Chiplets => ChipletsAir.lookup_column_shape(),
            Self::EidosCompression => EidosCompressionAir.lookup_column_shape(),
            Self::And8Lookup => And8LookupAir.lookup_column_shape(),
        }
    }

    pub const fn file_token(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Chiplets => "chiplets",
            Self::EidosCompression => "eidos_compression",
            Self::And8Lookup => "and8_lookup",
        }
    }

    pub(super) fn boundary_correction<EF: ExtensionField<Felt>>(
        self,
        challenges: &Challenges<EF>,
        aux_inputs: &[Felt],
    ) -> Result<EF, ReductionError> {
        if aux_inputs.len() < AUX_KERNEL_DIGESTS {
            return Err(format!(
                "aux_inputs length {} is shorter than the fixed prefix {AUX_KERNEL_DIGESTS}",
                aux_inputs.len()
            )
            .into());
        }

        match self {
            Self::Core => {
                CoreAir.boundary_correction(challenges, &[&aux_inputs[..AUX_KERNEL_DIGESTS]])
            },
            Self::Chiplets => {
                ChipletsAir.boundary_correction(challenges, &[&aux_inputs[AUX_KERNEL_DIGESTS..]])
            },
            Self::EidosCompression => EidosCompressionAir.boundary_correction(challenges, &[]),
            Self::And8Lookup => And8LookupAir.boundary_correction(challenges, &[]),
        }
    }
}

impl LiftedAir<Felt> for MidenAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        let (main_width, aux_width) = match self {
            Self::Core => (CoreAir.width(), CoreAir.aux_width()),
            Self::Chiplets => (ChipletsAir.width(), ChipletsAir.aux_width()),
            Self::EidosCompression => {
                (EidosCompressionAir.width(), EidosCompressionAir.aux_width())
            },
            Self::And8Lookup => (And8LookupAir.width(), And8LookupAir.aux_width()),
        };
        AirSpec {
            main_width,
            aux_width,
            num_public_values: if *self == Self::Core { NUM_PUBLIC_VALUES } else { 0 },
            num_challenges: trace::AUX_TRACE_RAND_CHALLENGES,
            // One normalized LogUp sum per instance.
            num_exports: 1,
            preprocessed: (*self == Self::And8Lookup).then_some(PreprocessedSpec {
                width: And8LookupAir.preprocessed_width(),
                log_height: trace::and8_lookup::LOG_AND8_LOOKUP_TRACE_HEIGHT,
            }),
            periodic_columns: match self {
                Self::Chiplets => Cow::Owned(ChipletsAir.periodic_columns()),
                Self::EidosCompression => Cow::Owned(EidosCompressionAir.periodic_columns()),
                Self::Core | Self::And8Lookup => Cow::Borrowed(&[]),
            },
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        (*self == Self::And8Lookup).then(|| And8LookupAir.preprocessed_trace())
    }
}

impl AirKernel<Felt> for MidenAir {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: miden_stark::air::UniformInputs<'_, B, E>) {}

    fn eval_row<S: miden_stark::air::AssertionSink<F = Felt>>(
        &self,
        frame: &miden_stark::air::Frame<'_, S>,
        inputs: miden_stark::air::Inputs<'_, S>,
        sink: &mut S,
        _: &(),
    ) {
        use crate::equations::Equations;
        match self {
            Self::Core => CoreAir.eval_constraints(frame, inputs, sink),
            Self::Chiplets => ChipletsAir.eval_constraints(frame, inputs, sink),
            Self::EidosCompression => EidosCompressionAir.eval_constraints(frame, inputs, sink),
            Self::And8Lookup => {},
        }
        miden_stark::lookup::eval_lookup(self, frame, inputs, sink);
    }
}

impl<EF: ExtensionField<Felt>> ProverAir<Felt, EF> for MidenAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, EF>) -> AuxTrace<EF> {
        if *self == Self::EidosCompression {
            crate::shared::eidos::witness::build_aux_trace(
                self,
                inputs,
                crate::vm::constraints::eidos_compression::layout::AUX_REGISTER_COL,
            )
        } else {
            build_logup_aux_trace(self, inputs)
        }
    }
}

impl<LB> LookupAir<LB> for MidenAir
where
    LB: MainLookupBuilder + ChipletLookupBuilder,
{
    fn column_shape(&self) -> &[usize] {
        MidenAir::column_shape(*self)
    }

    fn max_message_width(&self) -> usize {
        match self {
            Self::Core => CoreAir.lookup_max_message_width(),
            Self::Chiplets => ChipletsAir.lookup_max_message_width(),
            Self::EidosCompression => EidosCompressionAir.lookup_max_message_width(),
            Self::And8Lookup => And8LookupAir.lookup_max_message_width(),
        }
    }

    fn num_bus_ids(&self) -> usize {
        match self {
            Self::Core => CoreAir.lookup_num_bus_ids(),
            Self::Chiplets => ChipletsAir.lookup_num_bus_ids(),
            Self::EidosCompression => EidosCompressionAir.lookup_num_bus_ids(),
            Self::And8Lookup => And8LookupAir.lookup_num_bus_ids(),
        }
    }

    fn eval(&self, frame: &LookupFrame<'_, LB::Expr>, builder: &mut LB) {
        match self {
            Self::Core => CoreAir.lookup_eval(frame, builder),
            Self::Chiplets => ChipletsAir.lookup_eval(frame, builder),
            Self::EidosCompression => EidosCompressionAir.lookup_eval(frame, builder),
            Self::And8Lookup => And8LookupAir.lookup_eval(frame, builder),
        }
    }

    fn eval_boundary<B>(&self, boundary: &mut B)
    where
        B: BoundaryBuilder<F = LB::F>,
    {
        match self {
            Self::Core => CoreAir.lookup_eval_boundary(boundary),
            Self::Chiplets => ChipletsAir.lookup_eval_boundary(boundary),
            Self::EidosCompression => EidosCompressionAir.lookup_eval_boundary(boundary),
            Self::And8Lookup => And8LookupAir.lookup_eval_boundary(boundary),
        }
    }
}
