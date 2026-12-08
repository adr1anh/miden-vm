//! Authored AIRs and stable instance order for the chiplet stack.
//!
//! [`ChipletAir`] wraps the twelve heterogeneous AIRs into one enum. Each AIR commits a
//! normalized residue; [`super::statement`] supplies the trace-length-weighted external closure.

use alloc::borrow::Cow;

use miden_core::{Felt, field::QuadFelt, utils::RowMajorMatrix};
use miden_stark::air::{AirKernel, AirSpec, AuxTrace, AuxTraceInputs, LiftedAir, ProverAir};
use p3_field::Algebra;

use crate::precompiles::{
    ec::{add::EcGroupAddAir, msm::EcMsmAir, point_store_groups::EcPointStoreGroupsAir},
    hash::{
        chunk_node_sponge::ChunkNodeSpongeAir, keccak::round::KeccakRoundAir, sha256::Sha256Air,
        sha512::Sha512Air,
    },
    primitives::byte_pair_lut::BytePairLutAir,
    transcript::{eidos::EidosCompressionAir, eval::TranscriptEvalAir},
    uint::{add::UintAddAir, store_mul::UintStoreMulAir},
};

/// Number of AIR instances in the precompile relation.
pub const NUM_CHIPLETS: usize = 12;

/// The twelve chiplet AIRs wrapped into one enum.
///
/// Variant order is the canonical proof instance order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChipletAir {
    ChunkNodeSponge,
    EidosCompression,
    KeccakRound,
    BytePairLut,
    TranscriptEval,
    UintStoreMul,
    UintAdd,
    EcPointStoreGroups,
    EcGroupAdd,
    EcMsm,
    Sha512,
    Sha256,
}
macro_rules! delegate {
    ($self:ident, $method:ident $(, $arg:expr)*) => {
        match $self {
            ChipletAir::ChunkNodeSponge => ChunkNodeSpongeAir.$method($($arg),*),
            ChipletAir::EidosCompression => EidosCompressionAir.$method($($arg),*),
            ChipletAir::KeccakRound => KeccakRoundAir.$method($($arg),*),
            ChipletAir::BytePairLut => BytePairLutAir.$method($($arg),*),
            ChipletAir::TranscriptEval => TranscriptEvalAir.$method($($arg),*),
            ChipletAir::UintStoreMul => UintStoreMulAir.$method($($arg),*),
            ChipletAir::UintAdd => UintAddAir.$method($($arg),*),
            ChipletAir::EcPointStoreGroups => EcPointStoreGroupsAir.$method($($arg),*),
            ChipletAir::EcGroupAdd => EcGroupAddAir.$method($($arg),*),
            ChipletAir::EcMsm => EcMsmAir.$method($($arg),*),
            ChipletAir::Sha512 => Sha512Air.$method($($arg),*),
            ChipletAir::Sha256 => Sha256Air.$method($($arg),*),
        }
    };
}

/// All chiplets share the LogUp challenges and export one normalized sum.
pub(crate) fn chiplet_spec(main_width: usize, aux_width: usize) -> AirSpec<'static, Felt> {
    AirSpec {
        main_width,
        aux_width,
        num_public_values: 0,
        num_challenges: super::logup::NUM_RANDOMNESS,
        num_exports: super::logup::NUM_LOGUP_VALUES,
        preprocessed: None,
        periodic_columns: Cow::Borrowed(&[]),
    }
}

/// Chiplets have no prepared inputs and emit their ordinary equations before LogUp.
macro_rules! impl_chiplet_kernel {
    ($air:ty) => {
        impl miden_stark::air::AirKernel<miden_core::Felt> for $air {
            type Prepared<B: p3_field::Algebra<miden_core::Felt>, E: p3_field::Algebra<B>> = ();

            fn prepare<B, E>(&self, _: miden_stark::air::UniformInputs<'_, B, E>) {}

            fn eval_row<S: miden_stark::air::AssertionSink<F = miden_core::Felt>>(
                &self,
                frame: &miden_stark::air::Frame<'_, S>,
                inputs: miden_stark::air::Inputs<'_, S>,
                sink: &mut S,
                _: &(),
            ) {
                $crate::equations::Equations::eval_constraints(self, frame, inputs, sink);
                miden_stark::lookup::eval_lookup(self, frame, inputs, sink);
            }
        }
    };
}

pub(crate) use impl_chiplet_kernel;

impl ChipletAir {
    /// Stable generated evaluator name, independent of canonical proof order.
    pub const fn file_token(&self) -> &'static str {
        match self {
            Self::ChunkNodeSponge => "chunk_node_sponge",
            Self::EidosCompression => "eidos_compression",
            Self::KeccakRound => "keccak_round",
            Self::BytePairLut => "byte_pair_lut",
            Self::TranscriptEval => "transcript_eval",
            Self::UintStoreMul => "uint_store_mul",
            Self::UintAdd => "uint_add",
            Self::EcPointStoreGroups => "ec_point_store_groups",
            Self::EcGroupAdd => "ec_group_add",
            Self::EcMsm => "ec_msm",
            Self::Sha512 => "sha512",
            Self::Sha256 => "sha256",
        }
    }
    /// Instance index of the AIR that reads the public transcript root.
    pub const TRANSCRIPT_EVAL_INDEX: usize = 4;

    /// The twelve AIRs in canonical prover trace order.
    pub fn all() -> [ChipletAir; NUM_CHIPLETS] {
        crate::precompiles::relation::AIRS
    }
}

impl LiftedAir<Felt> for ChipletAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        delegate!(self, spec)
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Felt>> {
        delegate!(self, preprocessed_trace)
    }
}

impl AirKernel<Felt> for ChipletAir {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: miden_stark::air::UniformInputs<'_, B, E>) {}

    fn eval_row<S: miden_stark::air::AssertionSink<F = Felt>>(
        &self,
        frame: &miden_stark::air::Frame<'_, S>,
        inputs: miden_stark::air::Inputs<'_, S>,
        sink: &mut S,
        _: &(),
    ) {
        delegate!(self, eval_row, frame, inputs, sink, &());
    }
}

impl ProverAir<Felt, QuadFelt> for ChipletAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, QuadFelt>) -> AuxTrace<QuadFelt> {
        delegate!(self, build_aux_trace, inputs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_chiplet_preserves_its_degree_and_quotient_budget() {
        use miden_stark::air::ConstraintDegrees;
        let expected = [
            (5, 5, 2),
            (3, 3, 1),
            (2, 5, 2),
            (0, 3, 1),
            (3, 3, 1),
            (3, 3, 1),
            (3, 3, 1),
            (2, 3, 1),
            (3, 3, 1),
            (3, 3, 1),
            (5, 5, 2),
            (5, 5, 2),
        ];
        for (air, (base, ext, log_quotient)) in ChipletAir::all().into_iter().zip(expected) {
            let derived = ConstraintDegrees::from_air::<Felt, _>(&air);
            assert_eq!(derived, ConstraintDegrees { base, ext }, "{air:?}");
            assert_eq!(
                miden_stark::log_quotient_degree::<Felt, _>(&air),
                log_quotient,
                "{air:?}: quotient factor"
            );
        }
    }
}
