//! Symbolic circuit construction and compiled geometry for the authored VM relation.

mod multi_air;
mod recursive;

pub use miden_ace::compiler::{CapturedAir, CompiledRelation, LayoutKind};
use miden_core::{Felt, field::QuadFelt};
use miden_stark::{
    lookup::{BoundaryBuilder, LookupAir, LookupMessage, ProverLookupBuilder},
    security::{AirShape, LookupShape},
};

pub use self::{
    multi_air::build_canonical_multi_air_ace_circuit,
    recursive::build_recursive_verifier_ace_circuit,
};
use crate::vm::{AIRS, MidenAir, logup::MIDEN_MAX_MESSAGE_WIDTH};

/// Derive the security shape for tooling and differential validation.
pub fn derive_air_shape() -> AirShape {
    crate::shared::geometry::derive_air_shape(
        &AIRS,
        lookup_shape(),
        miden_crypto::hash::eidos::BLOCK_LEN,
    )
}

/// Security shape from the same captured relation used for evaluators and ACE generation.
pub fn air_shape(relation: &CompiledRelation<'_>) -> AirShape {
    super::air_shape(relation.geometry(), lookup_shape())
}

fn lookup_shape() -> LookupShape {
    // An empty kernel leaves just the fixed boundary messages. The verifier adds the
    // authenticated number of kernel procedures for each proof.
    let mut boundary = BoundaryCount(0);
    for air in &AIRS {
        <MidenAir as LookupAir<ProverLookupBuilder<'_, Felt, QuadFelt>>>::eval_boundary(
            air,
            &mut boundary,
        );
    }
    LookupShape {
        fractions_per_row: AIRS.into_iter().flat_map(MidenAir::column_shape).sum::<usize>() as u32,
        fractions_per_proof: boundary.0,
        max_message_width: MIDEN_MAX_MESSAGE_WIDTH as u32,
    }
}

struct BoundaryCount(u32);

impl BoundaryBuilder for BoundaryCount {
    type F = Felt;
    type EF = QuadFelt;

    fn var_len_public_inputs(&self) -> &[&[Felt]] {
        &[]
    }

    fn insert<M: LookupMessage<Felt, QuadFelt>>(&mut self, _: &'static str, _: Felt, _: M) {
        self.0 += 1;
    }
}
