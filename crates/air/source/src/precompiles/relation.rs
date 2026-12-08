//! Canonical AIR order and height rules of the precompile relation.

use alloc::vec::Vec;

use miden_stark::air::LiftedAir;

use crate::precompiles::{ChipletAir, NUM_CHIPLETS};

/// Canonical AIR identity and proof instance order.
pub const AIRS: [ChipletAir; NUM_CHIPLETS] = [
    ChipletAir::ChunkNodeSponge,
    ChipletAir::EidosCompression,
    ChipletAir::KeccakRound,
    ChipletAir::BytePairLut,
    ChipletAir::TranscriptEval,
    ChipletAir::UintStoreMul,
    ChipletAir::UintAdd,
    ChipletAir::EcPointStoreGroups,
    ChipletAir::EcGroupAdd,
    ChipletAir::EcMsm,
    ChipletAir::Sha512,
    ChipletAir::Sha256,
];

pub fn protocol() -> RelationProtocol {
    let mut heights = Vec::with_capacity(AIRS.len());
    let mut max_periodic_log = 0;
    for air in AIRS {
        let spec = air.spec();
        let periodic_log = spec.max_periodic_length().max(1).ilog2();
        max_periodic_log = max_periodic_log.max(periodic_log);
        heights.push(match spec.preprocessed {
            Some(table) => HeightRule::Fixed(u32::from(table.log_height)),
            None => HeightRule::Minimum(periodic_log.max(1)),
        });
    }
    RelationProtocol { heights, max_periodic_log }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeightRule {
    Minimum(u32),
    Fixed(u32),
}

#[derive(Clone, Debug)]
pub struct RelationProtocol {
    pub heights: Vec<HeightRule>,
    pub max_periodic_log: u32,
}
