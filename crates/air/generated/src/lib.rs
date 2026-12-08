#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use miden_core::{Felt, field::QuadFelt};
use miden_stark::{
    SetupIdentity, StarkConfig,
    config::{Blake3Config, EidosConfig, KeccakConfig},
    lmcs::Lmcs,
};

mod kernel;
pub mod precompiles;
pub mod vm;

type Commitment<C> = <<C as StarkConfig<Felt, QuadFelt>>::Lmcs as Lmcs>::Commitment;

/// Accepted fixed setup for one relation. The three commitment schemes share the
/// same AIR order and PCS blowup. Each root has its own pinned row alignment.
pub struct SetupPins {
    fingerprints: &'static [[u8; 32]],
    log_blowup: u8,
    blake3: [u8; 32],
    eidos: [u64; 4],
    keccak: [u64; 4],
}

impl SetupPins {
    /// Blake3 commits unpadded rows.
    pub fn blake3(&self) -> SetupIdentity<Commitment<Blake3Config>> {
        SetupIdentity::from_pin(self.blake3.into(), self.fingerprints, self.log_blowup, 1)
    }

    /// Eidos commits rows aligned to eight field elements.
    pub fn eidos(&self) -> SetupIdentity<Commitment<EidosConfig>> {
        SetupIdentity::from_pin(self.eidos.into(), self.fingerprints, self.log_blowup, 8)
    }

    /// Keccak commits rows aligned to seventeen field elements.
    pub fn keccak(&self) -> SetupIdentity<Commitment<KeccakConfig>> {
        SetupIdentity::from_pin(self.keccak.into(), self.fingerprints, self.log_blowup, 17)
    }
}
