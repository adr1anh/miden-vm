//! Concrete VM configuration and setup policy.

#[cfg(all(feature = "std", feature = "prover"))]
pub(crate) mod preprocessed;

pub mod ace;

pub mod config {
    use miden_air::vm::config as air_config;
    use miden_air_definitions::shared::geometry::NUM_OOD_POINTS;
    use miden_core::{
        Felt,
        field::{BasedVectorSpace, QuadFelt},
        program::domain::STARK_TRANSCRIPT,
    };
    use miden_stark::BlindingParams;
    pub use miden_stark::{
        config::{EidosConfig, RelationDigest},
        pcs::PcsParams,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    pub type EidosZkConfig = miden_stark::config::EidosZkConfig<ChaCha20Rng>;

    /// Two private rows per FRI query plus three quadratic-extension OOD rotations.
    pub const ZK_BLINDING_PARAMS: BlindingParams = BlindingParams {
        log_h: (2 * air_config::NUM_QUERIES
            + (NUM_OOD_POINTS as usize + 1) * <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION)
            .next_power_of_two()
            .ilog2() as u8,
    };

    /// Private commitments draw salts from this seed. The fixed public setup uses unsalted hashing.
    pub fn eidos_zk_config(seed: [u8; 32]) -> EidosZkConfig {
        miden_stark::config::eidos_zk_config(
            air_config::pcs_params(),
            air_config::RELATION_DIGEST,
            STARK_TRANSCRIPT,
            ChaCha20Rng::from_seed(seed),
        )
        .with_shared_preprocessed()
    }

    /// Creates the Eidos configuration bound to the VM transcript domain.
    pub fn eidos_config(params: PcsParams, relation_digest: RelationDigest) -> EidosConfig {
        miden_stark::config::eidos_config(params, relation_digest, STARK_TRANSCRIPT)
            .with_shared_preprocessed()
    }

    #[cfg(test)]
    mod tests {
        use alloc::vec;

        use miden_air::vm::{MidenMultiAir, config};
        use miden_air_definitions::vm::NUM_PUBLIC_VALUES;
        use miden_core::{Felt, field::QuadFelt};
        use miden_stark::{
            Preprocessed, StarkConfig,
            air::Statement,
            config::{blake3_256_config, keccak_config},
            lmcs::Lmcs,
        };

        use super::eidos_config;
        const UPDATE_HINT: &str =
            "an intentional relation change must update the production pins and verifier root";
        /// The And8 setup commitment the given configuration builds from the canonical VM setup.
        fn canonical_setup_commitment<SC: StarkConfig<Felt, QuadFelt>>(
            config: &SC,
        ) -> <SC::Lmcs as Lmcs>::Commitment {
            let statement = Statement::<Felt, QuadFelt, MidenMultiAir>::new(
                MidenMultiAir::new(),
                vec![(0, vec![Felt::ZERO; NUM_PUBLIC_VALUES])],
                vec![],
            )
            .expect("canonical VM statement");
            Preprocessed::build(&statement, config).expect("fixed And8 setup").commitment()
        }

        #[test]
        fn zk_mask_budget_covers_vm_openings() {
            assert_eq!(super::ZK_BLINDING_PARAMS.log_h, 6);
        }

        #[test]
        fn eidos_zk_setup_commitment_is_current() {
            let statement = Statement::<Felt, QuadFelt, MidenMultiAir>::new(
                MidenMultiAir::new(),
                vec![(0, vec![Felt::ZERO; NUM_PUBLIC_VALUES])],
                vec![],
            )
            .unwrap();
            let setup = Preprocessed::build(&statement, &super::eidos_zk_config([7; 32])).unwrap();
            assert_eq!(<[u64; 4]>::from(setup.commitment()), config::EIDOS_PREPROCESSED_COMMITMENT);
        }

        /// Each pinned And8 setup commitment must be the one its configuration builds from the
        /// canonical VM setup.
        macro_rules! setup_commitment_matches_canonical_setup {
            ($test:ident, $config:ident, $pinned:ident, $repr:ty) => {
                #[test]
                fn $test() {
                    let config = $config(config::pcs_params(), config::RELATION_DIGEST);
                    assert_eq!(
                        <$repr>::from(canonical_setup_commitment(&config)),
                        config::$pinned,
                        "{} is stale; {UPDATE_HINT}",
                        stringify!($pinned)
                    );
                }
            };
        }

        setup_commitment_matches_canonical_setup!(
            blake3_setup_commitment_is_current,
            blake3_256_config,
            BLAKE3_PREPROCESSED_COMMITMENT,
            [u8; 32]
        );
        setup_commitment_matches_canonical_setup!(
            eidos_setup_commitment_is_current,
            eidos_config,
            EIDOS_PREPROCESSED_COMMITMENT,
            [u64; 4]
        );
        setup_commitment_matches_canonical_setup!(
            keccak_setup_commitment_is_current,
            keccak_config,
            KECCAK_PREPROCESSED_COMMITMENT,
            [u64; 4]
        );
    }
}
