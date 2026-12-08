//! Concrete VM configuration and setup policy.

#[cfg(all(feature = "std", feature = "prover"))]
pub(crate) mod preprocessed;

pub mod ace;

pub mod config {
    use miden_core::program::domain::STARK_TRANSCRIPT;
    pub use miden_stark::{
        config::{EidosConfig, RelationDigest},
        grinding::GrindingSchedule,
        pcs::PcsParams,
    };

    /// Creates the Eidos configuration bound to the VM transcript domain.
    pub fn eidos_config(
        params: PcsParams,
        grinding: GrindingSchedule,
        relation_digest: RelationDigest,
    ) -> EidosConfig {
        miden_stark::config::eidos_config(params, grinding, relation_digest, STARK_TRANSCRIPT)
    }

    #[cfg(test)]
    mod tests {
        use alloc::vec;

        use miden_air::{
            precompiles::protocol,
            vm::{MidenMultiAir, config},
        };
        use miden_air_definitions::vm::NUM_PUBLIC_VALUES;
        use miden_core::{Felt, field::QuadFelt};
        use miden_stark::{
            Preprocessed, PreprocessedValidationError, VerifierInstance,
            air::Statement,
            config::{blake3_256_config, keccak_config},
        };

        use super::eidos_config;

        fn statement() -> Statement<Felt, QuadFelt, MidenMultiAir> {
            Statement::new(
                MidenMultiAir::new(),
                vec![(0, vec![Felt::ZERO; NUM_PUBLIC_VALUES])],
                vec![],
            )
            .expect("canonical VM statement")
        }

        #[test]
        fn production_setups_match_the_accepted_pins() {
            let statement = statement();
            let params = config::pcs_params();
            let grinding = config::grinding();
            let blake3 = blake3_256_config(params, grinding, config::RELATION_DIGEST);
            let eidos = eidos_config(params, grinding, config::RELATION_DIGEST);
            let keccak = keccak_config(params, grinding, config::RELATION_DIGEST);
            assert_eq!(
                Preprocessed::build(&statement, &blake3).unwrap().identity(),
                &config::SETUP.blake3()
            );
            assert_eq!(
                Preprocessed::build(&statement, &eidos).unwrap().identity(),
                &config::SETUP.eidos()
            );
            assert_eq!(
                Preprocessed::build(&statement, &keccak).unwrap().identity(),
                &config::SETUP.keccak()
            );
        }

        #[test]
        fn shared_table_root_does_not_make_the_precompile_setup_a_vm_setup() {
            let config =
                eidos_config(config::pcs_params(), config::grinding(), config::RELATION_DIGEST);
            let pvm = protocol::SETUP.eidos();
            // Both relations currently commit to the same byte-pair lookup table.
            assert_eq!(pvm.commitment(), config::SETUP.eidos().commitment());
            assert!(matches!(
                VerifierInstance::new(&config, &statement(), Some(pvm)),
                Err(PreprocessedValidationError::FingerprintCountMismatch { .. })
            ));
        }
    }
}
