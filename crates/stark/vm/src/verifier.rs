//! Native verification of a VM STARK against an explicit execution claim.
use alloc::vec;

use miden_air::vm::{MidenMultiAir, config};
use miden_air_definitions::vm::PublicInputs;
use miden_core::{
    Felt,
    deferred::TRUE_DIGEST,
    field::QuadFelt,
    program::ExecutionClaim,
    proof::{HashFunction, MAX_STARK_PROOF_BYTES, VmProof},
};
use miden_serde_utils::deserialize_schema_exact;
use miden_stark::{
    PreprocessedValidationError, StarkConfig, VerifierInstance,
    air::Statement,
    config::{blake3_256_config, keccak_config, observe_protocol_params},
    lmcs::Lmcs,
    proof::{ProofShape, StarkProofData},
    security::ProofSecurityParameters,
    verifier::VerifierError,
};
use serde::de::DeserializeOwned;
use serde_wincode::{SerdeCompat, wincode};

use crate::{
    security,
    setup::config::{eidos_config, eidos_zk_config},
};

type PreprocessedCommitment<SC> = <<SC as StarkConfig<Felt, QuadFelt>>::Lmcs as Lmcs>::Commitment;

/// Checks the VM payload size and supported proving mode before cryptographic work.
pub fn preflight(vm: &VmProof) -> Result<(), VerificationError> {
    let size = vm.proof.bytes().len();
    if size > MAX_STARK_PROOF_BYTES {
        return Err(VerificationError::ProofTooLarge { size, max: MAX_STARK_PROOF_BYTES });
    }
    if vm.proof.is_zk() && vm.proof.hash_fn() != HashFunction::Eidos {
        return Err(VerificationError::UnsupportedZkHash(vm.proof.hash_fn()));
    }
    if vm.proof.is_zk() && vm.precompile_root != TRUE_DIGEST {
        return Err(VerificationError::ZkPrecompileObligation);
    }
    Ok(())
}

/// Verifies the VM STARK against `claim` and returns authenticated security parameters.
///
/// The proof binds the execution to `vm.precompile_root`, which commits to the deferred
/// computations requested during that execution. Those computations require separate verification.
/// Application verification coordinates those deferred checks and applies acceptance policy.
pub fn verify(
    claim: &ExecutionClaim,
    vm: &VmProof,
) -> Result<ProofSecurityParameters, VerificationError> {
    preflight(vm)?;
    let pcs_params = config::pcs_params();
    match vm.proof.hash_fn() {
        HashFunction::Blake3_256 => verify_stark_proof(
            &blake3_256_config(pcs_params, config::RELATION_DIGEST),
            claim,
            vm,
            config::BLAKE3_PREPROCESSED_COMMITMENT.into(),
        ),
        HashFunction::Keccak => verify_stark_proof(
            &keccak_config(pcs_params, config::RELATION_DIGEST),
            claim,
            vm,
            config::KECCAK_PREPROCESSED_COMMITMENT.into(),
        ),
        // Verification reads commitment salts from the proof. It never draws from this seed.
        HashFunction::Eidos if vm.proof.is_zk() => verify_stark_proof(
            &eidos_zk_config([0; 32]),
            claim,
            vm,
            config::EIDOS_PREPROCESSED_COMMITMENT.into(),
        ),
        HashFunction::Eidos => verify_stark_proof(
            &eidos_config(pcs_params, config::RELATION_DIGEST),
            claim,
            vm,
            config::EIDOS_PREPROCESSED_COMMITMENT.into(),
        ),
    }
}

fn verify_stark_proof<SC>(
    config: &SC,
    claim: &ExecutionClaim,
    vm: &VmProof,
    preprocessed_commitment: PreprocessedCommitment<SC>,
) -> Result<ProofSecurityParameters, VerificationError>
where
    SC: StarkConfig<Felt, QuadFelt>,
    PreprocessedCommitment<SC>: DeserializeOwned,
{
    let proof_encoding_config = wincode::config::Configuration::default()
        .with_preallocation_size_limit::<MAX_STARK_PROOF_BYTES>();
    let proof = deserialize_schema_exact::<SerdeCompat<StarkProofData<Felt, QuadFelt, SC>>, _>(
        vm.proof.bytes(),
        proof_encoding_config,
    )?;

    let mut challenger = config.challenger();
    observe_protocol_params(config.pcs(), &mut challenger);

    // `air_inputs` are the public values read by the AIRs (stack i/o); `aux_inputs` are the
    // statement inputs read during observation/boundary correction. The lifted verifier absorbs
    // both into Fiat-Shamir internally, and derives the multi-AIR ordering deterministically
    // from the proof's per-AIR trace heights.
    let pub_inputs = PublicInputs::new(
        claim.to_program_info(),
        *claim.stack_inputs(),
        *claim.stack_outputs(),
        vm.precompile_root,
    );
    let (public_values, aux_inputs) = pub_inputs.to_air_inputs();
    let statement = Statement::<Felt, QuadFelt, _>::new(
        MidenMultiAir::new(),
        vec![(0, public_values)],
        aux_inputs,
    )
    .map_err(|error| VerificationError::Verifier(VerifierError::from(error)))?;

    let zk = vm.proof.is_zk();
    VerifierInstance::new(config, &statement, Some(preprocessed_commitment))?
        .with_zk(zk)
        .verify(&proof, challenger)?;

    let log_capacity = proof
        .shape(statement.airs().len(), zk)
        .and_then(ProofShape::log_max_capacity)
        .map_err(VerifierError::from)?;
    let kernel_procedures = claim.kernel().proc_hashes().len() as u32;
    let alignment = config.lmcs().alignment();
    if zk {
        security::zk_proof_security_parameters(
            config.pcs(),
            log_capacity.into(),
            kernel_procedures,
            alignment,
        )
        .ok_or(VerificationError::InvalidZkSecurityParameters)
    } else {
        Ok(security::proof_security_parameters(
            config.pcs(),
            log_capacity.into(),
            kernel_procedures,
            alignment,
            vm.proof.hash_fn(),
        ))
    }
}

/// Errors that can occur during low-level STARK proof verification.
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error("the native blinded VM profile requires Eidos, got {0:?}")]
    UnsupportedZkHash(HashFunction),
    #[error("the native blinded VM profile requires a settled precompile root")]
    ZkPrecompileObligation,
    #[error(
        "blinded VM DEEP batching term count exceeds the security estimator's supported bounds"
    )]
    InvalidZkSecurityParameters,
    #[error("failed to deserialize proof: {0}")]
    Deserialization(#[from] wincode::error::ReadError),
    #[error("STARK proof is too large: {size} bytes exceeds the {max} byte limit")]
    ProofTooLarge { size: usize, max: usize },
    #[error(transparent)]
    Verifier(#[from] VerifierError),
    #[error(transparent)]
    Preprocessed(#[from] PreprocessedValidationError),
}
