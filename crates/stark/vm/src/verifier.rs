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
    proof::StarkProofData,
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
pub fn preflight(proof: &VmProof) -> Result<(), VerificationError> {
    let size = proof.proof.bytes().len();
    if size > MAX_STARK_PROOF_BYTES {
        return Err(VerificationError::ProofTooLarge { size, max: MAX_STARK_PROOF_BYTES });
    }
    if proof.zk && proof.proof.hash_fn() != HashFunction::Eidos {
        return Err(VerificationError::UnsupportedZkHash(proof.proof.hash_fn()));
    }
    if proof.zk && proof.precompile_root != TRUE_DIGEST {
        return Err(VerificationError::ZkPrecompileObligation);
    }
    Ok(())
}

/// Verifies the VM STARK against `claim` and returns authenticated security parameters.
///
/// The proof binds the execution to `proof.precompile_root`, which commits to the deferred
/// computations requested during that execution. Those computations require separate verification.
/// Application verification coordinates those deferred checks and applies acceptance policy.
pub fn verify(
    claim: &ExecutionClaim,
    proof: &VmProof,
) -> Result<ProofSecurityParameters, VerificationError> {
    preflight(proof)?;
    let pub_inputs = PublicInputs::new(
        claim.to_program_info(),
        *claim.stack_inputs(),
        *claim.stack_outputs(),
        proof.precompile_root,
    );
    let pcs_params = config::pcs_params();
    let hash = proof.proof.hash_fn();
    let (log_max_capacity, alignment) = match hash {
        HashFunction::Blake3_256 => verify_stark_proof(
            &blake3_256_config(pcs_params, config::RELATION_DIGEST),
            &pub_inputs,
            proof,
            config::BLAKE3_PREPROCESSED_COMMITMENT.into(),
        ),
        HashFunction::Keccak => verify_stark_proof(
            &keccak_config(pcs_params, config::RELATION_DIGEST),
            &pub_inputs,
            proof,
            config::KECCAK_PREPROCESSED_COMMITMENT.into(),
        ),
        // Verification reads commitment salts from the proof. It never draws from this seed.
        HashFunction::Eidos if proof.zk => verify_stark_proof(
            &eidos_zk_config([0; 32]),
            &pub_inputs,
            proof,
            config::EIDOS_PREPROCESSED_COMMITMENT.into(),
        ),
        HashFunction::Eidos => verify_stark_proof(
            &eidos_config(pcs_params, config::RELATION_DIGEST),
            &pub_inputs,
            proof,
            config::EIDOS_PREPROCESSED_COMMITMENT.into(),
        ),
    }?;
    let num_kernel_procedures = claim.kernel().proc_hashes().len() as u32;
    if proof.zk {
        security::zk_proof_security_parameters(
            &pcs_params,
            u32::from(log_max_capacity),
            num_kernel_procedures,
            alignment,
        )
        .ok_or(VerificationError::InvalidZkSecurityParameters)
    } else {
        Ok(security::proof_security_parameters(
            &pcs_params,
            u32::from(log_max_capacity),
            num_kernel_procedures,
            alignment,
            hash,
        ))
    }
}

/// Verifies a multi-AIR STARK proof for the Miden VM statement, returning its maximum log
/// coefficient capacity and the LMCS's column alignment for grading.
///
/// Pre-seeds the challenger with protocol parameters, AIR public values, and statement
/// `aux_inputs` (program hash, final deferred root, and kernel-procedure digests). Then
/// delegates to the lifted multi-AIR verifier.
fn verify_stark_proof<SC>(
    config: &SC,
    pub_inputs: &PublicInputs,
    vm: &VmProof,
    preprocessed_commitment: PreprocessedCommitment<SC>,
) -> Result<(u8, usize), VerificationError>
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
    let (public_values, aux_inputs) = pub_inputs.to_air_inputs();
    let statement = Statement::<Felt, QuadFelt, _>::new(
        MidenMultiAir::new(),
        vec![(0, public_values)],
        aux_inputs,
    )
    .map_err(|error| VerificationError::Verifier(VerifierError::from(error)))?;

    let verifier =
        VerifierInstance::new(config, &statement, Some(preprocessed_commitment))?.with_zk(vm.zk);
    let verified = verifier.verify_with_capacity(&proof, challenger)?;
    Ok((verified.log_max_capacity, config.lmcs().alignment()))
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
