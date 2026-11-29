//! Native verification of a VM STARK against an explicit execution claim.
use alloc::vec;

use miden_air::vm::{MIDEN_AIR_COUNT, MidenMultiAir, config};
use miden_air_definitions::vm::PublicInputs;
use miden_core::{
    Felt,
    deferred::{DeferredRoot, TRUE_DIGEST},
    field::QuadFelt,
    program::ExecutionClaim,
    proof::{HashFunction, MAX_STARK_PROOF_BYTES, VmProof},
};
use miden_serde_utils::deserialize_schema_exact;
use miden_stark::{
    BlindingParams, PreprocessedValidationError, StarkConfig, VerifierInstance,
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
    setup::config::{
        EIDOS_ZK_PREPROCESSED_COMMITMENT, ZK_BLINDING_PARAMS, eidos_config, eidos_zk_config,
    },
};

type PreprocessedCommitment<SC> = <<SC as StarkConfig<Felt, QuadFelt>>::Lmcs as Lmcs>::Commitment;

/// Rejects oversized VM STARK payloads before any cryptographic work.
pub fn preflight(proof: &VmProof) -> Result<(), VerificationError> {
    let size = proof.proof.bytes().len();
    if size > MAX_STARK_PROOF_BYTES {
        return Err(VerificationError::ProofTooLarge { size, max: MAX_STARK_PROOF_BYTES });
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
    let pub_inputs = public_inputs(claim, proof.precompile_root);
    let stark = &proof.proof;
    let proof_bytes = stark.bytes();
    let pcs_params = config::pcs_params();
    let num_kernel_procedures = claim.kernel().proc_hashes().len() as u32;
    match stark.hash_fn() {
        HashFunction::Blake3_256 => {
            let config = blake3_256_config(pcs_params, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                &pub_inputs,
                proof_bytes,
                config::BLAKE3_PREPROCESSED_COMMITMENT.into(),
                None,
            )
        },
        HashFunction::Eidos => {
            let config = eidos_config(pcs_params, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                &pub_inputs,
                proof_bytes,
                config::EIDOS_PREPROCESSED_COMMITMENT.into(),
                None,
            )
        },
        HashFunction::Keccak => {
            let config = keccak_config(pcs_params, config::RELATION_DIGEST);
            verify_stark_proof(
                &config,
                &pub_inputs,
                proof_bytes,
                config::KECCAK_PREPROCESSED_COMMITMENT.into(),
                None,
            )
        },
    }
    .map(|(log_heights, alignment)| {
        let log_max_height =
            u32::from(*log_heights.iter().max().expect("Miden has at least one AIR"));
        security::proof_security_parameters(
            &pcs_params,
            log_max_height,
            num_kernel_procedures,
            alignment,
            stark.hash_fn(),
        )
    })
}

/// Verifies a blinded Eidos VM STARK against `claim` and the settled precompile root.
///
/// The verifier selects the fixed blinding parameters, PCS configuration and public setup root.
/// The returned security parameters use the original AIR heights authenticated by this profile.
pub fn verify_zk(
    claim: &ExecutionClaim,
    proof_bytes: &[u8],
) -> Result<ProofSecurityParameters, VerificationError> {
    // The seed supplies salts during commitment construction. Verification reads the proof's salts.
    let config = eidos_zk_config([0; 32]);
    let (log_heights, alignment) = verify_stark_proof(
        &config,
        &public_inputs(claim, TRUE_DIGEST),
        proof_bytes,
        EIDOS_ZK_PREPROCESSED_COMMITMENT.into(),
        Some(ZK_BLINDING_PARAMS),
    )?;
    security::zk_proof_security_parameters(
        config.pcs(),
        &log_heights,
        claim.kernel().proc_hashes().len() as u32,
        alignment,
    )
    .ok_or(VerificationError::InvalidZkSecurityParameters)
}

fn public_inputs(claim: &ExecutionClaim, precompile_root: DeferredRoot) -> PublicInputs {
    PublicInputs::new(
        claim.to_program_info(),
        *claim.stack_inputs(),
        *claim.stack_outputs(),
        precompile_root,
    )
}

/// Verifies a multi-AIR STARK proof for the Miden VM statement, returning the original AIR log
/// heights and the LMCS's column alignment for grading.
///
/// Pre-seeds the challenger with protocol parameters, AIR public values, and statement
/// `aux_inputs` (program hash, final deferred root, and kernel-procedure digests). Then
/// delegates to the lifted multi-AIR verifier.
fn verify_stark_proof<SC>(
    config: &SC,
    pub_inputs: &PublicInputs,
    proof_bytes: &[u8],
    preprocessed_commitment: PreprocessedCommitment<SC>,
    blinding: Option<BlindingParams>,
) -> Result<([u8; MIDEN_AIR_COUNT], usize), VerificationError>
where
    SC: StarkConfig<Felt, QuadFelt>,
    PreprocessedCommitment<SC>: DeserializeOwned,
{
    if proof_bytes.len() > MAX_STARK_PROOF_BYTES {
        return Err(VerificationError::ProofTooLarge {
            size: proof_bytes.len(),
            max: MAX_STARK_PROOF_BYTES,
        });
    }

    let proof_encoding_config = wincode::config::Configuration::default()
        .with_preallocation_size_limit::<MAX_STARK_PROOF_BYTES>();
    let proof = deserialize_schema_exact::<SerdeCompat<StarkProofData<Felt, QuadFelt, SC>>, _>(
        proof_bytes,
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

    let verifier = match blinding {
        Some(params) => VerifierInstance::new_blinded(
            config,
            &statement,
            Some(preprocessed_commitment),
            params,
        )?,
        None => VerifierInstance::new(config, &statement, Some(preprocessed_commitment))?,
    };
    verifier.verify(&proof, challenger)?;

    let log_heights = proof
        .log_trace_heights()
        .try_into()
        .expect("verification checked the Miden AIR count");
    Ok((log_heights, config.lmcs().alignment()))
}

/// Errors that can occur during low-level STARK proof verification.
#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error("blinded VM geometry exceeds the security estimator's supported bounds")]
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
