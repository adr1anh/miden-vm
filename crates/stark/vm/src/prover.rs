use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use ::serde::Serialize;
use miden_air::vm::{MidenMultiAir, config};
use miden_air_definitions::vm::VmTrace;
use miden_core::{
    Felt,
    deferred::TRUE_DIGEST,
    field::QuadFelt,
    proof::{HashFunction, StarkProof, VmProof},
};
use miden_stark::{
    Preprocessed, ProverInstance, StarkConfig,
    air::{ProverStatement, Statement},
    config::{blake3_256_config, keccak_config, observe_protocol_params},
    lmcs::Lmcs,
    proof::StarkProofData,
};
use rand::CryptoRng;
use serde_wincode::{SerdeCompat, wincode};
use tracing::instrument;

use crate::setup::config::{ZK_BLINDING_PARAMS, eidos_config, eidos_zk_config};
#[cfg(feature = "std")]
use crate::setup::preprocessed::cached_preprocessed_setup;

/// Failure while producing a VM STARK proof.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ProvingError(pub(crate) String);

/// Proves a completed VM trace using the selected commitment hash.
///
/// `hash_lde_blocks` hashes completed blocks during the final trace LDE when supported by the
/// commitment scheme. It changes scheduling while preserving commitments and proof bytes.
#[tracing::instrument(target = "miden::vm::prove", level = "trace", name = "prove_vm", skip_all)]
pub fn prove(
    trace: VmTrace,
    hash_fn: HashFunction,
    hash_lde_blocks: bool,
) -> Result<VmProof, ProvingError> {
    let trace_len_summary = trace.trace_len_summary();
    let params = config::pcs_params();
    tracing::event!(
        target: "miden::vm::prove",
        tracing::Level::TRACE,
        "Generated execution traces: core={}, chiplets={}, eidos_compression={}, and8={}, padded={}, \
             estimated_prover_memory_bytes={:?}",
        trace_len_summary.core_rows(),
        trace_len_summary.chiplets_rows(),
        trace_len_summary.eidos_compression_rows(),
        trace_len_summary.byte_pair_lookup_rows(),
        trace_len_summary.padded_trace_len(),
        crate::memory::prover_peak_bytes(&trace_len_summary.padded_heights(), &params)
    );

    let precompile_root = trace.precompile_root();
    let inputs = vm_prover_statement(trace)?;
    let proof_bytes = match hash_fn {
        HashFunction::Blake3_256 => {
            let mut config = blake3_256_config(params, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(&config, inputs)
        },
        HashFunction::Keccak => {
            let mut config = keccak_config(params, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(&config, inputs)
        },
        HashFunction::Eidos => {
            let mut config = eidos_config(params, config::RELATION_DIGEST);
            config.hash_lde_blocks = hash_lde_blocks;
            prove_stark(&config, inputs)
        },
    }?;

    let proof = StarkProof::new(proof_bytes, hash_fn);
    Ok(VmProof { zk: false, proof, precompile_root })
}

/// Proves a VM trace with the native Eidos blinding profile and fresh private randomness.
#[instrument(target = "miden::vm::prove", level = "trace", name = "prove_vm_zk", skip_all)]
pub fn prove_zk(trace: VmTrace, rng: &mut impl CryptoRng) -> Result<VmProof, ProvingError> {
    let precompile_root = trace.precompile_root();
    if precompile_root != TRUE_DIGEST {
        return Err(ProvingError(
            "the blinded VM profile requires an empty precompile obligation".into(),
        ));
    }
    let inputs = vm_prover_statement(trace)?;
    let mut salt_seed = [0; 32];
    rng.fill_bytes(&mut salt_seed);
    let config = eidos_zk_config(salt_seed);
    // The public And8 setup is independent of private proof randomness.
    #[cfg(feature = "std")]
    let setup = {
        let public_config = eidos_config(config::pcs_params(), config::RELATION_DIGEST);
        cached_preprocessed_setup(inputs.statement(), &public_config).map(|setup| setup.rebind())
    };
    #[cfg(not(feature = "std"))]
    let setup = Preprocessed::build(inputs.statement(), &config);
    let mut challenger = config.challenger();
    observe_protocol_params(config.pcs(), &mut challenger);
    let (output, _) =
        ProverInstance::new_blinded(&config, inputs, setup.as_ref(), ZK_BLINDING_PARAMS)
            .map_err(|error| ProvingError(error.to_string()))?
            .prove(challenger, rng)
            .map_err(|error| ProvingError(error.to_string()))?;
    let bytes = encode_vm_proof(&output.proof)?;
    Ok(VmProof {
        zk: true,
        proof: StarkProof::new(bytes, HashFunction::Eidos),
        precompile_root,
    })
}

// STARK PROOF GENERATION
// ================================================================================================

/// Generates a multi-AIR STARK proof for the Miden trace set and public values.
///
/// Pre-seeds the challenger with the protocol parameters, the AIR public values, and the
/// statement `aux_inputs` (program hash, final deferred root, and the concatenated kernel-procedure
/// digests). Then delegates to the lifted multi-AIR prover.
#[instrument(target = "miden::vm::prove", level = "trace", name = "prove_stark", skip_all)]
fn prove_stark<SC>(
    config: &SC,
    inputs: ProverStatement<Felt, QuadFelt, MidenMultiAir>,
) -> Result<Vec<u8>, ProvingError>
where
    SC: StarkConfig<Felt, QuadFelt> + 'static,
    <SC::Lmcs as Lmcs>::Commitment: Serialize,
    Preprocessed<Felt, SC::Lmcs>: Send + Sync,
{
    let mut challenger = config.challenger();
    observe_protocol_params(config.pcs(), &mut challenger);

    #[cfg(feature = "std")]
    let preprocessed_arc = cached_preprocessed_setup(inputs.statement(), config);
    #[cfg(feature = "std")]
    let preprocessed = preprocessed_arc.as_deref();
    #[cfg(not(feature = "std"))]
    let preprocessed_owned = Preprocessed::build(inputs.statement(), config);
    #[cfg(not(feature = "std"))]
    let preprocessed = preprocessed_owned.as_ref();

    let (output, _) = ProverInstance::new(config, inputs, preprocessed)
        .map_err(|e| ProvingError(e.to_string()))?
        .prove(challenger)
        .map_err(|e| ProvingError(e.to_string()))?;

    encode_vm_proof(&output.proof)
}

fn vm_prover_statement(
    trace: VmTrace,
) -> Result<ProverStatement<Felt, QuadFelt, MidenMultiAir>, ProvingError> {
    let (public_values, aux_inputs) = trace.public_inputs().to_air_inputs();
    let (core, chiplets, eidos, and8) = trace.into_air_matrices();
    // The Core AIR reads the public stack I/O. The statement auxiliary inputs bind the
    // program hash, deferred root, and kernel-procedure digests.
    let statement = Statement::new(MidenMultiAir::new(), vec![(0, public_values)], aux_inputs)
        .map_err(|error| ProvingError(error.to_string()))?;
    ProverStatement::new(statement, vec![core, chiplets, eidos, and8])
        .map_err(|error| ProvingError(error.to_string()))
}

fn encode_vm_proof<SC>(proof: &StarkProofData<Felt, QuadFelt, SC>) -> Result<Vec<u8>, ProvingError>
where
    SC: StarkConfig<Felt, QuadFelt>,
    <SC::Lmcs as Lmcs>::Commitment: Serialize,
{
    <SerdeCompat<StarkProofData<Felt, QuadFelt, SC>> as wincode::config::Serialize<_>>::serialize(
        proof,
        wincode::config::Configuration::default(),
    )
    .map_err(|error| ProvingError(error.to_string()))
}
