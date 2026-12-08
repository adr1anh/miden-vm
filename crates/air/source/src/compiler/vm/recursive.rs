pub use miden_ace::RecursiveAceCircuit;
use miden_ace::{AceError, compiler::LayoutKind};

use super::multi_air::build_canonical_multi_air_ace_circuit;

/// Builds and encodes the order-invariant recursive-verifier ACE circuit.
///
/// The circuit does not depend on the proof order. Callers that need repeated access should use
/// the build-compiled `miden_vm_stark::setup::ace::shared_recursive_circuit` rather than rebuild it
/// for each proof.
pub fn build_recursive_verifier_ace_circuit() -> Result<RecursiveAceCircuit, AceError> {
    let circuit = build_canonical_multi_air_ace_circuit(LayoutKind::Masm)?;
    let encoded = circuit.to_ace()?;
    encoded.try_into()
}
