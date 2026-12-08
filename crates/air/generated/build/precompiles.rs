use std::{env, fs, path::PathBuf};

use miden_ace::{RecursiveAceCircuit, compiler::LayoutKind};
use miden_air_definitions::{
    compiler::precompiles::{self as compiler, CapturedPvmRelation},
    precompiles::{ChipletAir, fixed, relation::AIRS},
};

pub fn generate() {
    println!("cargo:rerun-if-changed=build/precompiles.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo provides OUT_DIR"));
    let write = |name: &str, contents: String| {
        let path = out.join(format!("pvm_{name}"));
        fs::write(&path, contents)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));
    };
    let captured = CapturedPvmRelation::new().expect("capture PVM AIRs");
    crate::emit_registry(&AIRS, captured.airs(), ChipletAir::file_token, write);
    let compiled = captured.compile().expect("compile PVM relation");
    let circuit: RecursiveAceCircuit = compiled
        .build_circuit(LayoutKind::Masm)
        .expect("PVM ACE circuit")
        .to_ace()
        .expect("encode PVM ACE")
        .try_into()
        .expect("PVM recursive circuit");
    write(
        "ace_instructions.rs",
        format!(
            "{:?}",
            circuit
                .instructions
                .iter()
                .map(miden_core::Felt::as_canonical_u64)
                .collect::<Vec<_>>()
        ),
    );
    let fixed_boundary_lookup_terms =
        fixed::fixed_uintval_msgs().count() + fixed::fixed_ecgroup_msgs().count();
    write(
        "protocol.rs",
        format!(
            "pub const PROTOCOL: ProtocolMetadata = ProtocolMetadata {{ circuit_shape: {:?}, air_shape: {:?}, raw_widths: &{:?}, num_quotient_chunks: {}, fixed_boundary_lookup_terms: {} }};",
            (circuit.num_inputs, circuit.num_eval_gates, circuit.stream_len),
            compiler::air_shape(&compiled),
            compiled.geometry().raw_widths(),
            compiled.geometry().num_quotient_chunks,
            fixed_boundary_lookup_terms
        ),
    );
}
