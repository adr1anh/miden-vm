use std::{env, fs, path::PathBuf};

use miden_air_definitions::{
    compiler::vm::{CapturedAir, CompiledRelation, LayoutKind},
    vm::AIRS,
};
use miden_constraint_compiler::backend::rust_eval::{AirEvaluator, emit_optimized_module};

#[path = "build/precompiles.rs"]
mod precompiles;

fn main() {
    precompiles::generate();
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo provides OUT_DIR"));
    let write = |name: &str, contents: String| {
        let path = out.join(name);
        fs::write(&path, contents)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));
    };
    let captured: Vec<_> = AIRS
        .iter()
        .copied()
        .map(|air| (air, CapturedAir::new(&air).expect("capture VM AIR")))
        .collect();
    let labels: Vec<_> =
        captured.iter().map(|(air, _)| format!("MidenAir::{}", air.name())).collect();
    let evals: Vec<_> = captured
        .iter()
        .zip(&labels)
        .map(|((air, captured), label)| AirEvaluator {
            name: air.file_token(),
            air_label: label,
            graph: captured.graph(),
            constraints: captured.constraints(),
        })
        .collect();
    write("evaluators.rs", emit_optimized_module("", &evals));
    use miden_constraint_compiler::backend::rust_descriptor::AirDescriptorEmitter;
    let descriptors: Vec<_> = captured
        .iter()
        .map(|(air, c)| AirDescriptorEmitter {
            name: air.file_token(),
            air_label: air.file_token(),
            descriptor: c.descriptor(),
        })
        .collect();
    let data = crate::emit_registry(&AIRS, &descriptors);
    write("descriptors.rs", data);
    let airs: Vec<_> = captured.iter().map(|(_, air)| air).collect();
    let relation = CompiledRelation::from_captured(&airs, miden_crypto::hash::eidos::BLOCK_LEN)
        .expect("compile VM relation");
    write(
        "air_shape.rs",
        format!("{:?}", miden_air_definitions::compiler::vm::air_shape(&relation)),
    );
    write("raw_widths.rs", format!("{:?}", relation.geometry().raw_widths()));
    let circuit: miden_air_definitions::vm::ace::RecursiveAceCircuit = relation
        .build_circuit(LayoutKind::Masm)
        .expect("canonical VM ACE circuit")
        .to_ace()
        .expect("encode VM ACE")
        .try_into()
        .expect("VM recursive circuit");
    write(
        "ace_circuit_shape.rs",
        format!("{:?}", (circuit.num_inputs, circuit.num_eval_gates, circuit.stream_len)),
    );
    write(
        "ace_instructions.rs",
        format!(
            "{:?}",
            circuit
                .instructions
                .iter()
                .map(miden_air_definitions::vm::Felt::as_canonical_u64)
                .collect::<Vec<_>>()
        ),
    );
}

/// Keep the small, allocation-free part of the captured metadata next to the lazy descriptor.
fn emit_registry(
    airs: &[impl std::fmt::Debug],
    descriptors: &[miden_constraint_compiler::backend::rust_descriptor::AirDescriptorEmitter<'_>],
) -> String {
    use std::fmt::Write;

    use miden_constraint_compiler::backend::rust_descriptor::emit_module;

    let mut data = emit_module("", descriptors);
    data.push_str(
        "use crate::kernel::Metadata; use super::Source;
        pub(super) fn get(air: Source) -> &'static Metadata { match air {",
    );
    for (air, item) in airs.iter().zip(descriptors) {
        let spec = item.descriptor.spec();
        let widths = (spec.preprocessed_width(), spec.main_width, spec.aux_width);
        let degrees = item.descriptor.analysis().raw_degrees();
        let token = item.name;
        writeln!(
            data,
            "Source::{air:?} => {{
            static VALUE: Metadata = Metadata {{
                widths: {widths:?}, degrees: {degrees:?},
                descriptor: miden_utils_sync::LazyLock::new(descriptor_{token}),
            }};
            &VALUE
        }},"
        )
        .unwrap();
    }
    data.push_str("}}");
    data
}
