use std::{env, fs, path::PathBuf};

use miden_air_definitions::{
    compiler::vm::{CapturedAir, CompiledRelation, LayoutKind},
    vm::AIRS,
};
use miden_constraint_compiler::backend::{RustAir, RustModules, emit_rust};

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
    let captured: Vec<_> =
        AIRS.iter().map(|air| CapturedAir::new(air).expect("capture VM AIR")).collect();
    emit_registry(&AIRS, &captured, |air| air.file_token(), write);
    let airs: Vec<_> = captured.iter().collect();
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
fn emit_registry<A: std::fmt::Debug>(
    airs: &[A],
    captured: &[CapturedAir],
    file_token: impl Fn(&A) -> &'static str,
    write: impl Fn(&str, String),
) {
    use std::fmt::Write;

    assert_eq!(airs.len(), captured.len());
    let kernels: Vec<_> = airs
        .iter()
        .zip(captured)
        .map(|(air, c)| {
            let name = file_token(air);
            RustAir {
                name,
                air_label: name,
                capture: c.capture(),
            }
        })
        .collect();
    let RustModules { evaluators, descriptors: mut data } = emit_rust("", &kernels);
    write("evaluators.rs", evaluators);
    data.push_str(
        "use crate::kernel::Metadata; use super::Source;
        pub(super) fn get(air: Source) -> &'static Metadata { match air {",
    );
    for (air, item) in airs.iter().zip(&kernels) {
        let spec = item.capture.descriptor().spec();
        let widths = (spec.preprocessed_width(), spec.main_width, spec.aux_width);
        let degrees = item.capture.descriptor().analysis().raw_degrees();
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
    write("descriptors.rs", data);
}
