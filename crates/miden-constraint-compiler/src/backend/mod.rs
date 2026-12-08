//! Code-generation backends over the constraint IR.
//!
//! Only backends free of target-crate dependencies live here; a target with its
//! own machinery (the ACE circuit in `miden-ace`) owns its backend as an
//! IR consumer.

mod rust_descriptor;
mod rust_eval;

use crate::ir::capture::CheckedAir;

/// One name and one checked relation supply both halves of a generated Rust kernel.
pub struct RustAir<'a> {
    pub name: &'a str,
    pub air_label: &'a str,
    pub capture: &'a CheckedAir,
}

pub struct RustModules {
    pub evaluators: String,
    pub descriptors: String,
}

/// Emit both modules in the same AIR order. The evaluator may specialize arithmetic,
/// while the descriptor retains the authored structure and degree bounds.
pub fn emit_rust(header: &str, airs: &[RustAir<'_>]) -> RustModules {
    let evals = airs
        .iter()
        .map(|air| rust_eval::AirEvaluator {
            name: air.name,
            air_label: air.air_label,
            graph: air.capture.graph(),
            constraints: air.capture.constraints(),
        })
        .collect::<Vec<_>>();
    RustModules {
        evaluators: rust_eval::emit_optimized_module(header, &evals),
        descriptors: rust_descriptor::emit_module(airs),
    }
}
