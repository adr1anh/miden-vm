//! Embed checked native source metadata without retaining or recapturing its source.
//!
//! The descriptor and the evaluator graph must come from the same canonical authored capture.
//! Arithmetic optimization may change expression structure. Copy the fingerprint and quotient
//! degree bounds from the authored capture. Setup owns the fixed matrices, so only their declared
//! dimensions appear here.

use std::fmt::Write as _;

use super::RustAir;

/// Emit owned descriptor constructors for validated canonical source captures.
///
/// The output needs `alloc` and the same core/crypto/STARK dependencies as a native evaluator.
/// Construct each result once in the owning kernel; no relation evaluator, witness algorithm or
/// fixed-table factory is called. The existing checked constructors validate embedded metadata
/// before it becomes a descriptor. Pairing the output with its evaluator is a trusted codegen
/// responsibility, not something the fingerprint can authenticate at runtime.
pub(super) fn emit_module(descriptors: &[RustAir<'_>]) -> String {
    let mut out = String::new();
    out.push_str(
        r"
extern crate alloc;

use miden_core::Felt;
use miden_stark::air::{
    AirAnalysis, AirDescriptor, AirSpec, ConstraintDegrees, ConstraintLayout,
    DescriptorParts,
};
",
    );
    for item in descriptors {
        let descriptor = item.capture.descriptor();
        let spec = descriptor.spec();
        let analysis = descriptor.analysis();
        let degrees = analysis.raw_degrees();
        let preprocessed = match spec.preprocessed {
            Some(fixed) => format!(
                "Some(miden_stark::air::PreprocessedSpec {{ width: {}, log_height: {} }})",
                fixed.width, fixed.log_height,
            ),
            None => "None".to_string(),
        };
        let columns = spec
            .periodic_columns
            .iter()
            .map(|column| {
                let values = column
                    .iter()
                    .map(|value| {
                        format!(
                            "<Felt as miden_crypto::field::PrimeCharacteristicRing>::from_u64({})",
                            value.as_canonical_u64(),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("alloc::vec![{values}]")
            })
            .collect::<Vec<_>>()
            .join(", ");
        let width = spec.main_width;
        let aux = spec.aux_width;
        let base = degrees.base;
        let ext = degrees.ext;
        writeln!(
            out,
            r#"
/// Checked source descriptor for `{}`.
pub fn descriptor_{}() -> AirDescriptor<Felt> {{
    let spec = AirSpec {{
        main_width: {width}, aux_width: {aux}, num_public_values: {},
        num_challenges: {}, num_exports: {}, preprocessed: {preprocessed},
        periodic_columns: alloc::borrow::Cow::Owned(alloc::vec![{columns}]),
    }};
    let layout = ConstraintLayout::new(alloc::vec!{:?}, alloc::vec!{:?})
        .expect("validated generated assertion layout");
    let analysis = AirAnalysis::new(
        layout,
        ConstraintDegrees {{ base: {base}, ext: {ext} }},
        alloc::borrow::Cow::Borrowed(&{:?}),
    );
    AirDescriptor::from_trusted_parts(DescriptorParts {{
        spec, analysis, fingerprint: {:?},
    }}).expect("validated generated source descriptor")
}}"#,
            item.air_label,
            item.name,
            spec.num_public_values,
            spec.num_challenges,
            spec.num_exports,
            analysis.layout().base_indices(),
            analysis.layout().ext_indices(),
            analysis.quotient_degree_bounds(),
            descriptor.fingerprint(),
        )
        .unwrap();
    }
    out
}
