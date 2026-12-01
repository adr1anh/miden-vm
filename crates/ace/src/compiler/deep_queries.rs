//! Authenticated DEEP query rows, specialized by each relation's generated parameters.

use std::{format, string::String};

/// Renders authenticated row ingestion and Horner reduction in commitment-group order.
///
/// `parameters_module` supplies each group's positive count of eight-felt blocks and LMCS
/// initializer, plus the preprocessed tree depth and index mask. The relation's generator must
/// derive these constants from its compiled geometry and trusted setup. The generic verifier
/// initializes the query records and DEEP scratch before calling the generated hook.
/// `setup_index_stride` maps a natural-order logical setup row into the committed tree.
pub fn render_masm_deep_queries(
    generated_by: &str,
    parameters_module: &str,
    setup_index_stride: u32,
) -> String {
    assert!(setup_index_stride.is_power_of_two());
    let projection = if setup_index_stride == 1 {
        String::new()
    } else {
        format!(" mul.{setup_index_stride}")
    };
    let mut row_readers = String::new();
    for group in ["preprocessed", "main", "aux", "quotient"] {
        row_readers.push_str(
            &include_str!("templates/deep_query_row.masm")
                .replace("{{group}}", group)
                .replace("{{GROUP}}", &group.to_ascii_uppercase()),
        );
        row_readers.push('\n');
    }

    include_str!("templates/deep_queries.masm")
        .replace("{{generated_by}}", generated_by)
        .replace("{{parameters_module}}", parameters_module)
        .replace("{{setup_index_projection}}", &projection)
        .replace("{{row_readers}}", row_readers.trim_end())
}
