//! Symbolic capture, circuit construction, and compiled security shapes for authored AIRs.
//!
//! Generic compiler representations are provided by [`miden_ace::compiler`].

use miden_ace::compiler::RelationGeometry;
use miden_stark::security::{AirShape, LookupShape, NUM_OOD_POINTS};

pub mod precompiles;
pub mod vm;

/// Project the geometry used for the evaluators and ACE into the security estimator.
fn air_shape(geometry: &RelationGeometry, lookup: LookupShape) -> AirShape {
    AirShape {
        num_composed_constraints: (geometry.num_constraints + geometry.airs.len() - 1) as u32,
        max_constraint_degree: geometry.max_constraint_degree as u32,
        num_quotient_chunks: geometry.num_quotient_chunks as u32,
        num_deep_terms: geometry.committed_width() as u32 + NUM_OOD_POINTS,
        lookup: Some(lookup),
    }
}
