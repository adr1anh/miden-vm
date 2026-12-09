//! LogUp declarations, shared scoped callbacks, and witness arithmetic.

pub mod aux_builder;
pub mod builder;
pub mod challenges;
pub mod constraint;
mod contracts;
#[cfg(feature = "std")]
pub mod debug;
pub mod message;
pub mod prover;

pub use aux_builder::{LookupFractions, accumulate, accumulate_slow, build_logup_aux_trace};
pub use builder::{BoundaryBuilder, Deg, LookupBatch, LookupColumn, LookupGroup};
pub use challenges::Challenges;
pub use constraint::{ConstraintLookupBuilder, eval_lookup, eval_lookup_builder};
pub use contracts::{LookupAir, LookupBuilder, LookupFrame, LookupShapeError};
#[cfg(feature = "std")]
pub use debug::{ValidationBuilder, validate_lookup};
pub use message::LookupMessage;
pub use prover::{ProverLookupBuilder, build_lookup_fractions};

#[cfg(test)]
mod tests;
