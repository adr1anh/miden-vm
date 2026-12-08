//! AIR traits for the Miden lifted STARK protocol.
//!
//! This module provides:
//! - [`LiftedAir`]: trace layout and [`AirSpec`] metadata
//! - [`AirKernel`]: preparation and row evaluation
//! - [`ProverAir`]: concrete auxiliary witness construction
//! - [`MultiAir`]: trusted statement definition for a multi-AIR proof
//! - [`Statement`]: validated per-proof caller inputs over a `MultiAir`
//! - [`ProverStatement`]: validated proving input — a `Statement` plus per-AIR main witness traces
//! - [`debug`]: panic-based AIR structural checks for tests / setup

mod analysis;
mod capture;
mod contracts;
pub mod debug;
mod descriptor;
mod encoding;
mod frame;
mod identity;
#[path = "symbolic/mod.rs"]
pub mod native;
mod session;
mod sink;
mod spec;
mod statement;
mod util;

pub use analysis::{AirAnalysis, AnalysisError, ConstraintLayout};
pub use capture::{Assertion, SymbolicSink};
pub use contracts::{
    AirKernel, AuxTrace, AuxTraceInputs, ConstraintCounts, ConstraintDegrees, LiftedAir, MultiAir,
    ProverAir, ReductionError,
};
pub use descriptor::{AirDescriptor, Capture, DescriptorError, DescriptorParts, capture_from_spec};
pub use encoding::StatementEncoding;
pub use frame::{AirFrame, Frame, Inputs, Rows, Selectors, UniformInputs};
pub(crate) use session::EvaluationSession;
pub use sink::{AssertionSink, Filtered};
pub use spec::{AirSpec, PreprocessedSpec, SpecError};
pub use statement::{InstanceError, ProverStatement, Statement};
pub use util::{log2_ceil_u8, log2_strict_u8};
