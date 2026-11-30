//! # Lifted PCS
//!
//! A polynomial commitment scheme (PCS) combining DEEP quotient construction with FRI
//! for efficient low-degree testing over two-adic fields.
//!
//! ## Overview
//!
//! This module provides:
//!
//! - **`deep`** (internal): DEEP (Domain Extension for Eliminating Pretenders) quotient
//!   construction for batching polynomial evaluation claims into a single low-degree polynomial.
//!
//! - **`fri`** (internal): FRI (Fast Reed-Solomon IOP) protocol for low-degree testing, with
//!   configurable folding arities and final polynomial degree.
//!
//! - **PCS API (module root)**: complete PCS implementation combining DEEP quotient and FRI via
//!   `prover::open_with_channel` and `verifier::verify_aligned`, plus `PcsParams`.
//!
//! ## Alignment Padding
//!
//! Alignment padding is a transcript formatting convention. For trace commitments, the
//! padded source columns participate in DEEP batching and low-degree testing. The caller can
//! enforce zero padding if its AIR requires it. A blinded batch ends with the quotient chunks and
//! mask in one commitment. The mask encodes one extension field element per row. The verifier
//! authenticates the entire row and uses only its basis coordinates in the DEEP equation. FRI round
//! openings have a fixed logical width as well.

pub(crate) mod deep;
pub(crate) mod fri;
pub(crate) mod params;
pub(crate) mod proof;
pub(crate) mod prover;
pub(crate) mod verifier;

#[cfg(test)]
mod tests;

// Structured proof types and errors needed for inspection / error pattern matching.
pub use deep::{
    proof::{DeepProof, OpenedValues},
    verifier::DeepError,
};
pub use fri::{
    proof::{FriProof, FriRoundProof},
    verifier::FriError,
};
pub use params::{PcsParams, PcsParamsError};
pub use proof::PcsProof;
pub use verifier::PcsError;
