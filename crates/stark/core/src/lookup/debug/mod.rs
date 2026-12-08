//! Validation support for the LogUp lookup-argument API.

pub mod validation;

pub use validation::{ValidationBuilder, ValidationError, validate_lookup};
