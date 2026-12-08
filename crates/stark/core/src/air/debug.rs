//! Debug-only structural checks for AIRs. These panic on contract violation and
//! are meant for tests / setup; the prover and verifier hot paths assume AIRs
//! are well-formed.
//!
//! Runtime checks on caller-supplied data live on the constructors
//! [`Statement::new`](crate::air::Statement::new) /
//! [`ProverStatement::new`](crate::air::ProverStatement::new).

use p3_field::{ExtensionField, Field};

use crate::air::{AirKernel, MultiAir};

/// Assert a [`MultiAir`] is structurally well-formed.
///
/// This checks the structural invariants that prover/verifier hot paths trust:
/// - [`MultiAir::airs`] is non-empty.
/// - Each AIR has positive auxiliary width.
/// - Each declared [`crate::air::AirSpec`] has valid dimensions and periodic columns. Both
///   [`crate::Preprocessed::build`] and the local constraint checker validate fixed matrices.
///
/// Panics on any violation. An empty [`MultiAir`] is a malformed trusted AIR
/// definition, not a typed [`Statement::new`](crate::air::Statement::new) error.
pub fn assert_multi_air_valid<F, EF, MA>(multi_air: &MA)
where
    F: Field,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    let airs = multi_air.airs();
    assert!(!airs.is_empty(), "MultiAir::airs() must be non-empty");

    for (idx, air) in airs.iter().enumerate() {
        let spec = air.kernel_spec();
        spec.validate().unwrap_or_else(|err| panic!("AIR {idx}: {err}"));
        assert!(spec.aux_width > 0, "AIR {idx}: aux_width must be positive");
    }
}
