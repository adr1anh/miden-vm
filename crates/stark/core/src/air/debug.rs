//! Debug-only structural checks for AIRs. These panic on contract violation and
//! are meant for tests / setup; the prover and verifier hot paths assume AIRs
//! are well-formed.
//!
//! # When to use what
//!
//! - [`assert_multi_air_valid`]: verify a [`MultiAir`] satisfies the structural contract assumed by
//!   the rest of the protocol — non-empty AIR collection, positive auxiliary width, and
//!   power-of-two periodic columns. This also cross-checks the overridable
//!   [`LiftedAir::max_periodic_length`] against the raw periodic columns.
//! - [`check_builder_shape`]: verify a concrete builder's accessor dimensions match an AIR before
//!   calling [`super::AirKernel::eval`]. Used as a `cfg(debug_assertions)` belt-and-suspenders
//!   inside the prover and verifier loops.
//!
//! Runtime checks on caller-supplied data live on the constructors
//! [`Statement::new`](crate::air::Statement::new) /
//! [`ProverStatement::new`](crate::air::ProverStatement::new).

use p3_field::{ExtensionField, Field};

use crate::air::{LiftedAir, LiftedAirBuilder, MultiAir, WindowAccess};

/// Assert a [`MultiAir`] is structurally well-formed.
///
/// This checks the structural invariants that prover/verifier hot paths trust:
/// - [`MultiAir::airs`] is non-empty.
/// - Each AIR has positive auxiliary width.
/// - Each declared [`crate::air::AirSpec`] has valid dimensions and periodic columns.
///   Only [`crate::Preprocessed::build`] materializes and checks the fixed matrices.
/// - [`LiftedAir::max_periodic_length`] agrees with the raw periodic columns.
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
        let spec = air.spec();
        spec.validate().unwrap_or_else(|err| panic!("AIR {idx}: {err}"));
        assert!(spec.aux_width > 0, "AIR {idx}: aux_width must be positive");
        assert_eq!(
            air.max_periodic_length(),
            spec.max_periodic_length(),
            "AIR {idx}: max_periodic_length disagrees with the declared periodic columns",
        );
    }
}

/// Assert a concrete builder's accessor dimensions match `air` — preprocessed,
/// main and aux trace, public values, randomness, aux values, and periodic values.
///
/// Under the [`LiftedAir`] evaluation contract, successful symbolic evaluation and this shape
/// check establish that `eval`'s input accesses are in bounds. Prepared data must also satisfy
/// [`super::AirKernel::eval`]'s contract.
pub fn check_builder_shape<F, EF, A, AB>(air: &A, builder: &AB)
where
    F: Field,
    A: LiftedAir<F, EF>,
    AB: LiftedAirBuilder<F = F>,
{
    let check = |part: &str, expected: usize, actual: usize| {
        assert!(
            actual == expected,
            "{part} dimension mismatch: expected {expected}, got {actual}"
        );
    };

    let preprocessed = builder.preprocessed();
    check(
        "preprocessed (current)",
        air.preprocessed_width(),
        preprocessed.current_slice().len(),
    );
    check("preprocessed (next)", air.preprocessed_width(), preprocessed.next_slice().len());

    let main = builder.main();
    check("main (current)", air.width(), main.current_slice().len());
    check("main (next)", air.width(), main.next_slice().len());

    let perm = builder.permutation();
    check("aux (current)", air.aux_width(), perm.current_slice().len());
    check("aux (next)", air.aux_width(), perm.next_slice().len());

    check("public values", air.num_public_values(), builder.public_values().len());
    check("randomness", air.num_randomness(), builder.permutation_randomness().len());
    check("aux values", air.num_aux_values(), builder.permutation_values().len());
    check("periodic values", air.periodic_columns().len(), builder.periodic_values().len());
}
