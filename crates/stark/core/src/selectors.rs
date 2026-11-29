//! Selector container for constraint folding.
//!
//! The [`Selectors`] struct is a plain container holding selector values.
//! Computation is done via [`LiftedDomain`](crate::domain::LiftedDomain) methods:
//! - [`LiftedDomain::selectors`](crate::domain::LiftedDomain::selectors) for coset evaluation
//!   (prover)
//! - [`LiftedDomain::selectors_at`](crate::domain::LiftedDomain::selectors_at) for lifted OOD point
//!   evaluation (verifier)

use alloc::vec::Vec;

use p3_field::{PackedValue, TwoAdicField};

/// Selector values for constraint evaluation.
///
/// Plain container for selector values. Use [`LiftedDomain`](crate::domain::LiftedDomain) methods
/// to compute selectors.
///
/// Generic over `T` to support:
/// - `EF` for single-point OOD evaluation (verifier)
/// - `Vec<F>` for coset evaluation (prover)
#[derive(Clone, Debug)]
pub struct Selectors<T> {
    pub is_first_row: T,
    pub is_last_row: T,
    pub is_transition: T,
}

impl<F: TwoAdicField> Selectors<Vec<F>> {
    /// Read consecutive lanes in natural coset order, cycling over the original selector
    /// domain when the witness grid is physically repeated.
    #[inline]
    pub fn packed_at<P>(&self, i: usize) -> Selectors<P>
    where
        P: PackedValue<Value = F>,
    {
        let period = self.is_first_row.len();
        debug_assert!(period.is_power_of_two());
        let start = i & (period - 1);
        let pack = |values: &[F]| {
            if start + P::WIDTH <= period {
                *P::from_slice(&values[start..start + P::WIDTH])
            } else {
                P::from_fn(|lane| values[(start + lane) & (period - 1)])
            }
        };
        Selectors {
            is_first_row: pack(&self.is_first_row),
            is_last_row: pack(&self.is_last_row),
            is_transition: pack(&self.is_transition),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::{
        domain::{Coset, LiftedDomain},
        testing::{
            canonical_domain,
            configs::goldilocks_poseidon2::{Felt, QuadFelt},
        },
    };

    #[test]
    fn test_selectors_at_point() {
        let log_n = 4;
        let domain: LiftedDomain<Felt> = canonical_domain(log_n, 0);

        // Sample a point outside the domain
        let z = QuadFelt::from(Felt::from_u32(12345));

        let _sels = domain.selectors_at(z);

        // Verify trace-subgroup vanishing matches manual computation
        let vanishing = domain.trace_subgroup().vanishing_at(z);
        let n = 1usize << log_n;
        let expected = z.exp_u64(n as u64) - QuadFelt::ONE;
        assert_eq!(vanishing, expected);
    }

    #[test]
    fn test_selectors_on_coset() {
        let log_trace = 3;
        let log_blowup = 2; // 4x blowup
        let domain = canonical_domain::<Felt>(log_trace, log_blowup).evaluation_domain(log_blowup);

        let sels: Selectors<Vec<Felt>> = domain.selectors();

        // Check lengths
        let coset_size = 1 << (log_trace + log_blowup);
        assert_eq!(sels.is_first_row.len(), coset_size);
        assert_eq!(sels.is_last_row.len(), coset_size);
        assert_eq!(sels.is_transition.len(), coset_size);
    }

    #[test]
    fn packed_selectors_cycle_inside_and_across_packs() {
        let original = canonical_domain::<Felt>(1, 1).evaluation_domain(1);
        let selectors = original.selectors();
        // Explicit lane counts exercise both paths even on scalar-only builds.
        for start in [0, 3, 4, 8, 11] {
            let wide = selectors.packed_at::<[Felt; 8]>(start);
            let narrow = selectors.packed_at::<[Felt; 2]>(start);
            let row = |lane| (start + lane) % original.size();
            assert_eq!(wide.is_first_row, core::array::from_fn(|k| selectors.is_first_row[row(k)]));
            assert_eq!(wide.is_last_row, core::array::from_fn(|k| selectors.is_last_row[row(k)]));
            assert_eq!(
                wide.is_transition,
                core::array::from_fn(|k| selectors.is_transition[row(k)])
            );
            assert_eq!(
                narrow.is_transition,
                core::array::from_fn(|k| selectors.is_transition[row(k)])
            );
        }
    }
}
