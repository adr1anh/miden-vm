//! Check the LogUp layout, column count and group and column degrees.
//!
//! Run the production constraint arithmetic over symbolic rows. Each completed group and
//! column exposes the numerator and denominator whose degrees the declaration promises.

use alloc::vec::Vec;

use miden_crypto::{Felt, field::BinomialExtensionField};

use super::super::{
    Challenges, Deg, LookupColumn, LookupShapeError,
    constraint::{ConstraintColumn, ConstraintGroup},
    contracts::check_lookup_shape,
};
use crate::{air, lookup};

type QuadFelt = BinomialExtensionField<Felt, 2>;
type NativeExpr = air::native::SymbolicExpression<Felt>;
type NativeExprEF = air::native::SymbolicExpressionExt<Felt, QuadFelt>;

// VALIDATION ERROR
// ================================================================================================

/// First layout or declaration error observed by [`validate_lookup`].
#[derive(Clone, Debug, thiserror::Error)]
pub enum ValidationError {
    #[error(transparent)]
    Spec(#[from] air::SpecError),
    #[error(transparent)]
    Shape(#[from] LookupShapeError),
    #[error("num_columns mismatch: declared {declared}, observed {observed}")]
    NumColumnsMismatch { declared: usize, observed: usize },
    /// A column's declared `Deg` differs from the observed symbolic degree of
    /// its accumulated `(V, U)`. Declared degrees are authoritative and must
    /// match exactly — loose upper bounds are rejected.
    #[error("column[{column_idx}] degree mismatch: declared {declared:?}, observed {observed:?}")]
    ColumnDegreeMismatch {
        column_idx: usize,
        declared: Deg,
        observed: Deg,
    },
    /// A group's declared `Deg` differs from the observed symbolic degree of
    /// the group's `(V, U)` fold. Declared degrees are authoritative and must
    /// match exactly — loose upper bounds are rejected.
    #[error(
        "column[{column_idx}] group[{group_idx}] {name:?} degree mismatch: declared {declared:?}, observed {observed:?}"
    )]
    GroupDegreeMismatch {
        column_idx: usize,
        group_idx: usize,
        name: &'static str,
        declared: Deg,
        observed: Deg,
    },
}

/// Check lookup geometry before allocating symbolic rows or evaluating the declaration.
pub fn validate_lookup<A>(air: &A, spec: &air::AirSpec<'_, Felt>) -> Result<(), ValidationError>
where
    A: lookup::LookupAir<ValidationBuilder>,
{
    spec.validate()?;
    let declared = air.column_shape().len();
    check_lookup_shape(declared, spec.aux_width, spec.num_challenges, spec.num_exports)?;
    let main_width = spec.main_width;
    let fixed_width = spec.preprocessed_width();
    let periods = spec.periodic_columns.len();
    use crate::air::native::{BaseInput, RowOffset};
    let offsets = [RowOffset::Current, RowOffset::Next];
    let main: [Vec<_>; 2] = offsets.map(|offset| {
        (0..main_width)
            .map(|index| NativeExpr::input(BaseInput::Main { offset, index }))
            .collect()
    });
    let preprocessed: [Vec<_>; 2] = offsets.map(|offset| {
        (0..fixed_width)
            .map(|index| NativeExpr::input(BaseInput::Preprocessed { offset, index }))
            .collect()
    });
    let periodic: Vec<_> = (0..periods)
        .map(|index| NativeExpr::input(BaseInput::Periodic(index)))
        .collect();
    let frame = lookup::LookupFrame {
        main: air::Rows { current: &main[0], next: &main[1] },
        preprocessed: air::Rows {
            current: &preprocessed[0],
            next: &preprocessed[1],
        },
        periodic: &periodic,
    };
    use crate::air::native::AuxInput;
    let mut builder = ValidationBuilder {
        challenges: Challenges::new(
            NativeExprEF::input(AuxInput::Challenge(0)),
            NativeExprEF::input(AuxInput::Challenge(1)),
            air.max_message_width(),
            air.num_bus_ids(),
        ),
        column_idx: 0,
        error: None,
    };
    air.eval(&frame, &mut builder);
    if let Some(error) = builder.error {
        return Err(error);
    }
    if builder.column_idx != declared {
        return Err(ValidationError::NumColumnsMismatch { declared, observed: builder.column_idx });
    }
    Ok(())
}

/// Symbolic adapter checking each declared degree at the end of its scope.
pub struct ValidationBuilder {
    challenges: Challenges<NativeExprEF>,
    column_idx: usize,
    error: Option<ValidationError>,
}

impl lookup::LookupBuilder for ValidationBuilder {
    type F = Felt;
    type Expr = NativeExpr;
    type ExprEF = NativeExprEF;

    type Column<'c> = ValidationColumn<'c>;

    fn next_column<'c, R>(
        &'c mut self,
        f: impl FnOnce(&mut Self::Column<'c>) -> R,
        declared: Deg,
    ) -> R {
        let column_idx = self.column_idx;
        self.column_idx += 1;
        let mut column = ValidationColumn {
            inner: ConstraintColumn::new(&self.challenges),
            column_idx,
            next_group_idx: 0,
            error: &mut self.error,
        };
        let result = f(&mut column);
        if column.error.is_none() {
            let (u, v) = column.inner.into_pair();
            let observed = degrees(&u, &v);
            if observed != declared {
                *column.error =
                    Some(ValidationError::ColumnDegreeMismatch { column_idx, declared, observed });
            }
        }
        result
    }
}

fn degrees(u: &NativeExprEF, v: &NativeExprEF) -> Deg {
    Deg {
        v: v.degree_multiple(),
        u: u.degree_multiple(),
    }
}

pub struct ValidationColumn<'c> {
    inner: ConstraintColumn<'c, NativeExpr, NativeExprEF>,
    column_idx: usize,
    next_group_idx: usize,
    error: &'c mut Option<ValidationError>,
}

impl LookupColumn for ValidationColumn<'_> {
    type Expr = NativeExpr;
    type ExprEF = NativeExprEF;

    type Group<'g>
        = ConstraintGroup<'g, NativeExpr, NativeExprEF>
    where
        Self: 'g;

    fn group<'g>(
        &'g mut self,
        name: &'static str,
        f: impl FnOnce(&mut Self::Group<'g>),
        declared: Deg,
    ) {
        let group_idx = self.next_group_idx;
        self.next_group_idx += 1;
        self.inner.group(
            name,
            |group| {
                f(group);
                if self.error.is_none() {
                    let (u, v) = group.pair();
                    let observed = degrees(u, v);
                    if observed != declared {
                        *self.error = Some(ValidationError::GroupDegreeMismatch {
                            column_idx: self.column_idx,
                            group_idx,
                            name,
                            declared,
                            observed,
                        });
                    }
                }
            },
            declared,
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, vec};
    use core::cell::Cell;

    use p3_field::{Algebra, Dup, PrimeCharacteristicRing};

    use super::*;
    use crate::lookup::{LookupBatch, LookupGroup, LookupMessage};

    #[derive(Clone, Copy, Debug)]
    enum Issue {
        None,
        PlainEncodedBatch,
        GroupDegree,
        ColumnDegree,
        ColumnCount,
        EmptyPrefix,
    }

    struct Probe {
        issue: Issue,
        calls: Cell<usize>,
    }

    impl Probe {
        fn new(issue: Issue) -> Self {
            Self { issue, calls: Cell::new(0) }
        }

        fn shape(&self) -> &[usize] {
            match self.issue {
                Issue::ColumnCount => &[2, 2],
                Issue::EmptyPrefix => &[],
                _ => &[2],
            }
        }
    }

    #[derive(Debug)]
    struct Message<B>(B);

    impl<B: PrimeCharacteristicRing, E: Algebra<B>> LookupMessage<B, E> for Message<B> {
        fn encode(&self, challenges: &Challenges<E>) -> E {
            challenges.encode(0, [self.0.dup()])
        }
    }

    fn batch<G: LookupGroup>(group: &mut G, value: G::Expr, encoded: bool) {
        let other = value.dup() + G::Expr::ONE;
        if encoded {
            let prefix = group.bus_prefix(0);
            let beta = group.beta_powers()[0].dup();
            let first = prefix.dup() + beta.dup() * value;
            let second = prefix + beta * other;
            group.batch("pair", G::Expr::ONE, |batch| {
                batch.insert_encoded("a", G::Expr::ONE, || first);
                batch.insert_encoded("b", G::Expr::ONE, || second);
            });
        } else {
            group.batch("pair", G::Expr::ONE, |batch| {
                batch.insert("a", G::Expr::ONE, Message(value));
                batch.insert("b", G::Expr::ONE, Message(other));
            });
        }
    }

    impl<LB: lookup::LookupBuilder<F = Felt>> lookup::LookupAir<LB> for Probe {
        fn column_shape(&self) -> &[usize] {
            self.shape()
        }
        fn max_message_width(&self) -> usize {
            1
        }
        fn num_bus_ids(&self) -> usize {
            1
        }

        fn eval(&self, frame: &lookup::LookupFrame<'_, LB::Expr>, builder: &mut LB) {
            self.calls.set(self.calls.get() + 1);
            let value = frame.main.current[0].dup()
                + frame.main.next[0].dup() * LB::Expr::from_u32(2)
                + frame.preprocessed.current[0].dup() * LB::Expr::from_u32(3)
                + frame.preprocessed.next[0].dup() * LB::Expr::from_u32(4)
                + frame.periodic[0].dup() * LB::Expr::from_u32(5);
            let degree = Deg { v: 1, u: 2 };
            let column_degree = if matches!(self.issue, Issue::ColumnDegree) {
                Deg { v: 2, u: 3 }
            } else {
                degree
            };
            let group_degree = if matches!(self.issue, Issue::GroupDegree) {
                Deg { v: 2, u: 3 }
            } else {
                degree
            };
            let returned = builder.next_column(
                |column| {
                    column.group(
                        "probe",
                        |group| batch(group, value, matches!(self.issue, Issue::PlainEncodedBatch)),
                        group_degree,
                    );
                    17
                },
                column_degree,
            );
            assert_eq!(returned, 17);
        }
    }

    fn spec() -> air::AirSpec<'static, Felt> {
        air::AirSpec {
            main_width: 1,
            aux_width: 3,
            num_public_values: 0,
            num_challenges: 2,
            num_exports: 1,
            preprocessed: Some(air::PreprocessedSpec { width: 1, log_height: 1 }),
            periodic_columns: Cow::Owned(vec![vec![Felt::ONE; 2]]),
        }
    }

    #[test]
    fn callbacks_check_degrees_and_columns() {
        for issue in [
            Issue::None,
            Issue::PlainEncodedBatch,
            Issue::GroupDegree,
            Issue::ColumnDegree,
            Issue::ColumnCount,
        ] {
            let probe = Probe::new(issue);
            let spec = spec();
            let result = validate_lookup(&probe, &spec);
            match issue {
                Issue::None | Issue::PlainEncodedBatch => result.unwrap(),
                Issue::GroupDegree => assert!(matches!(
                    result,
                    Err(ValidationError::GroupDegreeMismatch {
                        column_idx: 0,
                        group_idx: 0,
                        name: "probe",
                        declared: Deg { v: 2, u: 3 },
                        observed: Deg { v: 1, u: 2 }
                    })
                )),
                Issue::ColumnDegree => assert!(matches!(
                    result,
                    Err(ValidationError::ColumnDegreeMismatch {
                        column_idx: 0,
                        declared: Deg { v: 2, u: 3 },
                        observed: Deg { v: 1, u: 2 }
                    })
                )),
                Issue::ColumnCount => assert!(matches!(
                    result,
                    Err(ValidationError::NumColumnsMismatch { declared: 2, observed: 1 })
                )),
                Issue::EmptyPrefix => unreachable!(),
            }
            assert_eq!(probe.calls.get(), 1);
        }
    }

    #[test]
    fn invalid_geometry_is_rejected_before_evaluating_the_declaration() {
        let probe = Probe::new(Issue::None);
        let invalid = air::AirSpec { main_width: 0, ..spec() };
        assert!(matches!(
            validate_lookup(&probe, &invalid),
            Err(ValidationError::Spec(air::SpecError::EmptyMain))
        ));
        for (invalid, expected) in [
            (air::AirSpec { num_challenges: 1, ..spec() }, LookupShapeError::Challenges(1)),
            (air::AirSpec { num_exports: 0, ..spec() }, LookupShapeError::MissingExport),
            (
                air::AirSpec { aux_width: 0, ..spec() },
                LookupShapeError::Columns { columns: 1, aux_width: 0 },
            ),
        ] {
            assert!(
                matches!(validate_lookup(&probe, &invalid), Err(ValidationError::Shape(error)) if error == expected)
            );
        }
        assert_eq!(probe.calls.get(), 0);

        let empty = Probe::new(Issue::EmptyPrefix);
        assert!(matches!(
            validate_lookup(&empty, &spec()),
            Err(ValidationError::Shape(LookupShapeError::Columns { columns: 0, aux_width: 3 }))
        ));
        assert_eq!(empty.calls.get(), 0);
    }
}
