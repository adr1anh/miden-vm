//! Checked assertion layout and actual-height degree capacity.
//!
//! Raw symbolic degree multiples omit the degree-one contribution of transition selectors.
//! Capture evaluates the arithmetic for each supported log height and keeps only the resulting
//! quotient degree bounds. These bounds are independent of the cached symbolic degrees.

use alloc::{borrow::Cow, collections::BTreeMap, vec::Vec};

use p3_field::{ExtensionField, Field, TwoAdicField};
use thiserror::Error;

use super::{
    AirSpec, ConstraintCounts, ConstraintDegrees, SpecError,
    capture::{Assertion, RawCapture},
    identity::{self, ArithmeticOp},
    native::{
        AuxInput, BaseInput, BaseLeaf, ExtLeaf, SymbolicExpr, SymbolicExpression,
        SymbolicExpressionExt,
    },
};

/// Failures in embedded metadata, source addresses or actual-height capacity.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AnalysisError {
    #[error(transparent)]
    Spec(#[from] SpecError),
    #[error(
        "constraint indices must partition global emission order and increase within each class"
    )]
    InvalidLayout,
    #[error("no quotient degree bound for log trace height {log_height}")]
    UnsupportedHeight { log_height: u8 },
    #[error("checked degree analysis overflow for {0}")]
    Overflow(&'static str),
    #[error("{namespace} input index {index} is outside declared length {length}")]
    InputOutOfBounds {
        namespace: &'static str,
        index: usize,
        length: usize,
    },
}

/// Maps separated assertion streams to their exact global positions.
///
/// Construction establishes that each global ordinal occurs exactly once and indices increase
/// within each class. Fields stay private so folding cannot be redirected after validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstraintLayout {
    base_indices: Vec<usize>,
    ext_indices: Vec<usize>,
}

impl ConstraintLayout {
    pub fn new(base_indices: Vec<usize>, ext_indices: Vec<usize>) -> Result<Self, AnalysisError> {
        let total = base_indices
            .len()
            .checked_add(ext_indices.len())
            .ok_or(AnalysisError::Overflow("assertion count"))?;
        let mut base = base_indices.iter().copied().peekable();
        let mut ext = ext_indices.iter().copied().peekable();
        for ordinal in 0..total {
            if base.peek() == Some(&ordinal) {
                base.next();
            } else if ext.peek() == Some(&ordinal) {
                ext.next();
            } else {
                return Err(AnalysisError::InvalidLayout);
            }
        }
        // Duplicates across classes or non-increasing class order necessarily leave an entry.
        if base.next().is_some() || ext.next().is_some() {
            return Err(AnalysisError::InvalidLayout);
        }
        Ok(Self { base_indices, ext_indices })
    }

    pub fn base_indices(&self) -> &[usize] {
        &self.base_indices
    }

    pub fn ext_indices(&self) -> &[usize] {
        &self.ext_indices
    }

    pub fn total_constraints(&self) -> usize {
        // The constructor checked this sum and the vectors are immutable through this API.
        self.base_indices.len() + self.ext_indices.len()
    }

    /// Split descending alpha powers by class, transposing base weights into basis coordinates.
    ///
    /// Assertion at global position `i` gets `alpha^(K-1-i)`, matching the verifier's streaming
    /// recurrence `acc = acc * alpha + assertion`. This is the base protocol's folding order.
    pub fn decompose_alpha<F: Field, EF: ExtensionField<F>>(
        &self,
        alpha: EF,
    ) -> (Vec<Vec<F>>, Vec<EF>) {
        let mut powers: Vec<_> = alpha.powers().take(self.total_constraints()).collect();
        powers.reverse();
        let base = (0..EF::DIMENSION)
            .map(|coefficient| {
                self.base_indices
                    .iter()
                    .map(|&index| powers[index].as_basis_coefficients_slice()[coefficient])
                    .collect()
            })
            .collect();
        let ext = self.ext_indices.iter().map(|&index| powers[index]).collect();
        (base, ext)
    }
}

/// Capture-only operations refer to earlier entries in the same walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DegreeOp {
    Constant,
    Trace,
    Transition,
    Periodic(usize),
    Max(usize, usize),
    Sum(usize, usize),
}

/// Owned checked metadata, independent of source AST storage or a concrete evaluator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AirAnalysis {
    layout: ConstraintLayout,
    raw_degrees: ConstraintDegrees,
    quotient_degree_bounds: Cow<'static, [Option<u64>]>,
}

impl AirAnalysis {
    pub fn new(
        layout: ConstraintLayout,
        raw_degrees: ConstraintDegrees,
        quotient_degree_bounds: Cow<'static, [Option<u64>]>,
    ) -> Self {
        Self {
            layout,
            raw_degrees,
            quotient_degree_bounds,
        }
    }

    pub(super) fn into_layout(self) -> ConstraintLayout {
        self.layout
    }

    pub fn layout(&self) -> &ConstraintLayout {
        &self.layout
    }

    pub fn raw_degrees(&self) -> ConstraintDegrees {
        self.raw_degrees
    }

    /// Upper bound on the degree after division by the trace vanishing polynomial, before
    /// any rounding to quotient chunks. A zero polynomial has bound zero. An unsupported
    /// height or a bound that cannot be represented on this target returns `None`.
    pub fn quotient_degree_bound(&self, log_height: u8) -> Option<usize> {
        let &degree = self.quotient_degree_bounds.get(usize::from(log_height))?;
        usize::try_from(degree?).ok()
    }

    /// Smallest power-of-two chunk count that covers every supported trace height.
    ///
    /// At height `2^h`, the coefficient of `X^d` belongs to chunk `d >> h` (zero-based).
    /// Compare these indices across heights before rounding the count. Returns `None` if
    /// there are no supported heights or the count cannot be represented on this target.
    pub fn max_quotient_chunks(&self) -> Option<usize> {
        let last_chunk = (0..u64::BITS)
            .zip(self.quotient_degree_bounds.iter())
            .filter_map(|(h, &degree)| Some(degree? >> h))
            .max()?;
        usize::try_from(last_chunk).ok()?.checked_add(1)?.checked_next_power_of_two()
    }

    /// Target-independent entries indexed by log trace height for embedding in generated AIRs.
    pub fn quotient_degree_bounds(&self) -> &[Option<u64>] {
        &self.quotient_degree_bounds
    }

    pub fn counts(&self) -> ConstraintCounts {
        ConstraintCounts {
            base: self.layout.base_indices.len(),
            ext: self.layout.ext_indices.len(),
        }
    }
}

#[cfg(test)]
pub(crate) fn analyze<F: TwoAdicField, EF: ExtensionField<F>>(
    capture: &RawCapture<F, EF>,
) -> Result<AirAnalysis, AnalysisError> {
    analyze_with_identity(capture).map(|(analysis, _)| analysis)
}

/// Analyze and structurally fingerprint one capture in the same memoized arithmetic walk.
///
/// Diagnostics and AST degree caches do not contribute to the structural identity. The pure
/// encoding helpers define its local version; the identity is separate from protocol transcripts.
pub(crate) fn analyze_with_identity<F: TwoAdicField, EF: ExtensionField<F>>(
    capture: &RawCapture<F, EF>,
) -> Result<(AirAnalysis, [u8; 32]), AnalysisError> {
    capture.spec.validate()?;
    let mut walker = DegreeWalker {
        spec: &capture.spec,
        ops: Vec::new(),
        interner: BTreeMap::new(),
        base_memo: BTreeMap::new(),
        ext_memo: BTreeMap::new(),
    };
    let mut base_indices = Vec::new();
    let mut ext_indices = Vec::new();
    let mut fingerprints = Vec::with_capacity(capture.assertions.len());
    let mut raw_degrees = ConstraintDegrees::default();
    for (ordinal, assertion) in capture.assertions.iter().enumerate() {
        let root = match assertion {
            Assertion::Base(expression) => {
                base_indices.push(ordinal);
                raw_degrees.base = raw_degrees.base.max(expression.degree_multiple());
                walker.base(expression)?
            },
            Assertion::Extension(expression) => {
                ext_indices.push(ordinal);
                raw_degrees.ext = raw_degrees.ext.max(expression.degree_multiple());
                walker.ext(expression)?
            },
        };
        fingerprints.push((matches!(assertion, Assertion::Extension(_)), root.fingerprint));
    }
    let analysis = AirAnalysis::new(
        ConstraintLayout::new(base_indices, ext_indices)?,
        raw_degrees,
        Cow::Owned(walker.quotient_degree_bounds()),
    );
    Ok((analysis, identity::relation(&capture.spec, &fingerprints)))
}

#[derive(Clone, Copy)]
struct NodeAnalysis {
    degree: usize,
    fingerprint: [u8; 32],
}

struct DegreeWalker<'a, F: Field, EF: ExtensionField<F>> {
    spec: &'a AirSpec<'static, F>,
    ops: Vec<DegreeOp>,
    interner: BTreeMap<DegreeOp, usize>,
    base_memo: BTreeMap<*const SymbolicExpression<F>, NodeAnalysis>,
    ext_memo: BTreeMap<*const SymbolicExpressionExt<F, EF>, NodeAnalysis>,
}

impl<F: Field, EF: ExtensionField<F>> DegreeWalker<'_, F, EF> {
    /// Evaluate shared subexpressions once per height, reusing the same scratch space.
    /// Fixed and periodic dimensions have already been validated by `AirSpec`.
    fn quotient_degree_bounds(&self) -> Vec<Option<u64>>
    where
        F: TwoAdicField,
    {
        let min_height = self.spec.max_periodic_length().max(2) as u64;
        let mut degrees = Vec::<u64>::with_capacity(self.ops.len());
        (0..=F::TWO_ADICITY.min(u64::BITS as usize - 1))
            .map(|log_height| {
                let height = 1u64 << log_height;
                if height < min_height
                    || self
                        .spec
                        .preprocessed
                        .is_some_and(|fixed| usize::from(fixed.log_height) != log_height)
                {
                    return None;
                }
                degrees.clear();
                for op in &self.ops {
                    let degree = match *op {
                        DegreeOp::Constant => 0,
                        DegreeOp::Trace => height - 1,
                        DegreeOp::Transition => 1,
                        DegreeOp::Periodic(period) => height - height / period as u64,
                        DegreeOp::Max(a, b) => degrees[a].max(degrees[b]),
                        DegreeOp::Sum(a, b) => degrees[a].checked_add(degrees[b])?,
                    };
                    degrees.push(degree);
                }
                // Every visited node contributes to an assertion. Both max and addition of
                // nonnegative degrees bound their operands, so the maximum over all nodes is
                // the maximum over the assertion roots. Division by X^height - 1 removes
                // `height` degrees, with zero as the bound for the zero polynomial.
                let numerator = degrees.iter().copied().max().unwrap_or(0);
                Some(numerator.saturating_sub(height))
            })
            .collect()
    }

    fn intern(&mut self, op: DegreeOp) -> usize {
        if let Some(&index) = self.interner.get(&op) {
            return index;
        }
        let index = self.ops.len();
        self.ops.push(op);
        self.interner.insert(op, index);
        index
    }

    fn check_index(
        &self,
        namespace: &'static str,
        index: usize,
        length: usize,
    ) -> Result<(), AnalysisError> {
        if index >= length {
            return Err(AnalysisError::InputOutOfBounds { namespace, index, length });
        }
        Ok(())
    }

    fn base(&mut self, expression: &SymbolicExpression<F>) -> Result<NodeAnalysis, AnalysisError> {
        let key = expression as *const _;
        if let Some(&index) = self.base_memo.get(&key) {
            return Ok(index);
        }
        let index = match expression {
            SymbolicExpr::Leaf(leaf) => {
                let op = match leaf {
                    BaseLeaf::Input(input) => match *input {
                        BaseInput::Main { index, .. } => {
                            self.check_index("main", index, self.spec.main_width)?;
                            DegreeOp::Trace
                        },
                        BaseInput::Preprocessed { index, .. } => {
                            self.check_index(
                                "preprocessed",
                                index,
                                self.spec.preprocessed_width(),
                            )?;
                            DegreeOp::Trace
                        },
                        BaseInput::Public(index) => {
                            self.check_index("public", index, self.spec.num_public_values)?;
                            DegreeOp::Constant
                        },
                        BaseInput::Periodic(index) => {
                            self.check_index("periodic", index, self.spec.periodic_columns.len())?;
                            DegreeOp::Periodic(self.spec.periodic_columns[index].len())
                        },
                    },
                    BaseLeaf::IsFirstRow | BaseLeaf::IsLastRow => DegreeOp::Trace,
                    BaseLeaf::IsTransition => DegreeOp::Transition,
                    BaseLeaf::Constant(_) => DegreeOp::Constant,
                };
                NodeAnalysis {
                    degree: self.intern(op),
                    fingerprint: identity::base_leaf(leaf),
                }
            },
            SymbolicExpr::Add { x, y, .. } | SymbolicExpr::Sub { x, y, .. } => {
                let left = self.base(x)?;
                let right = self.base(y)?;
                let op = if matches!(expression, SymbolicExpr::Add { .. }) {
                    ArithmeticOp::Add
                } else {
                    ArithmeticOp::Sub
                };
                NodeAnalysis {
                    degree: self.intern(DegreeOp::Max(left.degree, right.degree)),
                    fingerprint: identity::operation(
                        false,
                        op,
                        left.fingerprint,
                        Some(right.fingerprint),
                    ),
                }
            },
            SymbolicExpr::Mul { x, y, .. } => {
                let left = self.base(x)?;
                let right = self.base(y)?;
                NodeAnalysis {
                    degree: self.intern(DegreeOp::Sum(left.degree, right.degree)),
                    fingerprint: identity::operation(
                        false,
                        ArithmeticOp::Mul,
                        left.fingerprint,
                        Some(right.fingerprint),
                    ),
                }
            },
            SymbolicExpr::Neg { x, .. } => {
                let inner = self.base(x)?;
                NodeAnalysis {
                    degree: inner.degree,
                    fingerprint: identity::operation(
                        false,
                        ArithmeticOp::Neg,
                        inner.fingerprint,
                        None,
                    ),
                }
            },
        };
        self.base_memo.insert(key, index);
        Ok(index)
    }

    fn ext(
        &mut self,
        expression: &SymbolicExpressionExt<F, EF>,
    ) -> Result<NodeAnalysis, AnalysisError> {
        let key = expression as *const _;
        if let Some(&index) = self.ext_memo.get(&key) {
            return Ok(index);
        }
        let index = match expression {
            SymbolicExpr::Leaf(leaf) => match leaf {
                ExtLeaf::Base(expression) => {
                    let base = self.base(expression)?;
                    NodeAnalysis {
                        degree: base.degree,
                        fingerprint: identity::lifted_base(base.fingerprint),
                    }
                },
                ExtLeaf::Input(input) => {
                    let op = match *input {
                        AuxInput::Trace { index, .. } => {
                            self.check_index("auxiliary", index, self.spec.aux_width)?;
                            DegreeOp::Trace
                        },
                        AuxInput::Challenge(index) => {
                            self.check_index("challenge", index, self.spec.num_challenges)?;
                            DegreeOp::Constant
                        },
                        AuxInput::Export(index) => {
                            self.check_index("export", index, self.spec.num_exports)?;
                            DegreeOp::Constant
                        },
                    };
                    NodeAnalysis {
                        degree: self.intern(op),
                        fingerprint: identity::aux_input(*input),
                    }
                },
                ExtLeaf::ExtConstant(value) => NodeAnalysis {
                    degree: self.intern(DegreeOp::Constant),
                    fingerprint: identity::ext_constant::<F, EF>(*value),
                },
            },
            SymbolicExpr::Add { x, y, .. } | SymbolicExpr::Sub { x, y, .. } => {
                let left = self.ext(x)?;
                let right = self.ext(y)?;
                let op = if matches!(expression, SymbolicExpr::Add { .. }) {
                    ArithmeticOp::Add
                } else {
                    ArithmeticOp::Sub
                };
                NodeAnalysis {
                    degree: self.intern(DegreeOp::Max(left.degree, right.degree)),
                    fingerprint: identity::operation(
                        true,
                        op,
                        left.fingerprint,
                        Some(right.fingerprint),
                    ),
                }
            },
            SymbolicExpr::Mul { x, y, .. } => {
                let left = self.ext(x)?;
                let right = self.ext(y)?;
                NodeAnalysis {
                    degree: self.intern(DegreeOp::Sum(left.degree, right.degree)),
                    fingerprint: identity::operation(
                        true,
                        ArithmeticOp::Mul,
                        left.fingerprint,
                        Some(right.fingerprint),
                    ),
                }
            },
            SymbolicExpr::Neg { x, .. } => {
                let inner = self.ext(x)?;
                NodeAnalysis {
                    degree: inner.degree,
                    fingerprint: identity::operation(
                        true,
                        ArithmeticOp::Neg,
                        inner.fingerprint,
                        None,
                    ),
                }
            },
        };
        self.ext_memo.insert(key, index);
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, sync::Arc, vec};

    use p3_field::{Dup, PrimeCharacteristicRing, TwoAdicField};
    use p3_goldilocks::Goldilocks as F;

    use super::*;
    use crate::air::{PreprocessedSpec, native::RowOffset};

    fn spec() -> AirSpec<'static, F> {
        AirSpec {
            main_width: 1,
            aux_width: 1,
            num_public_values: 1,
            num_challenges: 1,
            num_exports: 1,
            preprocessed: Some(PreprocessedSpec { width: 1, log_height: 2 }),
            periodic_columns: Cow::Owned(vec![vec![F::ONE; 4]]),
        }
    }

    #[test]
    fn repeated_transition_factors_require_more_than_the_raw_hint() {
        for tamper_cache in [false, true] {
            let x = SymbolicExpression::<F>::input(BaseInput::Main {
                offset: RowOffset::Current,
                index: 0,
            });
            let transition = SymbolicExpression::Leaf(BaseLeaf::IsTransition);
            let mut expression = x.dup() * x * transition.dup() * transition;
            if tamper_cache {
                match &mut expression {
                    SymbolicExpr::Mul { degree_multiple, .. } => *degree_multiple = 0,
                    _ => unreachable!(),
                }
            }
            let capture: RawCapture<F> = RawCapture {
                spec: AirSpec { preprocessed: None, ..spec() },
                assertions: vec![
                    Assertion::Base(expression.dup()),
                    Assertion::Extension(SymbolicExpressionExt::input(AuxInput::Challenge(0))),
                    Assertion::Base(expression),
                ],
                labels: vec![None; 3],
            };
            let analysis = analyze(&capture).unwrap();
            assert_eq!(analysis.counts(), ConstraintCounts { base: 2, ext: 1 });
            assert_eq!(analysis.layout().base_indices(), &[0, 2]);
            assert_eq!(analysis.layout().ext_indices(), &[1]);
            assert_eq!(analysis.raw_degrees().base, if tamper_cache { 0 } else { 2 });
            assert_eq!(analysis.max_quotient_chunks(), Some(2));
            // The transition factors raise the numerator from 2(n-1) to 2n.
            // The quotient can have degree n, one coefficient beyond the first chunk.
            for log_height in [2, 3, 10] {
                assert_eq!(analysis.quotient_degree_bound(log_height), Some(1 << log_height));
            }
        }
    }

    #[test]
    fn a_smaller_height_can_require_more_chunks() {
        // The two quotient bounds are 4 and n-2. At n=2 we need three chunks, rounded
        // up to four. At n=8 the larger degree still fits in a single chunk.
        let x = SymbolicExpression::input(BaseInput::Main { offset: RowOffset::Current, index: 0 });
        let transition = SymbolicExpression::Leaf(BaseLeaf::IsTransition);
        let capture: RawCapture<F> = RawCapture {
            spec: AirSpec {
                preprocessed: None,
                periodic_columns: Cow::Borrowed(&[]),
                ..spec()
            },
            assertions: vec![
                Assertion::Base(x.dup() * transition.square().square() * transition),
                Assertion::Base(x.square()),
            ],
            labels: vec![None; 2],
        };
        let analysis = analyze(&capture).unwrap();
        assert_eq!(analysis.quotient_degree_bound(1), Some(4));
        assert_eq!(analysis.quotient_degree_bound(3), Some(6));
        assert_eq!(analysis.max_quotient_chunks(), Some(4));
    }

    #[test]
    fn periodic_degrees_use_the_actual_trace_height() {
        for (period, degree) in [(1, 0), (4, 6), (8, 7)] {
            let x =
                SymbolicExpression::input(BaseInput::Main { offset: RowOffset::Current, index: 0 });
            let periodic = SymbolicExpression::input(BaseInput::Periodic(0));
            let transition = SymbolicExpression::Leaf(BaseLeaf::IsTransition);
            // x and transition together contribute n, leaving the periodic degree n - n/p.
            let capture: RawCapture<F> = RawCapture {
                spec: AirSpec {
                    preprocessed: None,
                    periodic_columns: Cow::Owned(vec![vec![F::ONE; period]]),
                    ..spec()
                },
                assertions: vec![Assertion::Base(x * transition * periodic)],
                labels: vec![None],
            };
            let analysis = analyze(&capture).unwrap();
            assert_eq!(analysis.quotient_degree_bound(3), Some(degree));
            assert_eq!(analysis.quotient_degree_bound(4), Some(2 * degree));
            if period == 8 {
                assert_eq!(analysis.quotient_degree_bound(2), None);
            }
        }
    }

    #[test]
    fn fixed_tables_restrict_the_supported_height_even_for_constant_assertions() {
        let capture: RawCapture<F> = RawCapture {
            spec: spec(),
            assertions: vec![Assertion::Base(SymbolicExpression::ZERO)],
            labels: vec![None],
        };
        let analysis = analyze(&capture).unwrap();
        assert_eq!(analysis.quotient_degree_bound(2), Some(0));
        assert_eq!(analysis.max_quotient_chunks(), Some(1));
        let mut unsupported = capture;
        unsupported.spec.preprocessed.as_mut().unwrap().log_height = 1;
        assert_eq!(analyze(&unsupported).unwrap().max_quotient_chunks(), None);
        for log_height in [0, 1, 3, u8::MAX] {
            assert_eq!(analysis.quotient_degree_bound(log_height), None);
        }
    }

    #[test]
    fn empty_relation_supports_every_valid_field_height() {
        let capture: RawCapture<F> = RawCapture {
            spec: AirSpec {
                preprocessed: None,
                periodic_columns: Cow::Borrowed(&[]),
                ..spec()
            },
            assertions: vec![],
            labels: vec![],
        };
        let analysis = analyze(&capture).unwrap();
        assert_eq!(analysis.quotient_degree_bounds().len(), F::TWO_ADICITY + 1);
        assert_eq!(analysis.quotient_degree_bound(0), None);
        assert_eq!(analysis.quotient_degree_bound(1), Some(0));
        assert_eq!(analysis.quotient_degree_bound(F::TWO_ADICITY as u8), Some(0));
        assert_eq!(analysis.quotient_degree_bound(F::TWO_ADICITY as u8 + 1), None);
    }

    #[test]
    fn overflowing_degree_only_disables_the_affected_heights() {
        // A shared subtree keeps this expression small. Avoid overflowing the diagnostic cache.
        let mut x =
            SymbolicExpression::input(BaseInput::Main { offset: RowOffset::Current, index: 0 });
        for _ in 0..63 {
            let operand = Arc::new(x);
            x = SymbolicExpr::Mul {
                x: Arc::clone(&operand),
                y: operand,
                degree_multiple: 0,
            };
        }
        let capture: RawCapture<F> = RawCapture {
            spec: AirSpec {
                preprocessed: None,
                periodic_columns: Cow::Borrowed(&[]),
                ..spec()
            },
            assertions: vec![Assertion::Base(x)],
            labels: vec![None],
        };
        let analysis = analyze(&capture).unwrap();
        // The numerator bound is 2^63 at height 2, and 3 * 2^63 at height 4.
        let degree = (1u64 << 63) - 2;
        assert_eq!(analysis.quotient_degree_bounds()[1], Some(degree));
        assert_eq!(analysis.quotient_degree_bound(1), usize::try_from(degree).ok());
        assert_eq!(analysis.quotient_degree_bounds()[2], None);
        assert_eq!(analysis.max_quotient_chunks(), usize::try_from(1u64 << 62).ok());
    }

    #[test]
    fn validated_layout_preserves_horner_weights() {
        let layout = ConstraintLayout::new(vec![0, 2], vec![1]).unwrap();
        let (base, ext) = layout.decompose_alpha::<F, F>(F::from_u64(7));
        assert_eq!(base, vec![vec![F::from_u64(49), F::ONE]]);
        assert_eq!(ext, vec![F::from_u64(7)]);
        for (base, ext) in [
            (vec![0], vec![0]),
            (vec![1, 0], vec![]),
            (vec![0, 2], vec![]),
            (vec![usize::MAX], vec![]),
        ] {
            assert_eq!(ConstraintLayout::new(base, ext), Err(AnalysisError::InvalidLayout));
        }
    }

    #[test]
    fn every_input_namespace_is_checked_against_the_captured_spec() {
        let base = [
            (BaseInput::Main { offset: RowOffset::Next, index: 1 }, "main"),
            (BaseInput::Preprocessed { offset: RowOffset::Current, index: 1 }, "preprocessed"),
            (BaseInput::Public(1), "public"),
            (BaseInput::Periodic(1), "periodic"),
        ];
        let aux = [
            (AuxInput::Trace { offset: RowOffset::Next, index: 1 }, "auxiliary"),
            (AuxInput::Challenge(1), "challenge"),
            (AuxInput::Export(1), "export"),
        ];
        let assertions = base
            .into_iter()
            .map(|(input, namespace)| {
                (Assertion::Base(SymbolicExpression::input(input)), namespace)
            })
            .chain(aux.into_iter().map(|(input, namespace)| {
                (Assertion::Extension(SymbolicExpressionExt::input(input)), namespace)
            }));
        for (assertion, namespace) in assertions {
            let capture: RawCapture<F> = RawCapture {
                spec: spec(),
                assertions: vec![assertion],
                labels: vec![None],
            };
            assert_eq!(
                analyze(&capture),
                Err(AnalysisError::InputOutOfBounds { namespace, index: 1, length: 1 })
            );
        }
    }
}
