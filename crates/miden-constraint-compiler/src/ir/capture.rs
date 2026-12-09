//! Symbolic capture: run an AIR's `eval` against a symbolic sink and intern the
//! resulting constraint expressions into a [`Graph`].
//!
//! Per crate invariant 1, capture that feeds artifact generation or oracle
//! anchoring must receive an AIR whose `eval` routes to the hand-written
//! constraint definitions.
//!
//! The symbolic expressions form `Arc` trees; the walk memoizes on `Arc` pointer
//! identity (valid because every `Arc` outlives the walk, so no address is reused)
//! and hash-conses structurally into the target [`GraphBuilder`]. Pointer identity
//! is only an accelerator: structural interning defines node identity.

use std::{collections::HashMap, sync::Arc};

use miden_core::{Felt, field::QuadFelt};
use miden_crypto::field::BasedVectorSpace;
use miden_stark::air::{
    self, Air, AirDescriptor, DescriptorError, Frame, Inputs, SymbolicSink,
    native::{
        AuxInput, BaseInput, BaseLeaf as AirBaseLeaf, ExtLeaf as AirExtLeaf,
        SymbolicExpression as AirExpression, SymbolicExpressionExt as AirExpressionExt,
    },
};

use super::{
    analyze::OpCounts,
    graph::{Class, Graph, GraphBuilder, Leaf, Node, NodeId, OpKind},
};

type EF = QuadFelt;

/// Captured graph roots and operation counts for one AIR.
#[derive(Debug, Default)]
pub struct CapturedConstraints {
    /// Assertions in folding order, including repeated roots. The class belongs to the
    /// assertion, since an extension assertion can consume a base-valued expression.
    pub roots: Vec<(Class, NodeId)>,
    /// Base ops as executed by the hand-written eval (subtrees shared by `Arc`
    /// counted once); the gap to [`super::op_counts`] on the graph is the sharing
    /// recovered by CSE.
    pub naive_base: OpCounts,
    /// Ext ops as executed by the hand-written eval (see [`Self::naive_base`]).
    pub naive_ext: OpCounts,
}

impl CapturedConstraints {
    /// Extension assertions in emission order, including repeated lookup identities.
    pub fn extension_roots(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.roots
            .iter()
            .filter_map(|&(class, root)| (class == Class::Ext).then_some(root))
    }
}

/// Capture `air`'s constraints into a fresh graph.
///
/// See [`capture_into`] for semantics and panics.
pub fn capture<A>(air: &A) -> (Graph, CapturedConstraints)
where
    A: Air<Felt>,
{
    let mut builder = GraphBuilder::new();
    let constraints = capture_into(air, &mut builder);
    (builder.freeze(), constraints)
}

/// Compiler input with its checked authored descriptor. Only the lowering pass can pair them.
/// Consumers borrow the graph and ordered assertions, so neither can be replaced independently.
#[derive(Debug)]
pub struct CheckedAir {
    graph: Graph,
    constraints: CapturedConstraints,
    descriptor: AirDescriptor<Felt>,
}

impl CheckedAir {
    pub fn graph(&self) -> &Graph {
        &self.graph
    }

    pub fn constraints(&self) -> &CapturedConstraints {
        &self.constraints
    }

    pub fn descriptor(&self) -> &AirDescriptor<Felt> {
        &self.descriptor
    }

    fn lower(capture: air::Capture<Felt, EF>) -> Self {
        let mut builder = GraphBuilder::new();
        let (constraints, descriptor) = lower_native(capture, &mut builder);
        let result = Self {
            graph: builder.freeze(),
            constraints,
            descriptor,
        };
        result.check_lowering();
        result
    }

    /// The source is already validated. Any disagreement here is a compiler bug.
    fn check_lowering(&self) {
        let layout = self.descriptor.analysis().layout();
        let roots = &self.constraints.roots;
        assert_eq!(roots.len(), layout.total_constraints());
        for (class, indices) in
            [(Class::Base, layout.base_indices()), (Class::Ext, layout.ext_indices())]
        {
            for &index in indices {
                let (actual, id) = roots[index];
                assert_eq!(actual, class, "assertion layout mismatch at {index}");
                // An extension assertion can lift a base-valued node, but not vice versa.
                let value_class = self.graph.class(id);
                assert!(class == Class::Ext || value_class == Class::Base);
            }
        }

        let spec = self.descriptor.spec();
        for (_, node) in self.graph.iter() {
            let Node::Leaf(leaf) = node else { continue };
            let valid = match leaf {
                Leaf::Main { offset, index } => offset <= 1 && index < spec.main_width,
                Leaf::Preprocessed { offset, index } => {
                    offset <= 1 && index < spec.preprocessed_width()
                },
                Leaf::Aux { offset, index } => offset <= 1 && index < spec.aux_width,
                Leaf::Public(i) => i < spec.num_public_values,
                Leaf::Periodic(i) => i < spec.periodic_columns.len(),
                Leaf::Challenge(i) => i < spec.num_challenges,
                Leaf::PermValue(i) => i < spec.num_exports,
                Leaf::ExtBase(id) => self.graph.class(id) == Class::Base,
                Leaf::IsFirst
                | Leaf::IsLast
                | Leaf::IsTransition
                | Leaf::BaseConst(_)
                | Leaf::ExtConst(_) => true,
            };
            assert!(valid, "invalid lowered input {leaf:?}");
        }
    }
}

/// Derive compiler input and checked metadata from the same ordered assertions.
///
/// An executable kernel alone cannot serve as an authored source.
///
/// ```compile_fail,E0277
/// use miden_core::Felt;
/// use miden_stark::air::AirKernel;
/// use miden_constraint_compiler::ir::capture::capture_checked;
/// fn regenerate(kernel: &impl AirKernel<Felt>) {
///     let _ = capture_checked(kernel);
/// }
/// ```
pub fn capture_checked<A: Air<Felt>>(air: &A) -> Result<CheckedAir, DescriptorError> {
    air::capture_air(air).map(CheckedAir::lower)
}

/// Capture `air`'s constraints into an existing [`GraphBuilder`].
///
/// Two evaluators captured into the same builder produce equal per-constraint root
/// ids iff their constraint expressions are structurally identical: hash-consing
/// canonicalizes both sides to their maximally-shared form. This is the primitive
/// behind structural drift tests.
///
/// # Panics
///
/// Panics if the AIR uses main, preprocessed, or aux row offsets greater than 1.
pub fn capture_into<A>(air: &A, builder: &mut GraphBuilder) -> CapturedConstraints
where
    A: Air<Felt>,
{
    lower_native(air::capture_air(air).expect("invalid authored relation"), builder).0
}

/// Capture a selected part of an AIR into an existing graph using the AIR's input layout.
///
/// `eval` supplies the assertions to capture. For example, evaluating only the ordinary lookup
/// adapter lets an analysis distinguish its assertions from the AIR's other extension constraints.
/// The same handwritten-source requirement and row-offset restrictions as [`capture_into`] apply.
pub fn capture_into_with(
    air: &impl Air<Felt>,
    builder: &mut GraphBuilder,
    eval: impl FnOnce(
        &Frame<'_, SymbolicSink<Felt, EF>>,
        Inputs<'_, SymbolicSink<Felt, EF>>,
        &mut SymbolicSink<Felt, EF>,
    ),
) -> CapturedConstraints {
    let capture = air::capture_from_spec(air.spec(), eval).expect("invalid authored relation");
    lower_native(capture, builder).0
}

pub(crate) fn lower_native(
    captured: air::Capture<Felt, EF>,
    builder: &mut GraphBuilder,
) -> (CapturedConstraints, AirDescriptor<Felt>) {
    let (descriptor, assertions) = captured.into_parts();
    let layout = descriptor.analysis().layout();
    let mut walker = Walker::new(builder);
    // Discover base nodes first to keep graph IDs and generated schedules stable.
    // The checked layout assigns each root exactly one position in the fold.
    let mut roots = vec![None; assertions.len()];
    for &index in layout.base_indices().iter().chain(layout.ext_indices()) {
        roots[index] = Some(match &assertions[index] {
            air::Assertion::Base(expr) => (Class::Base, walker.native_base_node(expr)),
            air::Assertion::Extension(expr) => (Class::Ext, walker.native_ext_node(expr)),
        });
    }
    let constraints = CapturedConstraints {
        roots: roots
            .into_iter()
            .map(|root| root.expect("validated assertion layout"))
            .collect(),
        naive_base: walker.naive_base,
        naive_ext: walker.naive_ext,
    };
    (constraints, descriptor)
}

/// Walks symbolic expression trees into the graph builder.
struct Walker<'a> {
    builder: &'a mut GraphBuilder,
    // Pointer memoization is scoped to one capture; graph interning defines structural identity.
    base_memo: HashMap<usize, NodeId>,
    ext_memo: HashMap<usize, NodeId>,
    naive_base: OpCounts,
    naive_ext: OpCounts,
}

impl<'a> Walker<'a> {
    fn new(builder: &'a mut GraphBuilder) -> Self {
        Self {
            builder,
            base_memo: HashMap::new(),
            ext_memo: HashMap::new(),
            naive_base: OpCounts::default(),
            naive_ext: OpCounts::default(),
        }
    }

    fn op(&mut self, class: Class, op: OpKind, x: NodeId, y: Option<NodeId>) -> NodeId {
        match class {
            Class::Base => self.naive_base.bump(op),
            Class::Ext => self.naive_ext.bump(op),
        }
        self.builder.op(class, op, x, y).0
    }

    fn native_base_child(&mut self, expression: &Arc<AirExpression<Felt>>) -> NodeId {
        let pointer = Arc::as_ptr(expression) as usize;
        if let Some(&id) = self.base_memo.get(&pointer) {
            return id;
        }
        let id = self.native_base_node(expression);
        self.base_memo.insert(pointer, id);
        id
    }

    fn native_base_node(&mut self, expression: &AirExpression<Felt>) -> NodeId {
        match expression {
            AirExpression::Leaf(leaf) => {
                let leaf = match leaf {
                    AirBaseLeaf::Input(input) => match *input {
                        BaseInput::Main { offset, index } => {
                            Leaf::Main { offset: offset.index(), index }
                        },
                        BaseInput::Preprocessed { offset, index } => {
                            Leaf::Preprocessed { offset: offset.index(), index }
                        },
                        BaseInput::Public(index) => Leaf::Public(index),
                        BaseInput::Periodic(index) => Leaf::Periodic(index),
                    },
                    AirBaseLeaf::IsFirstRow => Leaf::IsFirst,
                    AirBaseLeaf::IsLastRow => Leaf::IsLast,
                    AirBaseLeaf::IsTransition => Leaf::IsTransition,
                    AirBaseLeaf::Constant(value) => Leaf::BaseConst(value.as_canonical_u64()),
                };
                self.builder.leaf(leaf)
            },
            AirExpression::Add { x, y, .. } => {
                let (left, right) = (self.native_base_child(x), self.native_base_child(y));
                self.op(Class::Base, OpKind::Add, left, Some(right))
            },
            AirExpression::Sub { x, y, .. } => {
                let (left, right) = (self.native_base_child(x), self.native_base_child(y));
                self.op(Class::Base, OpKind::Sub, left, Some(right))
            },
            AirExpression::Mul { x, y, .. } => {
                let (left, right) = (self.native_base_child(x), self.native_base_child(y));
                self.op(Class::Base, OpKind::Mul, left, Some(right))
            },
            AirExpression::Neg { x, .. } => {
                let inner = self.native_base_child(x);
                self.op(Class::Base, OpKind::Neg, inner, None)
            },
        }
    }

    fn native_ext_child(&mut self, expression: &Arc<AirExpressionExt<Felt, EF>>) -> NodeId {
        let pointer = Arc::as_ptr(expression) as usize;
        if let Some(&id) = self.ext_memo.get(&pointer) {
            return id;
        }
        let id = self.native_ext_node(expression);
        self.ext_memo.insert(pointer, id);
        id
    }

    fn native_ext_node(&mut self, expression: &AirExpressionExt<Felt, EF>) -> NodeId {
        match expression {
            AirExpressionExt::Leaf(leaf) => match leaf {
                AirExtLeaf::Base(base) => {
                    let id = self.native_base_node(base);
                    self.builder.leaf(Leaf::ExtBase(id))
                },
                AirExtLeaf::Input(input) => {
                    let leaf = match *input {
                        AuxInput::Trace { offset, index } => {
                            Leaf::Aux { offset: offset.index(), index }
                        },
                        AuxInput::Challenge(index) => Leaf::Challenge(index),
                        AuxInput::Export(index) => Leaf::PermValue(index),
                    };
                    self.builder.leaf(leaf)
                },
                AirExtLeaf::ExtConstant(value) => {
                    let coefficients: &[Felt] = value.as_basis_coefficients_slice();
                    self.builder.leaf(Leaf::ExtConst([
                        coefficients[0].as_canonical_u64(),
                        coefficients[1].as_canonical_u64(),
                    ]))
                },
            },
            AirExpressionExt::Add { x, y, .. } => {
                let (left, right) = (self.native_ext_child(x), self.native_ext_child(y));
                self.op(Class::Ext, OpKind::Add, left, Some(right))
            },
            AirExpressionExt::Sub { x, y, .. } => {
                let (left, right) = (self.native_ext_child(x), self.native_ext_child(y));
                self.op(Class::Ext, OpKind::Sub, left, Some(right))
            },
            AirExpressionExt::Mul { x, y, .. } => {
                let (left, right) = (self.native_ext_child(x), self.native_ext_child(y));
                self.op(Class::Ext, OpKind::Mul, left, Some(right))
            },
            AirExpressionExt::Neg { x, .. } => {
                let inner = self.native_ext_child(x);
                self.op(Class::Ext, OpKind::Neg, inner, None)
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use air::{AirSpec, AssertionSink};

    use super::*;

    fn mixed() -> CheckedAir {
        let spec = AirSpec {
            main_width: 1,
            aux_width: 1,
            num_public_values: 0,
            num_challenges: 0,
            num_exports: 0,
            preprocessed: None,
            periodic_columns: Default::default(),
        };
        let capture = air::capture_from_spec::<Felt, EF>(spec, |frame, _, sink| {
            sink.assert_zero_ext(frame.aux.next[0].clone());
            sink.assert_zero(frame.main.current[0].clone());
        })
        .unwrap();
        CheckedAir::lower(capture)
    }

    #[test]
    #[should_panic(expected = "assertion layout mismatch at 1")]
    fn rejects_mismatched_layout_even_when_counts_agree() {
        let mut air = mixed();
        air.constraints.roots.swap(0, 1);
        air.check_lowering();
    }

    #[test]
    #[should_panic(expected = "invalid lowered input")]
    fn rejects_invalid_lowered_address() {
        let mut air = mixed();
        let mut builder = GraphBuilder::new();
        builder.leaf(Leaf::Main { offset: 0, index: 1 });
        builder.leaf(Leaf::Aux { offset: 1, index: 0 });
        air.graph = builder.freeze();
        air.check_lowering();
    }
}
