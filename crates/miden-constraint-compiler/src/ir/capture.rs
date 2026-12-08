//! Symbolic capture: run an AIR's `eval` against a recording builder and intern the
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
    self, AirDescriptor, AirKernel, DescriptorError,
    native::{
        AuxInput, BaseInput, BaseLeaf as AirBaseLeaf, ExtLeaf as AirExtLeaf,
        SymbolicExpression as AirExpression, SymbolicExpressionExt as AirExpressionExt,
    },
    symbolic::SymbolicAirBuilder,
};

use super::{
    analyze::OpCounts,
    graph::{Class, Graph, GraphBuilder, Leaf, NodeId, OpKind},
};

type EF = QuadFelt;

/// The constraints of one captured AIR: per-constraint graph roots in assertion
/// (layout-local) order, their global constraint indices, and walk statistics.
#[derive(Debug)]
pub struct CapturedConstraints {
    /// Base constraint roots, in assertion (layout-local) order.
    pub base_roots: Vec<NodeId>,
    /// Ext constraint roots, in assertion (layout-local) order.
    pub ext_roots: Vec<NodeId>,
    /// Global constraint index of each base root (from the AIR's constraint layout).
    pub base_global_indices: Vec<usize>,
    /// Global constraint index of each ext root (from the AIR's constraint layout).
    pub ext_global_indices: Vec<usize>,
    /// Base ops as executed by the hand-written eval (subtrees shared by `Arc`
    /// counted once); the gap to [`super::op_counts`] on the graph is the sharing
    /// recovered by CSE.
    pub naive_base: OpCounts,
    /// Ext ops as executed by the hand-written eval (see [`Self::naive_base`]).
    pub naive_ext: OpCounts,
}

impl CapturedConstraints {
    /// Replay assertions in the order that assigns their powers of the folding challenge.
    ///
    /// The class belongs to the assertion. An extension assertion can use a base-valued
    /// expression, and repeated roots must retain every position in the fold.
    ///
    /// # Panics
    ///
    /// Panics if roots and indices are not paired or the two classes' indices do not
    /// partition the full range of assertion positions.
    pub fn ordered_roots(&self) -> impl ExactSizeIterator<Item = (Class, NodeId)> {
        let total = self.base_roots.len() + self.ext_roots.len();
        let mut ordered = vec![None; total];
        for (class, roots, indices) in [
            (Class::Base, &self.base_roots, &self.base_global_indices),
            (Class::Ext, &self.ext_roots, &self.ext_global_indices),
        ] {
            assert_eq!(roots.len(), indices.len(), "missing {class:?} root or index");
            for (&root, &global) in roots.iter().zip(indices) {
                assert!(
                    global < total,
                    "global constraint index {global} out of range ({total} constraints)"
                );
                assert!(ordered[global].is_none(), "duplicate global constraint index {global}");
                ordered[global] = Some((class, root));
            }
        }
        // Each of the `total` roots was assigned a distinct position in 0..total.
        ordered
            .into_iter()
            .map(|entry| entry.expect("every global constraint index is assigned"))
    }
}

/// Capture `air`'s constraints into a fresh graph.
///
/// See [`capture_into`] for semantics and panics.
pub fn capture<A>(air: &A) -> (Graph, CapturedConstraints)
where
    A: AirKernel<Felt, EF>,
{
    let (graph, constraints, _) = capture_checked(air).expect("invalid authored relation");
    (graph, constraints)
}

/// Derive compiler input and checked metadata from the same ordered assertions.
pub fn capture_checked<A: AirKernel<Felt, EF>>(
    air: &A,
) -> Result<(Graph, CapturedConstraints, AirDescriptor<Felt>), DescriptorError> {
    let mut builder = GraphBuilder::new();
    let (constraints, descriptor) = lower_native(air.capture::<EF>()?, &mut builder);
    Ok((builder.freeze(), constraints, descriptor))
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
    A: AirKernel<Felt, EF>,
{
    lower_native(air.capture::<EF>().expect("invalid authored relation"), builder).0
}

/// Capture a selected part of an AIR into an existing graph using the AIR's input layout.
///
/// `eval` supplies the assertions to capture. For example, evaluating only the ordinary lookup
/// adapter lets an analysis distinguish its assertions from the AIR's other extension constraints.
/// The same handwritten-source requirement and row-offset restrictions as [`capture_into`] apply.
pub fn capture_into_with<A>(
    air: &A,
    builder: &mut GraphBuilder,
    eval: impl FnOnce(&mut SymbolicAirBuilder<Felt, EF>),
) -> CapturedConstraints
where
    A: AirKernel<Felt, EF>,
{
    record(air, builder, eval).expect("invalid authored relation").0
}

fn record<A: AirKernel<Felt, EF>>(
    air: &A,
    builder: &mut GraphBuilder,
    eval: impl FnOnce(&mut SymbolicAirBuilder<Felt, EF>),
) -> Result<(CapturedConstraints, AirDescriptor<Felt>), DescriptorError> {
    let spec = air.spec();
    spec.validate()?;
    let mut symbolic = SymbolicAirBuilder::<Felt, EF>::new(spec.layout());
    eval(&mut symbolic);
    let capture = air::capture_recording(spec, &symbolic)?;
    Ok(lower_native(capture, builder))
}

fn lower_native(
    captured: air::Capture<Felt, EF>,
    builder: &mut GraphBuilder,
) -> (CapturedConstraints, AirDescriptor<Felt>) {
    let air::Capture { descriptor, assertions } = captured;
    let layout = descriptor.analysis().layout();
    let mut walker = Walker::new(builder);
    // Preserve the legacy graph's discovery convention separately from assertion emission order.
    // Repeated and zero roots retain their individual global positions through this layout.
    let base_roots = layout
        .base_indices()
        .iter()
        .map(|&index| {
            let air::Assertion::Base(expression) = &assertions[index] else {
                unreachable!("validated capture class/layout mismatch")
            };
            walker.native_base_node(expression)
        })
        .collect();
    let ext_roots = layout
        .ext_indices()
        .iter()
        .map(|&index| {
            let air::Assertion::Extension(expression) = &assertions[index] else {
                unreachable!("validated capture class/layout mismatch")
            };
            walker.native_ext_node(expression)
        })
        .collect();
    let constraints = CapturedConstraints {
        base_roots,
        ext_roots,
        base_global_indices: layout.base_indices().to_vec(),
        ext_global_indices: layout.ext_indices().to_vec(),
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
