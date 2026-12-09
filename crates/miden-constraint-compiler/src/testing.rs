//! Shared reference oracles for generated evaluator tests.

use std::collections::HashMap;

use miden_core::{Felt, field::QuadFelt};
use miden_crypto::field::{Algebra, BasedVectorSpace, PrimeCharacteristicRing};
use miden_stark::air::{self, AirKernel};
use p3_field::{PackedField, PackedValue};

use crate::ir::{Class, Graph, Leaf, Node, OpKind};

/// Degree of every assertion in each class, independently of the optimizer IR.
pub fn constraint_degrees<A: AirKernel<Felt>>(air: &A) -> [Vec<usize>; 2] {
    let captured = air::record_kernel::<Felt, QuadFelt>(air).expect("valid AIR capture");
    let mut classes = [Vec::new(), Vec::new()];
    for assertion in captured.assertions() {
        match assertion {
            air::Assertion::Base(expression) => classes[0].push(expression.degree_multiple()),
            air::Assertion::Extension(expression) => classes[1].push(expression.degree_multiple()),
        }
    }
    classes
}

/// Canonical id per node: a second hash-cons pass with `Add`/`Mul` children
/// sorted, so two nodes get equal canonical ids iff their subgraphs are
/// structurally identical modulo commutative operand order.
pub fn canonical_ids(graph: &Graph) -> Vec<usize> {
    #[derive(PartialEq, Eq, Hash)]
    enum Key {
        Leaf(Leaf),
        Lift(usize),
        Op(Class, OpKind, usize, Option<usize>),
    }
    let mut interner: HashMap<Key, usize> = HashMap::new();
    let mut canon: Vec<usize> = Vec::with_capacity(graph.len());
    for (_, node) in graph.iter() {
        let key = match node {
            Node::Leaf(Leaf::ExtBase(inner)) => Key::Lift(canon[inner.index()]),
            Node::Leaf(leaf) => Key::Leaf(leaf),
            Node::Op { class, op, x, y } => {
                let a = canon[x.index()];
                let b = y.map(|y| canon[y.index()]);
                match (op, b) {
                    (OpKind::Add | OpKind::Mul, Some(b)) => {
                        Key::Op(class, op, a.min(b), Some(a.max(b)))
                    },
                    _ => Key::Op(class, op, a, b),
                }
            },
        };
        let next = interner.len();
        canon.push(*interner.entry(key).or_insert(next));
    }
    canon
}

/// Evaluate every node of `graph`, assigning each leaf a value derived from its
/// content and `seed` (so identical leaves in different graphs agree), with
/// constants evaluating to themselves. Base values live embedded in `QuadFelt`;
/// the algebra is exact either way.
pub fn eval_graph(graph: &Graph, seed: u64) -> Vec<QuadFelt> {
    eval_graph_with(graph, |leaf| leaf_value(seed, leaf))
}

fn eval_graph_with(graph: &Graph, mut leaf_value: impl FnMut(Leaf) -> QuadFelt) -> Vec<QuadFelt> {
    let mut values: Vec<QuadFelt> = Vec::with_capacity(graph.len());
    for (_, node) in graph.iter() {
        let value = match node {
            Node::Leaf(Leaf::ExtBase(inner)) => values[inner.index()],
            Node::Leaf(leaf) => leaf_value(leaf),
            Node::Op { op, x, y, .. } => {
                let xv = values[x.index()];
                match (op, y) {
                    (OpKind::Add, Some(y)) => xv + values[y.index()],
                    (OpKind::Sub, Some(y)) => xv - values[y.index()],
                    (OpKind::Mul, Some(y)) => xv * values[y.index()],
                    (OpKind::Neg, None) => -xv,
                    _ => unreachable!("op arity is enforced by the graph builder"),
                }
            },
        };
        values.push(value);
    }
    values
}

fn leaf_value(seed: u64, leaf: Leaf) -> QuadFelt {
    let base = |tag: u64, a: u64| QuadFelt::from(Felt::from_u64(mix(seed, tag, a, 0)));
    let ext = |tag: u64, a: u64| quad(mix(seed, tag, a, 0), mix(seed, tag, a, 1));
    // One tag per leaf kind; windowed inputs use one per row offset.
    match leaf {
        Leaf::Preprocessed { offset, index } => base(12 + offset as u64, index as u64),
        Leaf::Main { offset, index } => base(1 + offset as u64, index as u64),
        Leaf::Public(i) => base(3, i as u64),
        Leaf::Periodic(i) => base(4, i as u64),
        Leaf::IsFirst => base(5, 0),
        Leaf::IsLast => base(6, 0),
        Leaf::IsTransition => base(7, 0),
        Leaf::BaseConst(c) => QuadFelt::from(Felt::from_u64(c)),
        Leaf::Aux { offset, index } => ext(8 + offset as u64, index as u64),
        Leaf::Challenge(i) => ext(10, i as u64),
        Leaf::PermValue(i) => ext(11, i as u64),
        Leaf::ExtConst([c0, c1]) => quad(c0, c1),
        Leaf::ExtBase(_) => unreachable!("handled in eval_graph"),
    }
}

fn quad(c0: u64, c1: u64) -> QuadFelt {
    let coeffs = [Felt::from_u64(c0), Felt::from_u64(c1)];
    <QuadFelt as BasedVectorSpace<Felt>>::from_basis_coefficients_slice(&coeffs)
        .expect("two coefficients form a QuadFelt")
}

/// splitmix64-style mixer over a packed leaf key.
fn mix(seed: u64, tag: u64, a: u64, b: u64) -> u64 {
    let mut x = seed
        .wrapping_add(tag.wrapping_mul(0x9e3779b97f4a7c15))
        .wrapping_add(a.wrapping_mul(0xbf58476d1ce4e5b9))
        .wrapping_add(b.wrapping_mul(0x94d049bb133111eb));
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

/// Concrete full-field inputs shared by scalar and packed evaluator checks and timing.
/// Lane `i` uses `seed + i`, with scalar public values shared across lanes. Selectors and
/// limb columns deliberately need not be valid trace values.
pub struct EvaluationInputs<P, PE> {
    main: [Vec<P>; 2],
    preprocessed: [Vec<P>; 2],
    aux: [Vec<PE>; 2],
    public: Vec<P>,
    periodic: Vec<P>,
    challenges: Vec<PE>,
    values: Vec<PE>,
    selectors: [P; 3],
}

impl<P, PE> EvaluationInputs<P, PE>
where
    P: PackedField<Scalar = Felt>,
    PE: Algebra<P> + Algebra<QuadFelt> + BasedVectorSpace<P> + Copy + Send + Sync,
{
    pub fn new(spec: &air::AirSpec<'_, Felt>, seed: u64) -> Self {
        let base = |leaf| {
            P::from_fn(|lane| {
                leaf_value(seed.wrapping_add(lane as u64), leaf).as_basis_coefficients_slice()[0]
            })
        };
        let ext = |leaf| {
            PE::from_basis_coefficients_fn(|coefficient| {
                P::from_fn(|lane| {
                    leaf_value(seed.wrapping_add(lane as u64), leaf).as_basis_coefficients_slice()
                        [coefficient]
                })
            })
        };
        Self {
            main: core::array::from_fn(|offset| {
                (0..spec.main_width).map(|index| base(Leaf::Main { offset, index })).collect()
            }),
            preprocessed: core::array::from_fn(|offset| {
                (0..spec.preprocessed_width())
                    .map(|index| base(Leaf::Preprocessed { offset, index }))
                    .collect()
            }),
            aux: core::array::from_fn(|offset| {
                (0..spec.aux_width).map(|index| ext(Leaf::Aux { offset, index })).collect()
            }),
            public: (0..spec.num_public_values)
                .map(|index| {
                    P::broadcast(
                        leaf_value(seed, Leaf::Public(index)).as_basis_coefficients_slice()[0],
                    )
                })
                .collect(),
            periodic: (0..spec.periodic_columns.len())
                .map(|index| base(Leaf::Periodic(index)))
                .collect(),
            challenges: (0..spec.num_challenges).map(|index| ext(Leaf::Challenge(index))).collect(),
            values: (0..spec.num_exports).map(|index| ext(Leaf::PermValue(index))).collect(),
            selectors: [base(Leaf::IsFirst), base(Leaf::IsLast), base(Leaf::IsTransition)],
        }
    }

    fn frame(&self) -> air::AirFrame<'_, P, PE> {
        air::AirFrame {
            main: air::Rows {
                current: &self.main[0],
                next: &self.main[1],
            },
            preprocessed: air::Rows {
                current: &self.preprocessed[0],
                next: &self.preprocessed[1],
            },
            aux: air::Rows {
                current: &self.aux[0],
                next: &self.aux[1],
            },
            periodic: &self.periodic,
            selectors: air::Selectors {
                first: self.selectors[0],
                last: self.selectors[1],
                transition: self.selectors[2],
            },
        }
    }

    fn uniforms(&self) -> air::UniformInputs<'_, P, PE> {
        air::UniformInputs {
            public_values: &self.public,
            challenges: &self.challenges,
            exports: &self.values,
        }
    }
}

/// Concrete assertions retain their class and emission order independently of the graph.
enum Value<P, PE> {
    Base(P),
    Ext(PE),
}

struct EvaluationBuilder<P, PE>(Vec<Value<P, PE>>);

impl<P, PE> air::AssertionSink for EvaluationBuilder<P, PE>
where
    P: PackedField<Scalar = Felt>,
    PE: Algebra<P>,
{
    type F = Felt;
    type Expr = P;
    type ExtExpr = PE;

    fn emit_base(&mut self, value: P) {
        self.0.push(Value::Base(value));
    }

    fn emit_ext(&mut self, value: PE) {
        self.0.push(Value::Ext(value));
    }
}

/// Compare scalar/SIMD evaluations with independently captured graph values,
/// including global assertion order and class. Packed lanes receive distinct full-field inputs.
pub fn assert_concrete_evaluation<A: AirKernel<Felt>>(
    air: &A,
    graph: &Graph,
    captured: &crate::ir::CapturedConstraints,
    seed: u64,
) {
    type P = <Felt as miden_crypto::field::Field>::Packing;
    type PE = <QuadFelt as miden_crypto::field::ExtensionField<Felt>>::ExtensionPacking;
    let spec = air.kernel_spec();
    let scalar_inputs = EvaluationInputs::<Felt, QuadFelt>::new(&spec, seed);
    let packed_inputs = EvaluationInputs::<P, PE>::new(&spec, seed);
    let mut scalar = EvaluationBuilder(Vec::new());
    let uniforms = scalar_inputs.uniforms();
    air::EvaluationSession::bind(air, uniforms).eval(&scalar_inputs.frame(), &mut scalar);
    let mut packed = EvaluationBuilder(Vec::new());
    let uniforms = packed_inputs.uniforms();
    air::EvaluationSession::bind(air, uniforms).eval(&packed_inputs.frame(), &mut packed);
    assert_eq!(scalar.0.len(), captured.roots.len());
    assert_eq!(packed.0.len(), captured.roots.len());
    for lane in 0..P::WIDTH {
        let oracle = eval_graph_with(graph, |leaf| {
            // Public values are shared scalar inputs across the SIMD lanes.
            let leaf_seed = if matches!(leaf, Leaf::Public(_)) {
                seed
            } else {
                seed.wrapping_add(lane as u64)
            };
            leaf_value(leaf_seed, leaf)
        });
        for (index, &(class, root)) in captured.roots.iter().enumerate() {
            let expected = oracle[root.index()];
            match (class, &scalar.0[index], &packed.0[index]) {
                (Class::Base, Value::Base(scalar), Value::Base(packed)) => {
                    assert_eq!(
                        QuadFelt::from(packed.as_slice()[lane]),
                        expected,
                        "base assertion {index}, lane {lane}"
                    );
                    if lane == 0 {
                        assert_eq!(QuadFelt::from(*scalar), expected);
                    }
                },
                (Class::Ext, Value::Ext(scalar), Value::Ext(packed)) => {
                    let actual = QuadFelt::from_basis_coefficients_fn(|coefficient| {
                        <PE as BasedVectorSpace<P>>::as_basis_coefficients_slice(packed)
                            [coefficient]
                            .as_slice()[lane]
                    });
                    assert_eq!(actual, expected, "extension assertion {index}, lane {lane}");
                    if lane == 0 {
                        assert_eq!(*scalar, expected);
                    }
                },
                _ => panic!("assertion class mismatch at {index}"),
            }
        }
    }
}

/// Times scalar and packed row evaluation with prepared data and reused input/output allocations.
/// Build in release mode; preparation, input generation and graph capture are outside the timer.
pub fn time_evaluation<A: AirKernel<Felt>>(air: &A, iterations: usize) -> [std::time::Duration; 2] {
    fn measure<A, P, PE>(air: &A, iterations: usize) -> std::time::Duration
    where
        A: AirKernel<Felt>,
        P: PackedField<Scalar = Felt>,
        PE: Algebra<P> + Algebra<QuadFelt> + BasedVectorSpace<P> + Copy + Send + Sync,
    {
        let inputs = EvaluationInputs::<P, PE>::new(&air.kernel_spec(), 0x243f6a8885a308d3);
        let mut builder = EvaluationBuilder(Vec::new());
        let frame = inputs.frame();
        let uniforms = inputs.uniforms();
        let session = air::EvaluationSession::bind(air, uniforms);
        session.eval(&frame, &mut builder);
        let start = std::time::Instant::now();
        for _ in 0..iterations {
            builder.0.clear();
            session.eval(std::hint::black_box(&frame), &mut builder);
            std::hint::black_box(&builder.0);
        }
        start.elapsed()
    }
    [
        measure::<A, Felt, QuadFelt>(air, iterations),
        measure::<
            A,
            <Felt as miden_crypto::field::Field>::Packing,
            <QuadFelt as miden_crypto::field::ExtensionField<Felt>>::ExtensionPacking,
        >(air, iterations),
    ]
}

/// Observe an executable kernel for comparison with the independent authored graph.
pub fn record_into(
    air: &impl AirKernel<Felt>,
    graph: &mut crate::ir::GraphBuilder,
) -> crate::ir::CapturedConstraints {
    crate::ir::capture::lower_native(
        air::record_kernel(air).expect("valid executable kernel"),
        graph,
    )
    .0
}
