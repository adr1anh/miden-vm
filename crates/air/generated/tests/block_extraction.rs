//! Check the one row whose successor changes when an original-height block is extracted.

use std::borrow::{Borrow, BorrowMut};

use miden_air_definitions::vm::{AIRS, BaseAir, ChipletCols, CoreCols, Felt, LiftedAir, MidenAir};
use miden_constraint_compiler::ir::{Graph, Leaf, Node, OpKind, capture};
use miden_core::{
    field::{PrimeCharacteristicRing, QuadFelt},
    operations::opcodes,
};

/// Constant-fold the final row symbolically. `Local` includes all unconstrained values of the
/// current row, verifier-known inputs, and values fixed across block starts. `Successor`
/// includes every unpinned value in the replacement first row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    Constant(Felt),
    Local,
    Successor,
}

impl Value {
    fn combine(self, op: OpKind, rhs: Self) -> Self {
        use Value::*;
        match (op, self, rhs) {
            (OpKind::Neg, Constant(a), _) => Constant(-a),
            (OpKind::Neg, a, _) => a,
            (OpKind::Add, Constant(a), Constant(b)) => Constant(a + b),
            (OpKind::Sub, Constant(a), Constant(b)) => Constant(a - b),
            (OpKind::Mul, Constant(a), Constant(b)) => Constant(a * b),
            (OpKind::Mul, Constant(a), _) | (OpKind::Mul, _, Constant(a)) if a == Felt::ZERO => {
                Constant(Felt::ZERO)
            },
            (_, Successor, _) | (_, _, Successor) => Successor,
            _ => Local,
        }
    }
}

#[test]
fn every_opted_in_air_can_close_a_block_onto_its_own_first_row() {
    use Value::{Constant, Local, Successor};

    for air in AIRS {
        let generated = miden_air::vm::MidenAir(air);
        let supported = LiftedAir::<Felt, QuadFelt>::supports_physical_lift(&generated);
        assert_eq!(supported, air != MidenAir::EidosCompression);
        if !supported {
            continue;
        }
        let mut last = vec![Local; air.width()];
        let mut first = vec![Successor; air.width()];
        match air {
            MidenAir::Core => {
                // HALT, the opcode reduction equations, inactive batch encoding and stack bounds.
                let end: &mut CoreCols<Value> = last.as_mut_slice().borrow_mut();
                end.decoder.op_bits =
                    core::array::from_fn(|i| Constant(Felt::from_u8((opcodes::HALT >> i) & 1)));
                end.decoder.extra = [Constant(Felt::ZERO), Constant(Felt::ONE)];
                end.decoder.in_span = Constant(Felt::ZERO);
                end.decoder.addr = Constant(Felt::ZERO);
                end.decoder.full_batch = Constant(Felt::ZERO);
                end.decoder.batch_size_code = Constant(Felt::ZERO);
                end.stack.b0 = Constant(Felt::from_u8(16));
                end.stack.b1 = Constant(Felt::ZERO);
                let start: &mut CoreCols<Value> = first.as_mut_slice().borrow_mut();
                start.system.clk = Constant(Felt::ZERO);
                start.system.ctx = Constant(Felt::ZERO);
                start.system.fn_hash.fill(Constant(Felt::ZERO));
                start.decoder.in_span = Constant(Felt::ZERO);
                start.stack.top.fill(Local); // bound to the same public stack inputs at every start
                start.stack.b0 = Constant(Felt::from_u8(16));
                start.stack.b1 = Constant(Felt::ZERO);
            },
            MidenAir::Chiplets => {
                // Terminal padding `11111`; controller Merkle metadata is zero outside its section
                // when its s0 cell is one. The controller starts at address one.
                let indices = (0..air.width()).collect::<Vec<_>>();
                let chiplet: &ChipletCols<usize> = indices.as_slice().borrow();
                let controller = chiplet.controller_cols();
                last[..5].fill(Constant(Felt::ONE));
                last[controller.merkle_or_padding] = Constant(Felt::ZERO);
                first[0] = Constant(Felt::ZERO);
                first[controller.s0] = Constant(Felt::ONE);
                first[controller.addr] = Constant(Felt::ONE);
            },
            MidenAir::And8Lookup => {},
            MidenAir::EidosCompression => unreachable!(),
        }
        let (graph, constraints) = capture(&air);
        let periodic = air.periodic_columns();
        let evaluate = |first: &[Value]| terminal_values(&graph, &last, first, &periodic);
        let values = evaluate(&first);
        // A valid controller first row is either a hash start (no Merkle flag), or a Merkle
        // start (the first-row constraint sets its start marker). The reverse continuation
        // gate vanishes in both cases. Require a common zero in every such branch.
        let controller_cases = (air == MidenAir::Chiplets).then(|| {
            let indices = (0..air.width()).collect::<Vec<_>>();
            let chiplet: &ChipletCols<usize> = indices.as_slice().borrow();
            let controller = chiplet.controller_cols();
            let mut hash = first.clone();
            hash[controller.merkle_or_padding] = Constant(Felt::ZERO);
            first[controller.merkle_is_start()] = Constant(Felt::ONE);
            [evaluate(&hash), evaluate(&first)]
        });
        for (root, index) in constraints
            .base_roots
            .iter()
            .zip(&constraints.base_global_indices)
            .chain(constraints.ext_roots.iter().zip(&constraints.ext_global_indices))
        {
            if values[root.index()] == Successor {
                assert!(
                    controller_cases.as_ref().is_some_and(|cases| {
                        cases.iter().all(|case| case[root.index()] == Constant(Felt::ZERO))
                    }),
                    "{air:?} constraint {index} reads an unpinned successor at the block boundary"
                );
            }
        }
    }
}

fn terminal_values(
    graph: &Graph,
    last: &[Value],
    first: &[Value],
    periodic: &[Vec<Felt>],
) -> Vec<Value> {
    use Value::{Constant, Local, Successor};
    let mut values: Vec<Value> = Vec::with_capacity(graph.len());
    for (_, node) in graph.iter() {
        values.push(match node {
            Node::Leaf(Leaf::IsFirst | Leaf::IsTransition) => Constant(Felt::ZERO),
            Node::Leaf(Leaf::BaseConst(x) | Leaf::ExtConst([x, 0])) => Constant(Felt::from_u64(x)),
            Node::Leaf(Leaf::ExtBase(x)) => values[x.index()],
            Node::Leaf(Leaf::Periodic(i)) => Constant(*periodic[i].last().unwrap()),
            Node::Leaf(Leaf::Main { offset: 0, index }) => last[index],
            Node::Leaf(Leaf::Main { offset: 1, index }) => first[index],
            // All supported AIRs anchor the LogUp accumulator at zero on the first row.
            Node::Leaf(Leaf::Aux { offset: 1, index: 0 }) => Constant(Felt::ZERO),
            Node::Leaf(Leaf::Aux { offset: 1, .. }) => Successor,
            Node::Leaf(_) => Local,
            Node::Op { op, x, y, .. } => {
                values[x.index()].combine(op, y.map_or(Local, |id| values[id.index()]))
            },
        });
    }
    values
}
