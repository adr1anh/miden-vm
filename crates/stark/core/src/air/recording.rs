//! Import a recording from kernels which still implement the upstream builder interface.
//! Preserve DAG sharing, operand order and the cached diagnostic degrees exactly.
use alloc::{collections::BTreeMap, sync::Arc, vec};

use p3_air::symbolic::{self as p3, BaseEntry, ExtEntry, SymbolicAirBuilder};
use p3_field::{ExtensionField, Field};

use super::{
    AirSpec, Assertion, RawCapture,
    native::{AuxInput, BaseInput, BaseLeaf, ExtLeaf, RowOffset, SymbolicExpr},
};

type Memo<A, B> = BTreeMap<*const p3::SymbolicExpr<A>, Arc<SymbolicExpr<B>>>;

fn translate<A, B>(
    value: &p3::SymbolicExpr<A>,
    memo: &mut Memo<A, B>,
    leaf: &mut impl FnMut(&A) -> B,
) -> SymbolicExpr<B> {
    let mut child = |node: &Arc<p3::SymbolicExpr<A>>| {
        let ptr = Arc::as_ptr(node);
        if let Some(value) = memo.get(&ptr) {
            return value.clone();
        }
        let value = Arc::new(translate(node, memo, leaf));
        memo.insert(ptr, value.clone());
        value
    };
    use p3::SymbolicExpr as Expr;
    match value {
        Expr::Leaf(v) => SymbolicExpr::Leaf(leaf(v)),
        Expr::Add { x, y, degree_multiple } => SymbolicExpr::Add {
            x: child(x),
            y: child(y),
            degree_multiple: *degree_multiple,
        },
        Expr::Sub { x, y, degree_multiple } => SymbolicExpr::Sub {
            x: child(x),
            y: child(y),
            degree_multiple: *degree_multiple,
        },
        Expr::Mul { x, y, degree_multiple } => SymbolicExpr::Mul {
            x: child(x),
            y: child(y),
            degree_multiple: *degree_multiple,
        },
        Expr::Neg { x, degree_multiple } => SymbolicExpr::Neg {
            x: child(x),
            degree_multiple: *degree_multiple,
        },
    }
}

fn row(offset: usize) -> RowOffset {
    match offset {
        0 => RowOffset::Current,
        1 => RowOffset::Next,
        _ => panic!("unsupported AIR row offset {offset}"),
    }
}

fn base<F: Field>(leaf: &p3::BaseLeaf<F>) -> BaseLeaf<F> {
    match leaf {
        p3::BaseLeaf::Variable(v) => BaseLeaf::Input(match v.entry {
            BaseEntry::Main { offset } => BaseInput::Main { offset: row(offset), index: v.index },
            BaseEntry::Preprocessed { offset } => {
                BaseInput::Preprocessed { offset: row(offset), index: v.index }
            },
            BaseEntry::Public => BaseInput::Public(v.index),
            BaseEntry::Periodic => BaseInput::Periodic(v.index),
        }),
        p3::BaseLeaf::IsFirstRow => BaseLeaf::IsFirstRow,
        p3::BaseLeaf::IsLastRow => BaseLeaf::IsLastRow,
        p3::BaseLeaf::IsTransition => BaseLeaf::IsTransition,
        p3::BaseLeaf::Constant(c) => BaseLeaf::Constant(*c),
    }
}

pub(super) fn import<F: Field, EF: ExtensionField<F>>(
    spec: AirSpec<'_, F>,
    builder: &SymbolicAirBuilder<F, EF>,
) -> RawCapture<F, EF> {
    let layout = builder.constraint_layout();
    let mut bases = Memo::new();
    let mut exts = Memo::new();
    let total = layout.base_indices.len() + layout.ext_indices.len();
    let mut assertions = vec![None; total];
    for (i, expr) in layout.base_indices.into_iter().zip(builder.base_constraints()) {
        assertions[i] = Some(Assertion::Base(translate(&expr, &mut bases, &mut base)));
    }
    for (i, expr) in layout.ext_indices.into_iter().zip(builder.extension_constraints()) {
        assertions[i] =
            Some(Assertion::Extension(translate(&expr, &mut exts, &mut |leaf| match leaf {
                p3::ExtLeaf::Base(b) => ExtLeaf::Base(translate(b, &mut bases, &mut base)),
                p3::ExtLeaf::ExtConstant(c) => ExtLeaf::ExtConstant(*c),
                p3::ExtLeaf::ExtVariable(v) => ExtLeaf::Input(match v.entry {
                    ExtEntry::Permutation { offset } => {
                        AuxInput::Trace { offset: row(offset), index: v.index }
                    },
                    ExtEntry::Challenge => AuxInput::Challenge(v.index),
                    ExtEntry::PermutationValue => AuxInput::Export(v.index),
                }),
            })));
    }
    RawCapture {
        spec: spec.into_owned(),
        assertions: assertions.into_iter().map(|v| v.expect("missing assertion")).collect(),
        labels: vec![None; total],
    }
}
