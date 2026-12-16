use alloc::vec::Vec;
use core::array;

use miden_core::{Felt, field::ExtensionField, utils::Matrix};
use miden_stark::{
    air::{AuxTrace, AuxTraceInputs},
    lookup::build_logup_aux_trace,
};

use super::{
    AUX_WIDTH, COL_ACT, COL_BORROW, COL_KAPPA_A, GAMMA_OFFSET, GAMMA_SLOTS, NUM_GAMMA,
    NUM_MAIN_COLS, NUM_Q_LIMBS, PERIOD, REG_ID, REG_S, ROW_A, ROW_B, ROW_C, ROW_P, ROW_Q, ROW_R,
    S_KEEP, TERM_CELL_KAPPA_C_SIGNED, UintMulAir,
};

pub(crate) fn build_aux<EF: ExtensionField<Felt>>(
    inputs: AuxTraceInputs<'_, Felt, EF>,
) -> AuxTrace<EF> {
    let main = inputs.main;
    let challenges = inputs.challenges;
    let mut aux = build_logup_aux_trace(&UintMulAir, inputs);
    let n = main.height();
    let beta = challenges[1];

    // β⁰..β³¹ + the γ slot weights (mirroring the AIR's).
    let mut bp = [EF::ZERO; NUM_GAMMA + 1];
    bp[0] = EF::ONE;
    for i in 1..NUM_GAMMA + 1 {
        bp[i] = bp[i - 1] * beta;
    }
    let t16 = Felt::from(1u32 << 16);
    let x_minus_t = beta - t16;
    let offset = Felt::from(GAMMA_OFFSET);
    let slot_weight = |s: usize| -> EF {
        let w = x_minus_t * bp[s / 2];
        if s % 2 == 1 { w * t16 } else { w }
    };
    // Per row-role: the hosted γ slots (slot index, cell).
    let slots_by_row: [Vec<(usize, usize)>; PERIOD] = {
        let mut by_row: [Vec<(usize, usize)>; PERIOD] = array::from_fn(|_| Vec::new());
        for (s, &(row, cell)) in GAMMA_SLOTS.iter().enumerate() {
            by_row[row].push((s, cell));
        }
        by_row
    };

    // Fill the existing `id` and `S` suffix in place, before each row's updates.
    // The declared lookup prefix and normalized export are independent of these registers.
    let mut id = EF::ZERO;
    let mut s_reg = EF::ZERO;
    for r in 0..n {
        aux.columns.values[r * AUX_WIDTH + REG_ID] = id;
        aux.columns.values[r * AUX_WIDTH + REG_S] = s_reg;

        let cell = |c: usize| -> Felt { main.values[r * NUM_MAIN_COLS + c] };
        let row_kind = r % PERIOD;
        let kappa_a = cell(COL_KAPPA_A);
        let act = cell(COL_ACT);

        let full16_sum = (0..16).fold(EF::ZERO, |acc, i| acc + bp[i] * cell(i));
        let full_q_sum = (0..NUM_Q_LIMBS).fold(EF::ZERO, |acc, i| acc + bp[i] * cell(i));
        let val_sum = (0..8).fold(EF::ZERO, |acc, m| acc + bp[2 * m] * cell(m));

        let role_contrib: EF = match row_kind {
            _ if row_kind == ROW_B => s_reg * full16_sum,
            // +borrow·(bound(β)+1); the +1 of p = bound + 1 rides β⁰.
            _ if row_kind == ROW_P => {
                let borrow = main.values[r * NUM_MAIN_COLS + COL_BORROW];
                (full16_sum + EF::ONE) * borrow
            },
            _ if row_kind == ROW_Q => -((s_reg + EF::ONE) * full_q_sum),
            _ if row_kind == ROW_R => -val_sum,
            _ if row_kind == ROW_C => {
                let kappa_c_signed = main.values[r * NUM_MAIN_COLS + TERM_CELL_KAPPA_C_SIGNED];
                val_sum * kappa_c_signed
            },
            _ => EF::ZERO,
        };
        let gamma_contrib: EF = slots_by_row[row_kind].iter().fold(EF::ZERO, |acc, &(s, c)| {
            let v = if s % 2 == 0 { cell(c) - act * offset } else { cell(c) };
            acc + slot_weight(s) * v
        });
        id += role_contrib + gamma_contrib;

        let build: EF = match row_kind {
            _ if row_kind == ROW_A => full16_sum * kappa_a,
            _ if row_kind == ROW_P => full16_sum,
            _ => EF::ZERO,
        };
        let keep = Felt::from(S_KEEP[row_kind] as u32);
        s_reg = s_reg * keep + build;
    }

    aux
}
