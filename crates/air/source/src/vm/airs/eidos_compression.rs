//! Authored Eidos compression AIR constraints and lookup bindings.

use alloc::vec::Vec;
use core::borrow::Borrow;

use miden_core::{Felt, field::ExtensionField};
use miden_stark::{
    air,
    air::{ReductionError, WindowAccess},
    lookup::{BoundaryBuilder, Challenges, ConstraintLookupBuilder},
};

use super::{MidenAir, MidenAirBuilder};
use crate::vm::{
    constraints::eidos_compression::{
        EidosCompressionCols, NUM_COLS as NUM_EIDOS_COMPRESSION_COLS,
        constraints::{
            enforce_footer_rows, enforce_fused_rows, enforce_inactive_footer_input_aux,
            enforce_inactive_footer_output_aux,
        },
        layout::{AUX_COLS, AUX_REGISTER_COL},
        lookup::{
            EIDOS_COMPRESSION_LOOKUP_COLUMN_SHAPE, EidosCompressionLookupBuilder,
            emit_lookup_columns,
        },
        periodic::get_periodic_column_values,
        selectors::EidosCompressionSelectors,
    },
    logup::{BusId, MIDEN_MAX_MESSAGE_WIDTH},
};

// EIDOS COMPRESSION AIR
// ================================================================================================

/// Standalone Eidos compression AIR.
#[derive(Copy, Clone, Debug, Default)]
pub struct EidosCompressionAir;

impl crate::equations::Equations for EidosCompressionAir {
    fn eval_constraints<AB: air::AssertionSink<F = Felt>>(
        &self,
        frame: &air::Frame<'_, AB>,
        inputs: air::Inputs<'_, AB>,
        builder: &mut AB,
    ) {
        let local = frame.main.current;
        let next = frame.main.next;
        let selectors = EidosCompressionSelectors::new(frame.periodic, 0);
        enforce_fused_rows(frame, builder, local, next, &selectors);
        enforce_footer_rows(frame, builder, local, next, &selectors);
        enforce_inactive_footer_input_aux(frame, builder, &selectors);
        enforce_inactive_footer_output_aux(frame, builder, local, &selectors);
        crate::shared::eidos::enforce_register_constraints(
            frame,
            inputs,
            builder,
            AUX_REGISTER_COL,
        );
    }
}

impl EidosCompressionAir {
    pub(super) fn width(self) -> usize {
        NUM_EIDOS_COMPRESSION_COLS
    }

    pub(in crate::vm) fn periodic_columns(self) -> Vec<Vec<Felt>> {
        get_periodic_column_values()
    }

    pub(super) fn aux_width(self) -> usize {
        AUX_COLS
    }

    pub(super) fn boundary_correction<EF: ExtensionField<Felt>>(
        self,
        _challenges: &Challenges<EF>,
        boundary_inputs: &[&[Felt]],
    ) -> Result<EF, ReductionError> {
        if !boundary_inputs.is_empty() {
            return Err(format!(
                "EidosCompressionAir expects 0 boundary input slices, got {}",
                boundary_inputs.len()
            )
            .into());
        }
        Ok(EF::ZERO)
    }

    pub(super) fn eval<AB: MidenAirBuilder>(self, builder: &mut AB) {
        crate::equations::evaluate(&self, builder);
        let mut lb = ConstraintLookupBuilder::new(builder, &MidenAir::EidosCompression);
        self.lookup_eval(&mut lb);
        lb.finish();
    }

    pub(super) fn lookup_column_shape(self) -> &'static [usize] {
        &EIDOS_COMPRESSION_LOOKUP_COLUMN_SHAPE
    }

    pub(super) fn lookup_max_message_width(self) -> usize {
        MIDEN_MAX_MESSAGE_WIDTH
    }

    pub(super) fn lookup_num_bus_ids(self) -> usize {
        BusId::COUNT
    }

    pub(super) fn lookup_eval<LB: EidosCompressionLookupBuilder>(self, builder: &mut LB) {
        let main = builder.main();
        let local: &EidosCompressionCols<_> = main.current_slice().borrow();
        let next: &EidosCompressionCols<_> = main.next_slice().borrow();
        let periodic_values: Vec<LB::Expr> =
            builder.periodic_values().iter().map(|value| (*value).into()).collect();
        let selectors = EidosCompressionSelectors::new(&periodic_values, 0);

        emit_lookup_columns(builder, local, next, &selectors);
    }

    pub(super) fn lookup_eval_boundary<B: BoundaryBuilder>(self, _boundary: &mut B) {}
}
