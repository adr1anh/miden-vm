//! Full-width LogUp witnesses with the per-compression fingerprint suffix.

use miden_core::{Felt, field::ExtensionField};
use miden_stark::{
    air::{AuxTrace, AuxTraceInputs, LiftedAir},
    lookup::{LookupAir, ProverLookupBuilder, build_logup_aux_trace},
};

use super::fill_aux_register;

/// Both VM and PVM compression witnesses reserve a register after their lookup prefix.
/// The lookup-only interface has no fingerprint register and uses the LogUp driver directly.
pub(crate) fn build_aux_trace<A, EF>(
    air: &A,
    inputs: AuxTraceInputs<'_, Felt, EF>,
    register_column: usize,
) -> AuxTrace<EF>
where
    EF: ExtensionField<Felt>,
    A: LiftedAir<Felt>,
    for<'a> A: LookupAir<ProverLookupBuilder<'a, Felt, EF>>,
{
    let mut aux = build_logup_aux_trace(air, inputs);
    fill_aux_register(inputs.main, &mut aux.columns, register_column, inputs.challenges[1]);
    aux
}

#[cfg(test)]
mod tests {
    use miden_core::{
        field::{PrimeCharacteristicRing, QuadFelt},
        utils::RowMajorMatrix,
    };
    use miden_stark::{
        air::ProverAir,
        lookup::{Challenges, accumulate_slow, build_lookup_fractions},
    };

    use super::*;
    use crate::{
        precompiles::transcript::eidos::{
            EidosCompressionAir as PvmEidos, EidosCompressionInterfaceAir as Interface,
        },
        shared::eidos::layout::{BLOCK_PERIOD, NUM_COLS},
    };

    #[test]
    fn pvm_full_witness_preserves_lookup_prefix_and_export() {
        let main = RowMajorMatrix::new(vec![Felt::ZERO; NUM_COLS * BLOCK_PERIOD], NUM_COLS);
        let challenges = [QuadFelt::from_u8(17), QuadFelt::from_u8(31)];
        let inputs = AuxTraceInputs {
            main: &main,
            preprocessed: None,
            public_values: &[],
            statement: &[],
            challenges: &challenges,
        };

        let encoding = Challenges::new(
            challenges[0],
            challenges[1],
            crate::precompiles::relations::MAX_MESSAGE_WIDTH,
            crate::precompiles::relations::NUM_BUS_IDS,
        );
        let fractions = build_lookup_fractions(
            &PvmEidos,
            &main,
            None,
            &PvmEidos.spec().periodic_columns,
            &encoding,
        );
        let (expected, sigma) = accumulate_slow(&fractions);
        let actual = PvmEidos.build_aux_trace(inputs);
        assert_eq!(actual.columns.width, 20);
        assert_eq!(actual.columns.values.len(), BLOCK_PERIOD * 20);
        assert_eq!(expected.len(), 19);
        assert_eq!(actual.exports, [sigma]);
        for (row, values) in actual.columns.values.chunks_exact(20).enumerate() {
            for column in 0..19 {
                assert_eq!(values[column], expected[column][row], "row {row}, column {column}");
            }
        }

        // The hidden lookup-only source has no fingerprint fill or additional cycle restriction.
        // This constructs an auxiliary witness only; setup still owns its periodic minimum height.
        let one_row = RowMajorMatrix::new(vec![Felt::ZERO; NUM_COLS], NUM_COLS);
        let hidden = Interface.build_aux_trace(AuxTraceInputs { main: &one_row, ..inputs });
        assert_eq!(hidden.columns.width, 3);
        assert_eq!(hidden.columns.values.len(), 3);
        assert_eq!(hidden.exports.len(), 1);
    }
}
