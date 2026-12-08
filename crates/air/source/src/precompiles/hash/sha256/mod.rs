//! SHA-256 AIR sharing compression and IO witnesses across disjoint rows.

use miden_stark::air;
use p3_field::Dup;
pub mod compression;
pub mod io;

use alloc::{borrow::Cow, vec::Vec};

use miden_core::{
    Felt,
    field::{Algebra, PrimeCharacteristicRing, QuadFelt},
};
use miden_stark::{
    air::{AirKernel, AuxTrace, AuxTraceInputs, BaseAir, LiftedAir, LiftedAirBuilder, ProverAir},
    lookup::{
        ConstraintLookupBuilder, Deg, LookupAir, LookupBuilder, LookupColumn, LookupFrame,
        LookupMessage,
    },
};
use miden_utils_sync::LazyLock;

use crate::precompiles::{
    logup::{NUM_LOGUP_VALUES, NUM_RANDOMNESS},
    relations::{BusId, MAX_MESSAGE_WIDTH, NUM_BUS_IDS},
};

pub const IO_PERIODIC_OFFSET: usize = compression::NUM_PERIODIC_COLS;
pub const IO_ROW_START: usize = compression::COMPRESSION_PERIOD - io::IO_PERIOD;
const _: () = assert!(io::IO_PERIOD == 32 && IO_ROW_START.is_multiple_of(32));
pub const COL_IO_ACT: usize = compression::NUM_MAIN_COLS;
pub const NUM_MAIN_COLS: usize = compression::NUM_MAIN_COLS + 1;
pub const NUM_AUX_COLS: usize = 4;
/// The controller stays live; serialized IO fits in compression's inactive payload cells.
pub const IO_COLUMNS: [usize; io::NUM_MAIN_COLS] = {
    let mut columns = [0; io::NUM_MAIN_COLS];
    columns[io::COL_ACT] = COL_IO_ACT;
    columns[io::COL_BLOCK_ID] = compression::COL_BLOCK_ID;
    let mut i = 2;
    while i < io::NUM_MAIN_COLS {
        columns[i] = compression::COL_META_T + i - 2;
        i += 1;
    }
    assert!(columns[io::NUM_MAIN_COLS - 1] < compression::NUM_MAIN_COLS);
    columns
};
const COLUMN_SHAPE: [usize; NUM_AUX_COLS] = [2; NUM_AUX_COLS];

/// Transport the IO state over the compression rows between consecutive blocks.
/// Unique consecutive block ids also bind the first/final flags and invocation endpoints.
#[derive(Debug, Clone)]
pub struct Sha256IoContinuation<E> {
    pub block_id: E,
    pub len: E,
    pub left: E,
    pub before: E,
    pub input_eidos: E,
    pub input_head: E,
}

impl<E, EF> LookupMessage<E, EF> for Sha256IoContinuation<E>
where
    E: Algebra<E>,
    EF: Algebra<E>,
{
    fn encode(&self, challenges: &miden_stark::lookup::Challenges<EF>) -> EF {
        challenges.encode(
            BusId::Sha256IoContinuation as usize,
            [
                self.block_id.clone(),
                self.len.clone(),
                self.left.clone(),
                self.before.clone(),
                self.input_eidos.clone(),
                self.input_head.clone(),
            ],
        )
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Sha256Air;

static PERIODIC_COLUMNS: LazyLock<Vec<Vec<Felt>>> = LazyLock::new(|| {
    let mut columns = Vec::from(compression::compression_program());
    columns.extend(io::io_program());
    columns
});

impl BaseAir<Felt> for Sha256Air {
    fn width(&self) -> usize {
        NUM_MAIN_COLS
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Felt>]> {
        Cow::Borrowed(PERIODIC_COLUMNS.as_slice())
    }
}

impl crate::equations::Equations for Sha256Air {
    fn eval_constraints<AB: air::AssertionSink<F = Felt>>(
        &self,
        frame: &air::Frame<'_, AB>,
        _inputs: air::Inputs<'_, AB>,
        builder: &mut AB,
    ) {
        let local = frame.main.current;
        let next = frame.main.next;
        let io_periods: &[AB::Expr; io::NUM_PERIODIC_COLS] = frame.periodic
            [IO_PERIODIC_OFFSET..IO_PERIODIC_OFFSET + io::NUM_PERIODIC_COLS]
            .try_into()
            .expect("SHA-256 composed IO periodic band");
        let io_act: AB::Expr = local[COL_IO_ACT].dup();
        builder.assert_bool(local[COL_IO_ACT].dup());
        builder.assert_zero(
            io_act.dup()
                - local[compression::COL_ACT].dup()
                    * local[compression::COL_PHASE_BEGIN + compression::program::PHASE_PADDING]
                        .dup()
                    * local[compression::COL_PHASE_END].dup(),
        );
        compression::eval_main_with_io(frame, builder, 0, 0, io_act.dup());
        let io_local = IO_COLUMNS.map(|column| local[column].dup());
        let io_next = IO_COLUMNS.map(|column| next[column].dup());
        let carry = io_act.dup() * (AB::Expr::ONE - io_periods[io::program::P_LAST].dup());
        io::eval_main_rows(frame, builder, &io_local, &io_next, io_periods, io_act, carry);
    }
}

impl LiftedAir<Felt, QuadFelt> for Sha256Air {
    fn max_periodic_length(&self) -> usize {
        <compression::Sha256CompressionAir as LiftedAir<Felt, QuadFelt>>::max_periodic_length(
            &compression::Sha256CompressionAir,
        )
    }

    fn num_randomness(&self) -> usize {
        NUM_RANDOMNESS
    }

    fn aux_width(&self) -> usize {
        NUM_AUX_COLS
    }

    fn num_aux_values(&self) -> usize {
        NUM_LOGUP_VALUES
    }
}

impl AirKernel<Felt, QuadFelt> for Sha256Air {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: miden_stark::air::UniformInputs<'_, B, E>) {}

    fn eval<AB: LiftedAirBuilder<F = Felt>>(&self, builder: &mut AB, _data: &()) {
        crate::equations::evaluate(self, builder);
        ConstraintLookupBuilder::eval(builder, self);
    }
}

impl ProverAir<Felt, QuadFelt> for Sha256Air {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, QuadFelt>) -> AuxTrace<QuadFelt> {
        miden_stark::lookup::build_logup_aux_trace(self, inputs)
    }
}

impl<LB: LookupBuilder<F = Felt>> LookupAir<LB> for Sha256Air {
    fn column_shape(&self) -> &[usize] {
        &COLUMN_SHAPE
    }
    fn max_message_width(&self) -> usize {
        MAX_MESSAGE_WIDTH
    }
    fn num_bus_ids(&self) -> usize {
        NUM_BUS_IDS
    }
    fn eval(&self, frame: &LookupFrame<'_, LB::Expr>, builder: &mut LB) {
        let local = frame.main.current;
        let comp_local: &[LB::Expr; compression::NUM_MAIN_COLS] = local
            [..compression::NUM_MAIN_COLS]
            .try_into()
            .expect("SHA-256 composed compression lookup row band");
        let io_local = IO_COLUMNS.map(|column| local[column].dup());
        let next = frame.main.next;
        let io_next = IO_COLUMNS.map(|column| next[column].dup());
        let comp_periods: &[LB::Expr; compression::NUM_PERIODIC_COLS] = frame.periodic
            [..IO_PERIODIC_OFFSET]
            .try_into()
            .expect("SHA-256 composed compression lookup periodic band");
        let io_periods: &[LB::Expr; io::NUM_PERIODIC_COLS] = frame.periodic
            [IO_PERIODIC_OFFSET..IO_PERIODIC_OFFSET + io::NUM_PERIODIC_COLS]
            .try_into()
            .expect("SHA-256 composed IO lookup periodic band");
        let io_act: LB::Expr = local[COL_IO_ACT].dup();
        let exec_act = local[compression::COL_ACT].dup() - io_act.dup();
        for index in 0..NUM_AUX_COLS {
            let comp = compression::lookup_column_degree(index);
            let io = io::lookup_column_degree(index, true);
            let degree = Deg { v: comp.v.max(io.v), u: comp.u.max(io.u) };
            builder.next_column(
                |column| {
                    column.group(
                        "sha256-phases",
                        |group| {
                            compression::eval_lookup_group(
                                group,
                                index,
                                comp_local,
                                comp_periods,
                                exec_act.dup(),
                            );
                            io::eval_lookup_group(
                                group,
                                index,
                                &io_local,
                                &io_next,
                                io_periods,
                                io_act.dup(),
                                true,
                            );
                        },
                        degree,
                    );
                },
                degree,
            );
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use miden_core::{Felt, field::QuadFelt};
    use miden_stark::{
        air::{ConstraintDegrees, LiftedAir},
        lookup::{
            LookupAir,
            debug::{ValidateLayout, ValidateLookupAir, ValidationBuilder},
        },
    };

    fn validate_degrees<A>(air: A)
    where
        A: LiftedAir<Felt, QuadFelt>,
        for<'r> A: LookupAir<ValidationBuilder<'r>>,
    {
        let layout = air.air_layout();
        air.validate(ValidateLayout {
            trace_width: layout.main_width,
            preprocessed_width: layout.preprocessed_width,
            num_public_values: layout.num_public_values,
            num_periodic_columns: layout.num_periodic_columns,
            permutation_width: layout.permutation_width,
            num_permutation_challenges: layout.num_permutation_challenges,
            num_permutation_values: layout.num_permutation_values,
        })
        .expect("SHA-256 lookup degree annotations must match their symbolic expressions");
    }

    #[test]
    fn sha256_compression_lookup_degrees_match_annotations() {
        validate_degrees(super::compression::Sha256CompressionAir);
    }

    #[test]
    fn sha256_io_lookup_degrees_match_annotations() {
        validate_degrees(super::io::Sha256IoAir);
    }

    #[test]
    fn sha256_composite_lookup_degrees_match_annotations() {
        validate_degrees(super::Sha256Air);
    }

    #[test]
    fn sha256_constraints_fit_the_deployed_degree_bound() {
        // Pin the deployed degree independently of the AIRs being measured.
        let bound = 5;
        let degrees = [
            ConstraintDegrees::from_air::<Felt, QuadFelt, _>(
                &super::compression::Sha256CompressionAir,
            )
            .max(),
            ConstraintDegrees::from_air::<Felt, QuadFelt, _>(&super::io::Sha256IoAir).max(),
            ConstraintDegrees::from_air::<Felt, QuadFelt, _>(&super::Sha256Air).max(),
        ];
        assert!(degrees.iter().all(|&degree| degree <= bound), "{degrees:?} exceed {bound}");
    }
}
