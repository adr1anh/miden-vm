//! Tests cross-AIR assertions from `eval_external`: aux values committed to the
//! transcript are tied to public `aux_inputs` by extension-field assertion
//! expressions checked outside the per-row AIR constraints.

use alloc::{vec, vec::Vec};

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_matrix::{Matrix, dense::RowMajorMatrix};

use crate::{
    ProverInstance, VerifierInstance,
    air::{
        AirKernel, AirSpec, AssertionSink, AuxTrace, AuxTraceInputs, Frame, Inputs, LiftedAir,
        MultiAir, ProverAir, ProverStatement, ReductionError, Statement,
    },
    testing::configs::goldilocks_poseidon2::{
        Felt, QuadFelt, generate_pow4_trace, test_challenger, test_config,
    },
};

// ---------------------------------------------------------------------------
// ExternalAir: a power-of-4 main trace plus a single constant aux column equal
// to `challenge + input`. The committed aux value is that constant, bound to
// the aux column's last row by AIR constraints; `eval_external` then ties it to
// `aux_inputs[0]` shifted by the challenge.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ExternalAir {
    input: Felt,
}

impl LiftedAir<Felt> for ExternalAir {
    fn spec(&self) -> AirSpec<'_, Felt> {
        AirSpec {
            main_width: 1,
            aux_width: 1,
            num_public_values: 1,
            num_challenges: 1,
            num_exports: 1,
            preprocessed: None,
            periodic_columns: Default::default(),
        }
    }
}

impl AirKernel<Felt> for ExternalAir {
    type Prepared<B: Algebra<Felt>, E: Algebra<B>> = ();

    fn prepare<B, E>(&self, _: crate::air::UniformInputs<'_, B, E>) {}

    fn eval_row<S: AssertionSink<F = Felt>>(
        &self,
        frame: &Frame<'_, S>,
        inputs: Inputs<'_, S>,
        sink: &mut S,
        _: &(),
    ) {
        sink.when(frame.first_row())
            .assert_eq(frame.main.current[0].clone(), inputs.public(0));
        sink.when(frame.transition())
            .assert_eq(frame.main.next[0].clone(), frame.main.current[0].exp_power_of_2(2));

        // The constant auxiliary column exposes its last value to the external reduction.
        sink.when(frame.transition())
            .assert_eq_ext(frame.aux.next[0].clone(), frame.aux.current[0].clone());
        sink.when(frame.last_row())
            .assert_eq_ext(frame.aux.current[0].clone(), inputs.export(0));
    }
}

impl ProverAir<Felt, QuadFelt> for ExternalAir {
    fn build_aux_trace(&self, inputs: AuxTraceInputs<'_, Felt, QuadFelt>) -> AuxTrace<QuadFelt> {
        // One constant column: challenge + input.
        let value = QuadFelt::from(self.input) + inputs.challenges[0];
        let values = vec![value; inputs.main.height()];
        AuxTrace {
            columns: RowMajorMatrix::new(values, 1),
            exports: vec![value],
        }
    }
}

// ---------------------------------------------------------------------------
// ExternalMultiAir: the cross-AIR `eval_external` reduction over `aux_inputs`.
// ---------------------------------------------------------------------------

struct ExternalMultiAir {
    airs: Vec<ExternalAir>,
}

impl MultiAir<Felt, QuadFelt> for ExternalMultiAir {
    type Air = ExternalAir;

    fn airs(&self) -> &[Self::Air] {
        &self.airs
    }

    fn max_aux_inputs(&self) -> usize {
        1
    }

    fn eval_external(
        &self,
        challenges: &[QuadFelt],
        _air_inputs: &[Vec<Felt>],
        aux_inputs: &[Felt],
        aux_values: &[&[QuadFelt]],
        _log_trace_heights: &[u8],
    ) -> Result<Vec<QuadFelt>, ReductionError> {
        let aux = aux_values.first().ok_or("expected aux values for the instance")?;
        let input = *aux_inputs.first().ok_or("missing external input")?;

        // The committed aux value must equal `challenge + input`.
        Ok(vec![aux[0] - challenges[0] - QuadFelt::from(input)])
    }
}

fn external_prover_statement(
    input: Felt,
    trace: RowMajorMatrix<Felt>,
    air_inputs: Vec<Felt>,
    aux_inputs: Vec<Felt>,
) -> ProverStatement<Felt, QuadFelt, ExternalMultiAir> {
    let statement = Statement::new(
        ExternalMultiAir { airs: vec![ExternalAir { input }] },
        vec![(0, air_inputs)],
        aux_inputs,
    )
    .expect("statement inputs valid");
    ProverStatement::new(statement, vec![trace]).expect("trace shape valid")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn external_assertion_holds() {
    let config = test_config();

    let input = Felt::from_u64(42);
    let start = Felt::from_u64(2);

    let trace = generate_pow4_trace(start, 8);
    let prover_statement = external_prover_statement(input, trace, vec![start], vec![input]);

    let prover_instance =
        ProverInstance::new(&config, prover_statement, None).expect("no preprocessed columns");
    let (output, statement) =
        prover_instance.prove(test_challenger()).expect("proving should succeed");

    let verifier_digest = VerifierInstance::new(&config, &statement, None)
        .expect("no preprocessed columns")
        .verify(&output.proof, test_challenger())
        .expect("verification should succeed");
    assert_eq!(output.digest, verifier_digest);
}

#[test]
fn missing_external_input_fails_proving() {
    let config = test_config();

    let input = Felt::from_u64(42);
    let start = Felt::from_u64(2);

    let trace = generate_pow4_trace(start, 8);

    // Empty `aux_inputs`: `eval_external` runs out of inputs and surfaces a
    // ReductionError. The prover mirrors the verifier's external assertion
    // evaluation after aux values are available, so malformed statements fail
    // early; this could become a debug assertion if proving needs to skip this
    // verifier-side sanity check.
    let broken = external_prover_statement(input, trace, vec![start], vec![]);

    let err = ProverInstance::new(&config, broken, None)
        .expect("no preprocessed columns")
        .prove(test_challenger())
        .err()
        .expect("missing external input should fail proving");
    assert!(
        matches!(err, crate::ProverError::Reduction(_)),
        "expected Reduction, got {err:?}"
    );
}
