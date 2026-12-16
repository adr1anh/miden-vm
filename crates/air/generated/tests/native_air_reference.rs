//! Compare authored AIRs and independently rebuilt protocol identities with fixed observations.
//!
//! The fixtures contain the explicit fields from #4230's reference at b87fa2b33, updated
//! for the decoder changes at 38b8e6ea8. Opaque hashes and unframed sample observations are
//! omitted. The generated evaluator drift tests separately check polynomial agreement.

use std::fmt::Write as _;

use miden_ace::RecursiveAceCircuit;
use miden_air_definitions::{precompiles, vm};
use miden_constraint_compiler::testing::constraint_degrees;
use miden_core::{Felt, field::QuadFelt};
use miden_stark::air::{Air, AirKernel, AirWitness, MultiAir, Statement};

type Record = Vec<(&'static str, String)>;

fn metadata<A: Air<Felt>>(air: &A) -> Record {
    let spec = air.spec();
    let periods: Vec<_> = spec.periodic_columns.iter().map(Vec::len).collect();
    let [base, ext] = constraint_degrees(air);
    vec![
        (
            "shape",
            format!(
                "main:{} preprocessed:{} aux:{} public:{} challenges:{} exports:{} preprocessed-log-height:{:?}",
                spec.main_width,
                spec.preprocessed_width(),
                spec.aux_width,
                spec.num_public_values,
                spec.num_challenges,
                spec.num_exports,
                spec.preprocessed.map(|shape| shape.log_height),
            ),
        ),
        ("periods", format!("{periods:?}")),
        ("assertions", format!("base:{} ext:{}", base.len(), ext.len())),
    ]
}

struct AuthoredAirs<A>(Vec<A>);

impl<A: AirKernel<Felt>> MultiAir<Felt, QuadFelt> for AuthoredAirs<A> {
    type Air = A;

    fn airs(&self) -> &[A] {
        &self.0
    }
}

/// Rebuild setup through source factories, using the existing canonical PCS presets.
fn setup_record<A: Air<Felt> + AirWitness<Felt>>(
    airs: Vec<A>,
    params: miden_stark::pcs::PcsParams,
    grinding: miden_stark::grinding::GrindingSchedule,
    relation: [Felt; 4],
) -> Record {
    let public = airs
        .iter()
        .enumerate()
        .filter_map(|(index, air)| {
            let count = air.spec().num_public_values;
            (count > 0).then(|| (index, vec![Felt::ZERO; count]))
        })
        .collect();
    let statement = Statement::new(AuthoredAirs(airs), public, vec![]).unwrap();
    let blake = miden_stark::config::blake3_256_config(params, grinding, relation);
    let blake_root: [u8; 32] = miden_stark::Preprocessed::build(&statement, &blake)
        .expect("canonical source registry declares a fixed table")
        .commitment()
        .into();
    let eidos = miden_stark::config::eidos_config(
        params,
        grinding,
        relation,
        miden_core::program::domain::STARK_TRANSCRIPT,
    );
    let eidos_root: [u64; 4] = miden_stark::Preprocessed::build(&statement, &eidos)
        .expect("canonical source registry declares a fixed table")
        .commitment()
        .into();
    let keccak = miden_stark::config::keccak_config(params, grinding, relation);
    let keccak_root: [u64; 4] = miden_stark::Preprocessed::build(&statement, &keccak)
        .expect("canonical source registry declares a fixed table")
        .commitment()
        .into();
    vec![
        ("setup-blake3", format!("{blake_root:?}")),
        ("setup-eidos", format!("{eidos_root:?}")),
        ("setup-keccak", format!("{keccak_root:?}")),
    ]
}

fn protocol_record(circuit: &RecursiveAceCircuit, relation: [Felt; 4]) -> Record {
    let relation: Vec<_> = relation.iter().map(Felt::as_canonical_u64).collect();
    let ace: Vec<_> = circuit.commitment.iter().map(Felt::as_canonical_u64).collect();
    assert_eq!(circuit.instructions.len(), circuit.stream_len);
    vec![
        ("relation", format!("{relation:?}")),
        ("ace", format!("{ace:?}")),
        (
            "ace-shape",
            format!("{:?}", (circuit.num_inputs, circuit.num_eval_gates, circuit.stream_len)),
        ),
    ]
}

fn protocols() -> [(&'static str, Record); 2] {
    let vm_circuit = miden_air_definitions::compiler::vm::build_recursive_verifier_ace_circuit()
        .expect("authored VM ACE circuit");
    let vm_protocol_id = miden_air::vm::config::PROTOCOL_ID;
    let vm_relation = miden_stark::config::relation_digest(vm_protocol_id, &vm_circuit.commitment);
    let mut vm_record = vec![("protocol-id", vm_protocol_id.to_string())];
    vm_record.extend(protocol_record(&vm_circuit, vm_relation));
    vm_record.extend(setup_record(
        vm::AIRS.to_vec(),
        miden_air::vm::config::pcs_params(),
        miden_air::vm::config::grinding(),
        vm_relation,
    ));

    let pvm_circuit =
        miden_air_definitions::compiler::precompiles::build_pvm_recursive_verifier_ace_circuit()
            .expect("authored precompile ACE circuit");
    let pvm_protocol_id = miden_air::precompiles::policy::PROTOCOL_ID;
    let pvm_relation =
        miden_stark::config::relation_digest(pvm_protocol_id, &pvm_circuit.commitment);
    let mut pvm_record = protocol_record(&pvm_circuit, pvm_relation);
    pvm_record.extend(setup_record(
        precompiles::ChipletAir::all().to_vec(),
        miden_air::precompiles::policy::precompile_pcs_params(),
        miden_air::precompiles::policy::precompile_grinding(),
        pvm_relation,
    ));
    let raw_widths: Vec<_> = precompiles::ChipletAir::all()
        .iter()
        .map(|air| {
            let spec = air.spec();
            (
                spec.preprocessed_width(),
                spec.main_width,
                spec.aux_width * miden_ace::EXT_DEGREE,
            )
        })
        .collect();
    let max_log_quotient = precompiles::ChipletAir::all()
        .iter()
        .map(miden_stark::log_quotient_degree::<Felt, _>)
        .max()
        .unwrap();
    pvm_record.push(("raw-widths", format!("{raw_widths:?}")));
    pvm_record.push(("quotient-chunks", (1usize << max_log_quotient).to_string()));
    [("vm-protocol", vm_record), ("pvm-protocol", pvm_record)]
}

fn append_record(output: &mut String, section: &str, record: Record) {
    writeln!(output, "[{section}]").unwrap();
    for (key, value) in record {
        writeln!(output, "{key}={value}").unwrap();
    }
}

#[test]
fn authored_sources_match_frozen_registry_order_and_metadata() {
    let mut actual = String::new();
    for air in vm::AIRS {
        append_record(&mut actual, &format!("vm/{}", air.file_token()), metadata(&air));
    }
    for air in precompiles::ChipletAir::all() {
        append_record(&mut actual, &format!("pvm/{}", air.file_token()), metadata(&air));
    }
    assert_eq!(actual, include_str!("fixtures/air_registry.txt"));
}

#[test]
fn rebuilt_protocols_match_frozen_identities() {
    let mut actual = String::new();
    for (section, record) in protocols() {
        append_record(&mut actual, section, record);
    }
    assert_eq!(actual, include_str!("fixtures/air_protocols.txt"));
}

#[test]
fn generated_descriptors_match_the_authored_relations() {
    fn check<A: Air<Felt>, K: AirKernel<Felt>>(source: A, kernel: K) {
        let capture = miden_stark::air::capture_air::<Felt, QuadFelt>(&source).unwrap();
        let expected = capture.descriptor();
        let actual = kernel.descriptor();
        assert!(matches!(actual, std::borrow::Cow::Borrowed(_)));
        assert_eq!(actual.spec(), expected.spec());
        assert_eq!(actual.analysis(), expected.analysis());
        assert_eq!(actual.fingerprint(), expected.fingerprint());
    }

    for air in vm::AIRS {
        check(air, miden_air::vm::MidenAir(air));
    }
    for air in precompiles::ChipletAir::all() {
        check(air, miden_air::precompiles::ChipletAir(air));
    }
}
