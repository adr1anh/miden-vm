//! Exercise the full native transcript with the same AIR and scalar oracle as the quotient tests.

use alloc::{vec, vec::Vec};

use p3_field::PrimeCharacteristicRing;
use p3_matrix::{Matrix, dense::RowMajorMatrix};
use rand::{SeedableRng, rngs::StdRng};

use super::{BaseAir, ORIGINAL, QuotientAir};
use crate::{
    GenericStarkConfig, Preprocessed, ProverInstance, ShapeError, VerifierError, VerifierInstance,
    air::{MultiAir, ProverStatement, ReductionError, Statement, log2_strict_u8},
    blinding::BlindingParams,
    domain::{Coset, DomainError, LiftedDomain, TwoAdicSubgroup},
    lmcs::{Lmcs, LmcsTree, hiding_config::HidingLmcsConfig, proof::BatchProofView},
    pcs::params::PcsParams,
    proof::{StarkOutput, StarkProof, StarkProofData, TranscriptData, TranscriptError},
    testing::configs::goldilocks_poseidon2::{
        DIGEST, Felt, Lmcs as TestLmcs, PackedFelt, QuadFelt, TestConfig, WIDTH, test_challenger,
        test_config,
    },
    transcript::{Channel, VerifierChannel, VerifierTranscript},
    util::packing::row_to_packed_ext,
};

struct QuotientBatch(Vec<QuotientAir>);

impl MultiAir<Felt, QuadFelt> for QuotientBatch {
    type Air = QuotientAir;

    fn airs(&self) -> &[QuotientAir] {
        &self.0
    }

    fn eval_external(
        &self,
        challenges: &[QuadFelt],
        _: &[Vec<Felt>],
        _: &[Felt],
        aux_values: &[&[QuadFelt]],
        log_heights: &[u8],
    ) -> Result<Vec<QuadFelt>, ReductionError> {
        // Check each slot separately. A permutation of scalars would be invisible in a sum.
        let mut assertions = Vec::new();
        for (i, air) in self.0.iter().enumerate() {
            assertions.push(aux_values[i][0] - air.aux_value() - challenges[0]);
            assertions.push(
                QuadFelt::from_u8(log_heights[i])
                    - QuadFelt::from_u8(log2_strict_u8(ORIGINAL[air.instance])),
            );
        }
        Ok(assertions)
    }
}

fn inputs(
    instances: &[usize],
    setup_instances: &[usize],
) -> ProverStatement<Felt, QuadFelt, QuotientBatch> {
    let powers = [2, 9, 3, 2];
    let airs: Vec<_> = instances
        .iter()
        .map(|&instance| QuotientAir {
            instance,
            power: powers[instance],
            has_setup: setup_instances.contains(&instance),
        })
        .collect();
    let traces: Vec<_> = airs
        .iter()
        .map(|air| {
            air.preprocessed_trace().unwrap_or_else(|| {
                RowMajorMatrix::new_col(vec![Felt::ZERO; ORIGINAL[air.instance]])
            })
        })
        .collect();
    let first_rows =
        traces.iter().enumerate().map(|(i, trace)| (i, vec![trace.values[0]])).collect();
    let statement = Statement::new(QuotientBatch(airs), first_rows, vec![]).unwrap();
    ProverStatement::new(statement, traces).unwrap()
}

fn config() -> TestConfig {
    let mut config = test_config();
    config.pcs = PcsParams::new(3, 1, 2, 1, 1, 5, 1).unwrap();
    config
}

/// Directly evaluate the AIR windows and the eight Lagrange selectors at the sampled point.
fn check_mixed_proof(
    output: &StarkOutput<Felt, QuadFelt, TestConfig>,
    verifier: &VerifierInstance<'_, Felt, QuadFelt, QuotientBatch, TestConfig>,
    blinded: bool,
) -> [<TestLmcs as Lmcs>::Commitment; 3] {
    let proof = &output.proof;
    let (parsed, digest) = StarkProof::from_data(verifier, proof, test_challenger()).unwrap();
    assert_eq!(digest, output.digest);
    assert_eq!(verifier.verify(proof, test_challenger()).unwrap(), output.digest);

    let (order, log_lde_height): ([u8; 4], u8) =
        if blinded { ([2, 0, 1, 3], 10) } else { ([1, 2, 0, 3], 9) };
    assert_eq!(parsed.log_trace_heights(), [5, 3, 4, 6]);
    assert_eq!(parsed.air_order(), order);
    let airs = verifier.statement().airs();
    let shape = proof.shape(airs.len(), blinded).unwrap();
    assert_eq!(shape.log_trace_heights(), parsed.log_trace_heights());
    // The 8-row AIR has the largest lift (4), while the 64-row AIR supplies the maximum capacity.
    assert_eq!(shape.log_max_capacity().unwrap(), if blinded { 7 } else { 6 });
    let geometry = verifier.geometry(proof).unwrap();
    assert_eq!(shape.log_max_capacity().unwrap(), geometry.pcs_max.log_base_height());
    let mut challenger = test_challenger();
    verifier.observe_statement(&geometry, &mut challenger);
    let mut replay = VerifierTranscript::from_data(challenger, &proof.transcript);
    assert_eq!(replay.receive_commitment().unwrap(), &parsed.main_commit);
    let randomness = replay.sample_algebra_element::<QuadFelt>();
    assert_eq!(replay.receive_commitment().unwrap(), &parsed.aux_commit);
    for values in &parsed.all_aux_values {
        assert_eq!(replay.receive_algebra_slice::<QuadFelt>(values.len()).unwrap(), *values);
    }
    let alpha = replay.sample_algebra_element::<QuadFelt>();
    let beta = replay.sample_algebra_element::<QuadFelt>();
    let pcs = &parsed.pcs_proof;
    let groups = &pcs.deep_proof.evals;
    assert_eq!(groups.len(), 4);
    assert_eq!(groups[0].len(), 2);
    let z = parsed.z;
    let points = [z, z * TwoAdicSubgroup::<Felt>::new(6).generator()];
    let mut folded = QuadFelt::ZERO;
    for (j, instance) in order.into_iter().map(usize::from).enumerate() {
        let air = &airs[instance];
        let public_setup_index: Option<usize> = [None, Some(0), Some(1), None][instance];
        let original_lift = (64 / ORIGINAL[instance]) as u64;
        let [local, next] = core::array::from_fn(|row| {
            let public = public_setup_index.map_or(QuadFelt::ZERO, |index| {
                let p = air.public_column(points[row].exp_u64(original_lift));
                assert_eq!(groups[0][index].get(row, 0), Some(p));
                p
            });
            groups[1][j].get(row, 0).unwrap() - public
        });
        let aux_row = groups[2][j].row_slice(0).unwrap();
        let aux = row_to_packed_ext::<Felt, QuadFelt>(&aux_row[..2]).unwrap()[0];
        let scalar = air.aux_value() + randomness;
        assert_eq!(parsed.all_aux_values[j], [scalar]);
        if !blinded {
            assert_eq!([local, next, aux - scalar], [QuadFelt::ZERO; 3]);
        }
        folded =
            folded * beta + air.folded(z.exp_u64(original_lift), local, next, aux - scalar, alpha);
    }

    // L_j(z) = P(z) / ((z^L - a_j) D a_j^(D-1)), for P(z) = z^(DL) - shift^(DL).
    let shift =
        LiftedDomain::<Felt>::canonical_lde_shift(log_lde_height - u8::from(blinded)).unwrap();
    let roots = TwoAdicSubgroup::<Felt>::new(3).points();
    let p = z.exp_u64(512) - shift.exp_u64(512);
    assert_eq!(groups[3].len(), 1);
    let chunk_row = groups[3][0].row_slice(0).unwrap();
    let chunks = row_to_packed_ext::<Felt, QuadFelt>(&chunk_row[..16]).unwrap();
    let q: QuadFelt = roots
        .into_iter()
        .zip(chunks)
        .map(|(root, chunk)| {
            let a = shift.exp_u64(64) * root;
            chunk * p / ((z.exp_u64(64) - a) * (Felt::from_u8(8) * a.exp_u64(7)))
        })
        .sum();
    assert_eq!(folded, (z.exp_u64(64) - QuadFelt::ONE) * q);

    let query = pcs.query_indices[0];
    // The tallest setup trace has 16 rows and the tallest private trace has 64 in both profiles.
    let logical_depth = usize::from(log_lde_height) - 2;
    let stride = usize::from(!blinded);
    let leaf = (query % (1 << logical_depth)) << stride;
    let setup_witness = &pcs.deep_witnesses[0];
    assert_eq!(setup_witness.path(leaf).unwrap().len(), logical_depth + stride);
    if !blinded {
        assert!(setup_witness.indices().all(|index| index.is_multiple_of(2)));
    }
    for witness in &pcs.deep_witnesses[1..] {
        assert_eq!(witness.path(query).unwrap().len(), usize::from(log_lde_height));
    }
    let quotient_opening = pcs.deep_witnesses[3].opening(query).unwrap();
    assert_eq!(quotient_opening.num_rows(), 1 + usize::from(blinded));
    assert_eq!(quotient_opening.row(0).len(), 16);
    if blinded {
        assert_eq!(quotient_opening.row(1).len(), 8); // two DEEP mask limbs padded to the hash rate
    }
    [parsed.main_commit, parsed.aux_commit, parsed.quotient_commit]
}

#[test]
fn mixed_heights_reuse_public_setup_across_private_proofs() {
    let config = config().with_shared_preprocessed();
    let params = BlindingParams { log_h: 2 };
    let make_inputs = || inputs(&[0, 1, 2, 3], &[1, 2]);
    let first = make_inputs();
    let setup = Preprocessed::build(first.statement(), &config).unwrap();
    // AIRs 1 and 2 claim different first rows and occupy private commitment slots 2 and 0.
    let mut swapped = first.statement().air_inputs().to_vec();
    assert_ne!(swapped[1], swapped[2]);
    swapped.swap(1, 2);
    let swapped_statement = Statement::new(
        QuotientBatch(first.statement().airs().to_vec()),
        swapped.into_iter().enumerate().collect(),
        vec![],
    )
    .unwrap();
    let swapped_verifier =
        VerifierInstance::new(&config, &swapped_statement, Some(setup.commitment()))
            .unwrap()
            .with_zk(true);
    let tree = setup.committed().tree();
    assert_eq!(tree.leaves().iter().map(Matrix::height).collect::<Vec<_>>(), [128, 256]);
    let (ordinary, statement) = ProverInstance::new(&config, make_inputs(), Some(&setup))
        .unwrap()
        .prove(test_challenger())
        .unwrap();
    let ordinary_verifier =
        VerifierInstance::new(&config, &statement, Some(setup.commitment())).unwrap();
    check_mixed_proof(&ordinary, &ordinary_verifier, false);
    let wrong_inputs =
        VerifierInstance::new(&config, &swapped_statement, Some(setup.commitment())).unwrap();
    assert!(wrong_inputs.verify(&ordinary.proof, test_challenger()).is_err());

    let mut roots = Vec::new();
    for (ps, seed) in [(first, 1037), (make_inputs(), 2025)] {
        let prover = ProverInstance::new_blinded(&config, ps, Some(&setup), params).unwrap();
        let (output, statement) =
            prover.prove(test_challenger(), &mut StdRng::seed_from_u64(seed)).unwrap();
        let verifier = VerifierInstance::new(&config, &statement, Some(setup.commitment()))
            .unwrap()
            .with_zk(true);
        assert!(swapped_verifier.verify(&output.proof, test_challenger()).is_err());
        roots.push(check_mixed_proof(&output, &verifier, true));
    }
    for (first, second) in roots[0].iter().zip(&roots[1]) {
        assert_ne!(first, second);
    }
}

#[test]
fn smaller_air_can_determine_the_verified_pcs_capacity() {
    let config = config();
    let (output, statement) = ProverInstance::new_blinded(
        &config,
        inputs(&[3, 1], &[]),
        None,
        BlindingParams { log_h: 3 },
    )
    .unwrap()
    .prove(test_challenger(), &mut StdRng::seed_from_u64(1037))
    .unwrap();
    let verifier = VerifierInstance::new(&config, &statement, None).unwrap().with_zk(true);
    assert_eq!(verifier.verify(&output.proof, test_challenger()).unwrap(), output.digest);

    let shape = output.proof.shape(statement.airs().len(), true).unwrap();
    // At this mask budget the 64-row AIR stays at 64 rows and the 8-row AIR repeats to 128.
    assert_eq!(shape.log_trace_heights(), [6, 3]);
    assert_eq!(shape.log_max_capacity().unwrap(), 8);
}

#[test]
fn verifier_authenticates_lifts_and_accepts_different_prover_budgets() {
    let base = config();
    let salts = rand::rngs::SmallRng::seed_from_u64(783);
    let hiding = HidingLmcsConfig::<PackedFelt, PackedFelt, _, _, _, WIDTH, DIGEST, 4>::new(
        base.lmcs.sponge,
        base.lmcs.compress,
        salts,
    );
    let config = GenericStarkConfig::new(base.pcs, hiding, base.dft, base.challenger);
    let make_inputs = || inputs(&[3], &[]); // N=64, D=1
    let ps = make_inputs();
    assert!(Preprocessed::build_for_blinding(ps.statement(), &config).unwrap().is_none());
    let params = BlindingParams { log_h: 0 }; // A single coefficient still selects blinded proving.
    let mut rng = StdRng::seed_from_u64(1037);
    let (output, statement) = ProverInstance::new_blinded(&config, ps, None, params)
        .unwrap()
        .prove(test_challenger(), &mut rng)
        .unwrap();
    let verifier = VerifierInstance::new(&config, &statement, None).unwrap().with_zk(true);
    let (parsed, digest) =
        StarkProof::from_data(&verifier, &output.proof, test_challenger()).unwrap();
    assert_eq!(digest, output.digest);
    assert_eq!(verifier.verify(&output.proof, test_challenger()).unwrap(), digest);
    let pcs = &parsed.pcs_proof;
    assert_eq!(pcs.deep_proof.evals.len(), 3);
    assert_eq!(pcs.deep_proof.evals[2].len(), 1);
    let query = pcs.deep_witnesses[2].opening(pcs.query_indices[0]).unwrap();
    assert_eq!(query.num_rows(), 2);
    assert_eq!(query.row(1).len(), config.lmcs.alignment());
    // Every trace and FRI query authenticates the salt alongside its source row.
    assert!(!pcs.fri_witnesses.is_empty());
    for witness in pcs.deep_witnesses.iter().chain(&pcs.fri_witnesses) {
        for index in witness.indices() {
            assert_eq!(witness.salt(index).unwrap().len(), 4);
        }
    }

    let (other, _) =
        ProverInstance::new_blinded(&config, make_inputs(), None, BlindingParams { log_h: 2 })
            .unwrap()
            .prove(test_challenger(), &mut rng)
            .unwrap();
    let shape = output.proof.shape(1, true).unwrap();
    assert_eq!(shape.log_trace_heights(), &[6]);
    assert_eq!(shape.log_max_capacity().unwrap(), 7);
    assert_eq!(other.proof.trace_shape, output.proof.trace_shape);
    assert_eq!(verifier.verify(&other.proof, test_challenger()).unwrap(), other.digest);
    let mut changed = output.proof.clone();
    changed.trace_shape[1] = 1;
    assert!(verifier.verify(&changed, test_challenger()).is_err());
    let plain = VerifierInstance::new(&config, &statement, None).unwrap();
    assert!(plain.verify(&output.proof, test_challenger()).is_err());
    let ordinary = ProverInstance::new(&config, make_inputs(), None).unwrap();
    let (plain_proof, _) = ordinary.prove(test_challenger()).unwrap();
    assert!(verifier.verify(&plain_proof.proof, test_challenger()).is_err());
}

#[test]
fn malformed_blinded_proofs_fail_verification_and_structural_replay() {
    let config = config();
    let params = BlindingParams { log_h: 1 };
    let (output, statement) = ProverInstance::new_blinded(&config, inputs(&[3], &[]), None, params)
        .unwrap()
        .prove(test_challenger(), &mut StdRng::seed_from_u64(1037))
        .unwrap();
    let verifier = VerifierInstance::new(&config, &statement, None).unwrap().with_zk(true);
    let errors = |proof: &StarkProofData<Felt, QuadFelt, TestConfig>| {
        [
            verifier.verify(proof, test_challenger()).expect_err("verification must fail"),
            StarkProof::from_data(&verifier, proof, test_challenger())
                .err()
                .expect("replay must fail"),
        ]
    };
    let mut malformed = output.proof.clone();
    malformed.trace_shape.pop();
    for error in errors(&malformed) {
        assert!(matches!(
            error,
            VerifierError::Shape(ShapeError::InvalidShapeLength { expected: 2, actual: 1 })
        ));
    }
    let mut malformed = output.proof.clone();
    malformed.trace_shape[1] = u8::MAX;
    assert!(matches!(
        malformed.shape(1, true).unwrap().log_max_capacity(),
        Err(ShapeError::LogCapacityOverflow { air: 0 })
    ));
    for error in errors(&malformed) {
        assert!(matches!(
            error,
            VerifierError::Shape(ShapeError::LogCapacityOverflow { air: 0 })
        ));
    }
    let mut malformed = output.proof.clone();
    malformed.trace_shape[0] = 200;
    for error in errors(&malformed) {
        assert!(matches!(error, VerifierError::Shape(ShapeError::LogTraceHeightTooLarge { .. })));
    }
    // The original 2^29 trace fits at B=8 in Goldilocks. Its doubled capacity exceeds two-adicity.
    malformed.trace_shape[0] = 29;
    for error in errors(&malformed) {
        assert!(matches!(error, VerifierError::Domain(DomainError::LdeOrderTooLarge { .. })));
    }
    let mut malformed = output.proof.clone();
    let (mut fields, commitments) = malformed.transcript.into_parts();
    fields.push(Felt::ONE);
    malformed.transcript = TranscriptData::new(fields, commitments);
    for error in errors(&malformed) {
        assert!(matches!(error, VerifierError::Transcript(TranscriptError::TrailingData)));
    }
    let mut malformed = output.proof;
    let (fields, _) = malformed.transcript.into_parts();
    malformed.transcript = TranscriptData::new(fields, vec![]);
    for error in errors(&malformed) {
        assert!(matches!(error, VerifierError::Transcript(TranscriptError::NoMoreCommitments)));
    }
}
