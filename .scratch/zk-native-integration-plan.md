# Step 3 — Native STARK proving, verification, and replay

**Goal.** Produce one native STARK transcript from original trace rows and have both the native verifier and the structured reader consume it. Step 1 supplied the witness planner and encoder at `1256e6b67`. Step 2 supplies a quotient tree and an independently checked out-of-domain (OOD) equation. Step 3 connects these to the real Fiat–Shamir challenges, setup root, external assertions, and proof data. Start with the generic lifted-STARK crate and the mixed-height fixture. [Step 1 implementation](zk-plan.md#first-patch-after-deep-masking) · [Step 2 handoff](zk-quotient-plan.md)

**Step 3 scope.** The initial combined path ran under `cfg(test)`, including physical repetition. The mixed-height fixture proves from original rows, verifies the result and parses the transcript. The native Eidos VM profile now uses the same backend through `Prover::prove_zk` and `Verifier::verify_zk`. [VM integration](zk-log.md#native-eidos-vm-integration)

## Integration with step 2 at `0a7d23613`

| Step 3 integration | Step 2 interface |
| --- | --- |
| Doubled public setup build and validation, parameter binding, constructor shapes, and shared geometry for verifier/replay | The `BlindingPlan` supplies `reconstruction`, `pcs_max`, and `quotient_bound`. Obtain the global AIR view from `plan.reconstruction.lifted()`. |
| Drive the normal main → challenges → auxiliary flow, preserving originals and both index maps | `BlindedQuotientEvaluator::aggregate(dft, beta)` takes `alpha` and instance-ordered AIR inputs through the evaluator. Pass its evaluations to `commit_blinded_quotient` with the plan and a fresh coefficient filler. The plan carries the mask length. |
| Write the end-to-end fixture expectations and compatibility cases | Step 2's direct polynomial oracle and authenticated OOD check. The full prover should call the implementation that passed those checks. |

Step 3 owns transcripts and sampling. Step 2 owns native quotient evaluation, aggregation, chunk correction and masking. Supply one private coefficient filler to the main, auxiliary, chunk, and DEEP encoders for successive fresh draws. The quotient tree contains two separately aligned matrices, chunks at index 0 and `R` at index 1. Keep the aux scalar lists in **instance order** for the evaluator; send them by iterating `plan.commitment_order`. The plain driver reorders these lists in place. The combined driver keeps the instance-ordered copy for quotient evaluation. [Witness planner](../crates/lifted-stark/src/blinding.rs) · [Native prover and evaluator](../crates/lifted-stark/src/prover/blinded.rs) · [Quotient commitment](../crates/lifted-stark/src/prover/quotient/blinded.rs)

## Entry points and setup

The native tests use the following entry points. `BlindingParams` carries the caller-selected `log_h`. A blinded prover constructor returns a prepared prover whose proving method requires a private `CryptoRng`. The verifier constructor selects the same parameters on a `VerifierInstance` that also works with the existing structured reader.

```rust
let setup = Preprocessed::build_for_blinding(inputs.statement(), &config)?;
let root = setup.as_ref().map(Preprocessed::commitment);
let prover = ProverInstance::new_blinded(&config, inputs, setup.as_ref(), params)?;
let (output, statement) = prover.prove(challenger(), &mut rng)?;

// The verifying caller obtains root from its trusted setup.
let verifier = VerifierInstance::new_blinded(&config, &statement, root, params)?;
let verified_digest = verifier.verify(&output.proof, challenger())?;
let (parsed, replay_digest) = StarkProof::from_data(&verifier, &output.proof, challenger())?;
```

Select the setup encoding **at construction**. Today's prover constructor validates raw and committed shapes before calling `prove`. Share the setup builder and validator with the existing path, passing the effective setup blowup. For the combined encoding, use raw original rows and widths in instance order, commit public polynomials on `2BN_i` points with the canonical shift for that order, and sort setup matrices by `(N_i, index)`. Retain presence, width, raw-height, tree-height and alignment checks, including checked order arithmetic. Under the same deterministic commitment configuration, the public setup depends on `N_i` and `B` and can be reused across mask budgets and prover RNGs. A verifier takes a trusted root. The per-proof planner can only be built on its side once it validates the original heights in the proof. [Setup builder and validator](../crates/lifted-stark/src/preprocessed.rs) · [Instance construction](../crates/lifted-stark/src/prover/mod.rs)

## One interpretation of the proof on all three paths

Reuse the stage-1 `BlindingPlan` and step-2 domain descriptors. Carry the original `TraceOrder` and the private permutation alongside them. Derive geometry once per proving, verifying, or parsing invocation. Share the helpers for binding the prefix, forming OOD points, and constructing physical commitment groups. Group widths below are logical base-field widths before PCS alignment.

| Use | Agreed interpretation |
| --- | --- |
| Proof header and statement | Store the existing original log heights in **instance order**. Validate proof-supplied heights against the AIRs and host/field limits before using them. Derive `m_i, M_i, ℓ_i, Δ_i, L, D` locally. |
| Public setup | Group 0 when present, matrices in original-height order, tree depth `log₂(2B · max_preprocessed N_i)`. Use the original instance index to look up its setup matrix. |
| Main, aux and quotient | Tree depth `log₂(2BL)`. Main/aux widths and scalar messages follow `(M_i, index)`. Quotient widths are `[D·e, e]` with `e=EF::DIMENSION`. Only matrix 0 supplies quotient OOD claims. |
| AIR checks | Sample `z` via `pcs_max`; open ordinary sources at `z` and `ω_L z`. The PCS already lifts the private matrix to `z^ℓ_i`; use its returned value directly. Selectors and original public polynomials use `z^(L/N_i)`, and period-`p` columns use `z^(L/p)`. |
| Structured result | `log_trace_heights()` reports original heights in instance order. `air_order()` reports the actual private permutation indexing the proof's main, auxiliary, and per-AIR scalar data. Replay stores the original heights and the private permutation separately. |

**Transcript prefix.** Use the usual challenger pre-bound to the AIR and PCS configuration. For the combined path, absorb a dedicated field tag (four bytes `BLND`) and `log_h`, then use the existing `DEEP` tag and locator, observe the trusted setup root when present, call `statement.observe` with the original log heights, and observe the original trace shape. The plain path keeps its original prefix and the DEEP-only path starts with its existing DEEP binding. The proof carries its current transcript and original-height header. The verifier selects the profile independently of the proof. [Existing mask binding](../crates/lifted-stark/src/pcs/mod.rs) · [Proof data and reader](../crates/lifted-stark/src/proof.rs)

**Prover.** Commit blinded main matrices in private order, then sample auxiliary challenges. Construct raw auxiliary rows and scalars from the original main rows and raw public setup in instance order. Check `eval_external` with original heights, then reorder the auxiliary matrices and messages into private order, flatten extension columns, and commit. Send the aux root and scalar messages before sampling the constraint challenges. Call the step-2 quotient with those challenges, bind its root, and open the trees at the two OOD points using `pcs_max`. Use the test fixture's public scalar messages for this milestone. [Current prover sequence](../crates/lifted-stark/src/prover/mod.rs)

**Verifier and replay.** Use the same transcript prefix, private ordering, group depths, and OOD points. Fold each AIR numerator in private order, scatter received auxiliary scalars back to instance order for `eval_external`, and check `folded(z) = (z^L−1) · reconstruct(z, D chunk values)` on the `DL` reconstruction descriptor. The PCS already checks `R(x) + β_DEEP · ordinary_DEEP(x)` at authenticated query rows. Replay parses the aligned openings and hints and finalizes the digest. Cryptographic and AIR validity are checked by `verify`. [Native verifier](../crates/lifted-stark/src/verifier/mod.rs) · [Structured PCS parsing](../crates/lifted-stark/src/pcs/proof.rs)

## Acceptance checks

1. **Full round trip.** Run from original trace rows through `prove`, `verify`, and `from_data`. Reuse step 2's degree-nine fixture with `h=4, B=8, L=64, D=8`, including a nonzero high quotient tail. Expected original log heights are `[5,3,4,6]` and private `air_order()` is `[2,0,1,3]`. Check equality of all three digests and the independent quotient equation at the transcript-sampled `z`. Give the fixture distinct public auxiliary scalars and a height-sensitive external assertion so the wrong inverse permutation is observable.
2. **Setup present and absent.** Exercise mask group indices 3 and 2. In the setup case give instances 1 and 2 distinguishable public columns. Their setup order is `[1,2]`, opposite to their order in the private trees. Their setup matrices have 128 and 256 rows, so the public tree depth is 8 while the private and quotient trees have depth 10. Verify current/next openings against direct evaluation. Build setup once and reuse it for two proves. Reject a legacy-sized bundle at the combined prover constructor and a wrong trusted root at verification.
3. **Binding and malformed input.** For an AIR with `N=64,D=1`, `log_h=1` and `log_h=2` yield identical commitment geometry. Check that the budget changes the transcript challenge and that a proof verifies only under its selected budget. Cross-check combined versus plain and DEEP-only verification. Exercise invalid original heights, a derived domain beyond two-adicity, and truncated or trailing transcript data. Require typed errors. Assign verification failures and structural replay failures to their respective entry points.
4. **Compatibility.** Take fixed-fixture plain and seeded DEEP-only transcript/digest baselines before the shared refactor and compare afterward. Compare complete valid transcripts or their deterministic fingerprints. Existing tests provide the setup, malformed-header, and digest-parity patterns. Run focused native tests with the crate's default and no-default-features configurations after integration. [Setup and replay tests](../crates/lifted-stark/src/testing/test_preprocessed.rs) · [Malformed proofs](../crates/lifted-stark/src/testing/test_tiny_air.rs) · [External assertions](../crates/lifted-stark/src/testing/test_external_assertions.rs)

## Results

The mixed-height test reuses the same public setup for two proving seeds. Public matrix heights are 128 and 256. Main, auxiliary and quotient commitments change with the seed. The verifier and reader produce the prover's digest. Direct evaluation at the sampled `z` checks both public openings and the eight-chunk quotient identity. Tests also exercise missing setup, a wrong setup root, a wrong budget with identical geometry, cross-profile proofs, oversized height headers, and malformed transcripts. [Native integration tests](../crates/lifted-stark/src/testing/test_blinded_quotient/native.rs)

The compatibility run compared the original heights, full field and commitment streams, and final digest against step two for four fixed proofs. It used the 16-row squaring fixture, an optional four-row counter setup, and seed 1037 for DEEP masking. All four captures matched. [Fixture](../crates/lifted-stark/src/testing/test_preprocessed.rs) · [Validation log](zk-log.md#2026-11-29--third-native-integration-patch-implemented)

## Native VM profile decisions

- The VM uses the supplied AIR lifting guarantee and the two-opening schedule. The native polynomial budget rounds 60 base-field observations up to 64 coefficients. The proof still transmits the existing per-AIR LogUp scalars pending the separate LogUp work. [Profile](../air/src/config.rs)
- The verifier derives the PCS capacity from authenticated original heights, charges the additional DEEP batching power, and accounts for the rounded source-degree slack in the OOD term. [Security accounting](../air/src/security.rs)
- Eidos uses a fresh private salt seed per proof and a separate reproducible public seed for And8. The native verifier pins the doubled And8 root. Recursive advice generation rejects this native-only format. [Setup and roots](../prover/src/lib.rs) · [Recursive adapter](../verifier/src/recursive/mod.rs)
