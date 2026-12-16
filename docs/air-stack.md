# Native AIR implementation plan

We want to write each equation once and use it to check a trace, produce a proof,
verify a proof and compile the recursive verifier. Today the builder owns both
the rows we read and the assertions we emit. We also ask every AIR to construct
a witness, even when the caller only wants to inspect its equations.

The stack starts at `next-air` (`38b8e6ea8`). Each branch below builds on the
previous one. The fixtures in `crates/air/generated/tests/fixtures` record the
starting VM and precompile registries, relation digests, ACE commitments and
fixed roots. Rebuild these from the authored AIRs after each change. Investigate
any difference before updating a fixture.

The original stack spans [#31](https://github.com/adr1anh/miden-vm/pull/31)
through [#43](https://github.com/adr1anh/miden-vm/pull/43). The mapping below
tracks responsibilities. Some changes move across the old PR boundaries.

| Step | Original PRs | What moves together |
| --- | --- | --- |
| 1 | #36, plus baseline fixtures | Declare dimensions before allocating a witness |
| 2 | #31 and #36 | Move witness construction and its callers once |
| 3 | #32 and #35 | Borrow the row and bind the lifetime of prepared inputs |
| 4 | #37 and the analysis in #38 | Establish what gets recorded before lowering it |
| 5 | #33 and #40 | Move lookups directly to borrowed expressions |
| 6 | #34, #38, #41 and #43 | Switch compiler and runtime together, then delete adapters |
| 7 | #39 | Change proof geometry once all consumers use descriptors |
| 8 | #42 | Pin setup against the final relation and configuration |

## 1. Declare the shape (`air-v2/01-spec`)

Freeze the reference observations first. Collect the main and auxiliary widths,
input counts, periodic columns and optional fixed dimensions in `AirSpec`.
For example, BytePairLut declares five fixed columns at log height 16. Reading
its shape should never build the 65,536 rows. Check the factory output when
setup actually requests the matrix. Keep a single source of dimensions as we
move off the old layout accessors.

The fixed part of the declaration looks like this.

```rust
let fixed = PreprocessedSpec { width: 5, log_height: 16 };
assert_eq!(air.spec().preprocessed, Some(fixed));
```

The matrix contains 327,680 field elements. A counted test AIR
checks that inspecting dimensions leaves its factory, preparation and witness
counters at zero. Setup still checks presence, width, complete rows and height
when it has a real matrix. The first migration derives the spec from the old
accessors. Step 6 removes those accessors once generated code reads the spec.

## 2. Construct auxiliary witnesses (`air-v2/02-witness`)

Implement `AirWitness<F>` once per base field. The challenges determine the
extension field for each call to `build_aux_trace`. Pass the borrowed
fixed table and each AIR's challenge prefix in `AuxTraceInputs`. Return the
columns and ordered exports together. Allocate the full auxiliary width once.
Check the nineteen LogUp columns of the twenty-column PVM Eidos witness against
an independent accumulation, then check its final register separately. Reject
malformed fixed and auxiliary dimensions even if the equations ignore a column.
These are trusted construction invariants. A violation panics in release builds too.

The [shared Eidos witness](../crates/air/source/src/shared/eidos/witness.rs)
fills the last column in place.

```rust
let mut aux = build_logup_aux_trace(air, inputs);
fill_aux_register(inputs.main, &mut aux.columns, register_column, inputs.challenges[1]);
aux
```

The lookup driver writes with a stride of 20 from the start. The old path
needed to copy every 19-column row to make room for the register. The test
compares every entry in the prefix and its export against a slow accumulator.
An AIR used only by a verifier can omit this method altogether.

## 3. Evaluate borrowed rows (`air-v2/03-rows`)

Separate `Frame`, `UniformInputs` and `AssertionSink`. Bind preparation to the
exact inputs of a pass. Store shared terms in `Prepared<E>`, where `E` is the
extension expression type. Check that packed batches share one preparation and
that local checking prepares once for each of its two passes. Port ordinary
equations first. Keep the existing builder entry point only where a remaining
consumer still needs it.

For a squaring trace starting at 2, the first three rows are 2, 4 and 16.
The equation reads the same borrowed cell before and after a mutable sink call.

```rust
let x = &frame.main.current[0];
sink.when(frame.transition()).assert_eq(frame.main.next[0].dup(), x.square());
sink.when(frame.first_row()).assert_eq(x.dup(), inputs.public(0));
```

The transition selector excludes the wrap from the last row to the first.
A session can cache an expression like β² + export × public across packed
batches. The checker's first pass uses placeholder exports. Its second pass
uses real exports, so it must prepare again.

## 4. Record and analyze assertions (`air-v2/04-capture`)

Give each symbolic input an address, including its row offset. Record base and
extension assertions in emission order. Derive the layout, degree bounds and
structural fingerprint together. Keep the checked descriptor and expressions
paired. Read the specification once and count symbolic evaluations in tests so
a new metadata consumer cannot accidentally replay the equations. Test repeated roots, gated zeroes, periodic inputs, arithmetic overflow
and unsupported heights before switching any proof geometry.

On a constant trace, reading column zero at offsets zero and one gives
the same value. Those are still different inputs in a symbolic recording.
The [capture test](../crates/stark/core/src/air/capture.rs) also records
a base assertion, an extension assertion and a zero-gated base assertion.

```text
emission     0          1            2
class        base       extension    base
fold weight  α²         α            1
```

Deleting the last zero would shift the first two weights. The descriptor
therefore records the full layout. Its fingerprint covers expression structure
and input addresses. The fixed matrix contents are checked separately in step 8.

## 5. Share lookup declarations (`air-v2/05-logup`)

Move straight to borrowed expression rows. Run the same declaration for
witnesses, constraint evaluation and diagnostics. Check the last-to-first edge,
parallel chunk boundaries, normalized export and auxiliary prefix. Prove and
verify an expression lookup, compare the complete witness with a slow accumulator
and check that the extra suffix stays intact. Record ordinary assertions before
the ordered LogUp assertions using non-`Copy` expressions. Remove
unused alternate descriptions and unchecked interaction degree arguments.
Keep the encoded batch operations used by Eidos.

[UintAdd](../crates/air/source/src/precompiles/uint/add/mod.rs) consumes
operand a alone, then b and c together. A single multiplicity has degree two
and a denominator has degree one.

```text
single    m₁/d₁                         degrees (2, 1)
pair      (m₁d₂ + m₂d₁) / (d₁d₂)       degrees (3, 2)
```

The pair used to inherit the single hint. Keep the group and column checks
and remove the unused per-interaction hints. On a concrete row with an
inactive batch, skip its closure entirely. A test puts a panic inside that
closure to show the prover never evaluates it.

## 6. Compile the same recording for Rust and ACE (`air-v2/06-compiler`)

An author implements `spec` and `eval` together on `Air`. Fixed matrices and
auxiliary witnesses belong to `AirWitness`. Call `air.preprocessed_trace()`
without selecting an extension field. Every `Air` implements `AirKernel` through
a blanket implementation that calls `eval` with no cached state. Symbolic capture
calls the same equations. Generated kernels implement `AirKernel` on separate types
and can prepare shared terms. The compiler requires an authored `Air` at its
entry point, so a generated kernel cannot be fed back into code generation.

```rust
let capture = capture_checked(&air)?;
let session = EvaluationSession::bind(&air, inputs);
session.eval(&first_frame, &mut sink);
session.eval(&second_frame, &mut sink);
```

The checked capture owns the descriptor, graph and ordered roots. Check the
input addresses and assertion classes against the layout before emission.
A synthetic evaluator exercises every input namespace and compares all 16
outputs with independently calculated values across two rows.

Lower the ordered assertions once. Preserve the class of each occurrence and
its position in the fold, including zeroes. Emit typed prepared arrays and
descriptors with the generated kernels. Compare source and generated kernels,
check ACE at sampled points and remove the remaining Plonky3 AIR adapters.
Keep changes to benchmark workloads visible in review.

The [compiler regression](../crates/miden-constraint-compiler/src/backend/rust_eval.rs)
uses just two graph nodes for four assertions.

```rust
let roots = vec![
    (Class::Ext, x), (Class::Base, x),
    (Class::Ext, zero), (Class::Base, x),
];
```

The node tells us which value to compute. Each occurrence tells us where and
how to fold it. Recording the class on the node would lose the distinction
between the first two emissions. Generated Rust uses typed arrays for prepared
terms. ACE consumes the same ordered symbolic representation. Both can now
drop the old recording builder.

The benchmark CLI loses batch mode and the upstream Keccak and BLAKE3 AIRs.
It still accepts both commitment hashes, for example `bench -H keccak miden:15`.
The default workload becomes `miden:18`.

## 7. Size the quotient (`air-v2/07-quotient`)

Switch proving, verification, proof parsing, ACE and memory estimation together.
At height n, degree n needs two chunks. Exercise this with a trace supported
only on the last row and the constraint x² times the transition selector
squared. Use the maximum required width across supported heights. Check the
benchmark's actual widths and keep cold memory queries allocation-free.

For [four rows](../crates/stark/core/src/testing/test_per_air_degree.rs)
take x = [0, 0, 0, 1]. Its interpolating polynomial has degree three.
The degree-one transition selector T vanishes on the last row, so both
expressions below vanish everywhere on the trace.

| Constraint | Degree before division | Degree after dividing by X⁴ − 1 | Chunks |
| --- | ---: | ---: | ---: |
| x²T | 7 | 3 | 1 |
| x²T² | 8 | 4 | 2 |

One chunk holds the coefficients of X⁰ through X³. Raw degree multiples
are two in both cases. For each supported log height h the required count is
`1 + (degree >> h)`. Round the maximum up to a power of two. ACE derives
the shared width from the relation, so callers specify only the layout.

```rust
let artifacts = build_ace_dag_for_air(&air, LayoutKind::Masm)?;
```

The benchmark evaluates the same constraints and traces twice. The testing-only
`prove_with_uniform_quotient` baseline evaluates both AIRs at the checked
eight-chunk maximum. The normal prover uses eight and four, then upsamples
the smaller quotient. Both proofs must have the same transcript digest.

## 8. Bind fixed setup (`air-v2/08-setup`)

Keep the trusted root with ordered relation fingerprints, PCS blowup and LMCS
alignment. Compare accepted metadata with the current statement. Swap four-
and eight-row tables to exercise a change of ownership that preserves the
sorted commitment. Rebuild trusted roots separately to detect changes to the
matrix contents. Only the commitment enters the transcript.

Suppose AIRs A and B own tables of heights four and eight. Reassign them
so A owns eight and B owns four. Sorting the tables by height produces the
same tree. The [regression](../crates/stark/core/src/testing/test_preprocessed.rs)
checks that the intended identity fails for the reassigned statement at AIR zero.

```rust
let pin = miden_air::vm::config::SETUP.eidos();
let verifier = VerifierInstance::new(&config, &statement, Some(pin))?;
```

If a prover already has a setup, `prover.check_constraints()` borrows its fixed
matrices for both passes and auxiliary construction. The same instance can
then produce a proof without invoking the fixed-table factories again.

The VM and precompile Eidos roots also coincide today. Their registries have
four and twelve AIRs, so swapping pins must fail. Production verifiers load
the accepted fingerprints independently of the statement. Calling
`SetupIdentity::new(root, &statement, &config)` instead declares that pairing
trusted and cannot detect drift from an earlier pairing. Rebuilding all three
commitment schemes checks the actual table contents against the accepted roots.

## Review after each PR

Compare the diff with its parent, recheck the relevant invariant and run the
focused checks. Record the evidence and any change to the next step in the PR
description. Remove obsolete paths as soon as their last consumer migrates.
Before publishing, verify the destination refs and every outgoing signature.
