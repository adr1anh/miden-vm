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

## 1. Declare the shape (`air-v2/01-spec`)

Freeze the reference observations first. Collect the main and auxiliary widths,
input counts, periodic columns and optional fixed dimensions in `AirSpec`.
For example, BytePairLut declares five fixed columns at log height 16. Reading
its shape should never build the 65,536 rows. Check the factory output when
setup actually requests the matrix. Keep a single source of dimensions as we
move off the old layout accessors.

## 2. Construct auxiliary witnesses (`air-v2/02-witness`)

Implement `AirWitness<F>` once per base field. The challenges determine the
extension field for each call to `build_aux_trace`. Pass the borrowed
fixed table and each AIR's challenge prefix in `AuxTraceInputs`. Return the
columns and ordered exports together. Allocate the full auxiliary width once.
Check the nineteen LogUp columns of the twenty-column PVM Eidos witness against
an independent accumulation, then check its final register separately. Reject
malformed fixed and auxiliary dimensions even if the equations ignore a column.

## 3. Evaluate borrowed rows (`air-v2/03-rows`)

Separate `Frame`, `UniformInputs` and `AssertionSink`. Bind preparation to the
exact inputs of a pass. Store shared terms in `Prepared<E>`, where `E` is the
extension expression type. Check that packed batches share one preparation and
that local checking prepares once for each of its two passes. Port ordinary
equations first. Keep the existing builder entry point only where a remaining
consumer still needs it.

## 4. Record and analyze assertions (`air-v2/04-capture`)

Give each symbolic input an address, including its row offset. Record base and
extension assertions in emission order. Derive the layout, degree bounds and
structural fingerprint together. Keep the checked descriptor and expressions
paired. Test repeated roots, gated zeroes, periodic inputs, arithmetic overflow
and unsupported heights before switching any proof geometry.

## 5. Share lookup declarations (`air-v2/05-logup`)

Move straight to borrowed expression rows. Run the same declaration for
witnesses, constraint evaluation and diagnostics. Check the last-to-first edge,
parallel chunk boundaries, normalized export and auxiliary prefix. Remove
unused alternate descriptions and unchecked interaction degree arguments.
Keep the encoded batch operations used by Eidos.

## 6. Compile the same recording for Rust and ACE (`air-v2/06-compiler`)

Lower the ordered assertions once. Preserve the class of each occurrence and
its position in the fold, including zeroes. Emit typed prepared arrays and
descriptors with the generated kernels. Compare source and generated kernels,
check ACE at sampled points and remove the remaining Plonky3 AIR adapters.
Keep changes to benchmark workloads visible in review.

## 7. Size the quotient (`air-v2/07-quotient`)

Switch proving, verification, proof parsing, ACE and memory estimation together.
At height n, degree n needs two chunks. Exercise this with a trace supported
only on the last row and the constraint x² times the transition selector
squared. Use the maximum required width across supported heights. Check the
benchmark's actual widths and keep cold memory queries allocation-free.

## 8. Bind fixed setup (`air-v2/08-setup`)

Keep the trusted root with ordered relation fingerprints, PCS blowup and LMCS
alignment. Compare accepted metadata with the current statement. Swap four-
and eight-row tables to exercise a change of ownership that preserves the
sorted commitment. Rebuild trusted roots separately to detect changes to the
matrix contents. Only the commitment enters the transcript.

## Review after each PR

Compare the diff with its parent, recheck the relevant invariant and run the
focused checks. Record the evidence and any change to the next step in the PR
description. Remove obsolete paths as soon as their last consumer migrates.
Before publishing, verify the destination refs and every outgoing signature.
