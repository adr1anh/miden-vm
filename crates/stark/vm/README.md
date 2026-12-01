# Miden VM STARK backend

This crate implements the VM relation: STARK proving and verification, concrete setup and
configuration, security reporting, and recursive verifier inputs. Native verification is
available without default features. `std` enables shared setup and circuit caches; `prover`
enables proving, and `concurrent` enables parallel computation.

Execution and trace construction live in `miden-processor`. Both packages use the completed
`miden_air_definitions::vm::VmTrace`; this backend has no normal dependency on processor.
`miden-prover` and `miden-verifier` entrypoints coordinate execution proofs, precompile obligations,
and application acceptance policy.

## Trace construction and budgets

For an ordinary VM proof, supply the canonical budget when building the trace.

```rust,ignore
let budget = miden_vm_stark::memory::canonical_budget(max_prover_memory_bytes);
let trace = vm_witness.build_trace(&budget)?;
let hash_lde_blocks = false;
let proof = miden_vm_stark::prover::prove(trace, hash_function, hash_lde_blocks)?;
```

Set `hash_lde_blocks` to `true` to hash completed blocks during the final trace LDE when the
commitment scheme supports it.

`memory::default_budget()` uses a 64 GiB limit. The supplied value carries a shared
`miden_stark::memory::ProverMemoryModel` and the caller's byte limit. Processor applies an early
chiplet cap, a raw fragment-buffer check, and a budget check on the final padded heights.
The model estimates dominant VM proving allocations, including preprocessing and hash scratch.
It does not bound total process memory, concurrent proofs, or cached setups for other configurations.

Use `miden_vm_stark::debug::check_constraints(&trace)` to evaluate production constraints over a
completed trace. `VmTrace` provides trace inspection and buffer access.

Authored constraints and statement semantics live in `miden_air_definitions::vm`. The backend
consumes native evaluators and embedded ACE instructions from `miden-air` without compiling AIRs
at runtime.

`miden_air::vm::config` defines PCS presets and accepted relation, circuit, and setup digests;
`setup::config::eidos_config` supplies the VM transcript domain. Generated security geometry and
constants live in `miden_air::vm::security`; this backend's `security` module constructs the
VM-specific inputs to the shared estimator. Generic configuration factories and security estimators
live in `miden_stark::{config,security}`.

## Native blinded Eidos proofs

For an execution with no deferred precompile work, build the trace with
`memory::blinded_budget(max_prover_memory_bytes)` and pass it to `prover::prove_zk(trace, rng)`
with fresh private randomness. The execution claim and original AIR heights are public. Per-AIR
LogUp summaries are public. Blinding those summaries is separate work.

For each AIR, the prover and memory model start from its padded height and use the mask budget
and quotient degree to compute the height after physical repetition. The PCS coefficient capacity
is twice that height. The memory estimate uses these capacities and includes quotient interpolation,
the DEEP mask and composition, and commitment salts.

With `D` quotient chunks, the encoder uses the `D` original reconstruction cosets and one
supplementary coset. An AIR at maximum degree evaluates constraints directly on these `D + 1`
cosets. A lower-degree AIR evaluates its smaller regular grid, extends the quotient by FFT and
selects the same cosets for aggregation. For `D = 8`, the aggregate has nine columns per row.

Core, Chiplets, and And8 permit physical repetition. Closing any one original-height
block preserves their constraints, including the lookup accumulator's anchored first row.
EidosCompression reads its successor in a final lookup denominator. The ZK trace builder
pads it to at least 256 original rows before counting lookups, so it can use lift one.

For And8, `N = 65,536` and the PCS blowup is `B = 8`. Both modes use one unsalted public
tree with `2BN` leaves. Ordinary query `j` authenticates leaf `2(j mod BN)`. A blinded
query can also select an odd leaf. The quotient evaluator reads only the required native
grid (at most `4N` points for And8) and wraps lookup indices at that grid's length.
The full tree supplies authenticated rows at the additional PCS query points. Its
bit-reversed prefix supplies the ordinary LDE without a second cached setup.

`verifier::verify(claim, &vm_proof)` reads the mode and hash function from the serialized
`StarkProof`. Both Eidos modes use the same PCS parameters and public And8 setup. After
verification, the VM derives the maximum PCS coefficient capacity from the proof's per-AIR
heights and, in ZK mode, their corresponding lifts. The conjectured estimate includes the additional
DEEP batching term and allows one more source degree in the out-of-domain bound. The proven
estimate is unavailable for this mode until the proximity and list-decoding analysis covers
the committed mask in `C(X) = R(X) + β D(X)`.

The native prover sets its witness mask budget from the opening schedule. Each of the 27 FRI
query indices opens one row in each input tree. Reconstructing the quotient at that row can
depend on its successor, which gives at most 54 base-field observations per witness column.
Opening the quotient at `z` and `ωz` can depend on witness values at `z`, `ωz`, and `ω²z`.
These three quadratic-extension values account for six more base-field observations. Rounding
60 up to a power of two gives 64 random coefficients per column. FRI folding rows belong to
the masked composition. This calculation sizes the honest prover's masks. The verifier checks
the transmitted lifts and PCS capacities. A joint simulation of the witness, quotient and DEEP
messages remains open.
