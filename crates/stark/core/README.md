# Lifted STARK Protocol

Multi-trace STARK prover and verifier using LMCS commitments, DEEP quotient
batching, and lifted FRI for low-degree testing.

This README describes the protocol. For caller examples, see the
[prover](src/prover/README.md) and [verifier](src/verifier/README.md) guides.

## Overview

This crate owns shared AIR contracts, transcript channels, LogUp lookup support,
configuration factories, common MASM advice encoding, and the lifted STARK prover and
verifier. Production AIR owns relation-specific PCS presets and protocol versions; relation
backends construct configurations with the corresponding transcript domains.

```
miden-stark              ← this crate
├── src/prover/                    ← Proving: trace commitment, constraint evaluation, quotient construction
├── src/verifier/                  ← Verification: OOD check, quotient reconstruction, transcript canonicality
├── src/pcs/                       ← PCS (DEEP + FRI)
├── src/lmcs/                      ← Merkle commitments with lifting
├── src/air/                       ← AIR contracts, statements, and symbolic analysis
├── src/transcript/                ← Fiat-Shamir channels
├── src/lookup/                    ← Generic LogUp mechanisms
├── src/recursive/                 ← Shared MASM proof payloads, Merkle advice, and request packaging
└── src/config/                    ← Shared hash configurations and transcript initialization
```

The system supports **multiple traces of different power-of-two heights of at
least 2 rows**. Shorter traces are virtually lifted to the maximum height via
LMCS upsampling, so the PCS and verifier operate on a single uniform view.

## Notation

The notation and math sketch below use ordinary trace heights. The
[blinded profile](#blinded-proofs) also has a repeated witness height and a PCS coefficient capacity.

- `N = 2^n`: maximum trace height across all traces in a proof.
- `n_j`: height of trace `j`.
- `r_j = N / n_j`: lift ratio (a power of two).
- `H`: two-adic subgroup of size `N` with generator `omega_H`.
- `g`: canonical coset shift for the maximum LDE order.
- `D`: quotient-domain blowup, derived per AIR from its constraint degree; the batch value is the max over AIRs.
- `gJ`: quotient-domain coset (size `N * D`).
- `gK`: PCS/LDE coset (size `N * B`, where `B` is the FRI blowup).
- `z`: global out-of-domain point sampled once.
- `z_next = z * omega_H`: "next row" point for max height.

When referring to LMCS, a *tree index* means a bit-reversed leaf index.

## Liftable AIR Assumption

LMCS makes shorter traces indistinguishable from explicit repetition at height
`N`. This is safe only if the AIR constraints are compatible with that lifted
view.

Informally, an AIR is "liftable" if transition constraints do not rely on the
wrap-around row (last -> first) unless that behavior is explicitly constrained.
See the "Mathematical background" in `src/prover/README.md` and
`src/verifier/README.md` for a deeper discussion and sufficient conditions.

## AIR ordering

**Instance order** is the order of AIRs in the statement. Traces and public inputs
are indexed by their AIR's position. **Commitment order** is the order of trace
matrices in a tree, shortest first, with ties broken by instance index.

For ordinary witnesses, sorting by original trace height gives commitment order.
Witness blinding can repeat each trace by a different factor. For example, repeating
an 8-row trace four times gives it 32 rows, while a 16-row trace can stay at 16.
The blinded LDE scales both repeated heights by the same factor, so the 16-row trace
now comes first in the main and auxiliary commitments. Public setup still sorts its
matrices by original height.

The caller binds the AIR list into the Fiat-Shamir challenger in instance order.
Both sides derive commitment order from that list, the original heights in the proof,
and the protocol parameters.

## Blinded proofs

`ProverInstance::new_blinded` takes a private mask budget. Configure the verifier with
`VerifierInstance::new(&config, &statement, setup_root)?.with_zk(true)`. Both sides observe the
trusted setup root, the statement inputs, then the length and contents of the public shape.
For a batch of `n` AIRs the ordinary shape has `n` original log heights. The ZK shape appends
`n` log physical lifts in the same statement order. This binds the opening layout even when
all lifts equal one. Physical repetition requires an AIR that opts into block extraction via
`LiftedAir::supports_physical_lift`.

For AIR `j`, let `n_j` be its original height and `M_j` its height after physical
repetition. For the largest chunk count `D`, the quotient evaluator selects `D+1`
of the `2D` native cosets. Lower-degree AIRs use their smaller FFT grids before resampling.
Raising a witness point to `M_j / n_j` selects its original-height selector and public row. Both profiles fold
in commitment order and select public inputs by instance index. Let `L = max_j M_j`,
and write `Q(X) = Σ_k X^k A_k(X^L)`. Since `deg Q < (D+1)L`, each `A_k` has degree
at most `D`. The encoder interpolates each of the `D` reconstruction cosets and one
supplementary coset with a batched length-`L` inverse FFT. Removing the coset shifts
gives `A_k` at `D+1` distinct nodes. Its leading coefficient is the divided difference
at those nodes and supplies the residual in the last chunk. The other `D−1` chunks
carry independent masks. Their barycentric combination gives `Q(z)` and the PCS
tests coefficient capacity `2L`. The verifier
samples `z` outside the PCS subgroup and LDE coset and uses the height-`L` subgroup
generator for the next-row step.

The final blinded commitment holds two full-height matrices, `[quotient_chunks, R]`.
Only the chunks have OOD claims. At each PCS query the verifier authenticates both
complete padded rows. It checks the logical mask width before padding and reconstructs
`R(x)` from its extension-field basis limbs. FRI tests `R(x) + β_points · DEEP(x)`,
where `β_points` is the PCS opening-point batching challenge. The batch mask budget
`h = 2^log_h` applies to each witness mask and each independent quotient-chunk mask.
The separate DEEP mask `R` has `2L` extension-field coefficients.

## Protocol Summary

### Ordinary prover

1. **Validate and bind instance shape** — Validate runtime inputs, observe the optional setup
   root, call `Statement::observe`, then observe the instance count and original log trace
   heights in instance order.
2. **Commit main traces** — LDE each trace on its lifted coset, bit-reverse
   rows, build LMCS tree. Send root.
3. **Sample randomness** — Squeeze auxiliary randomness from the Fiat-Shamir
   channel. Build and commit auxiliary traces, then send their scalar values in commitment order.
4. **Sample challenges** — `alpha` (constraint folding) and `beta`
   (cross-trace accumulation).
5. **Evaluate per-AIR quotients** — For each trace in ascending height order,
   evaluate AIR constraints on that AIR's native quotient domain using
   SIMD-packed arithmetic and divide by its trace vanishing polynomial.
   Produces Q_j per trace.
6. **Accumulate quotients** — Fold across traces:
   `acc = cyclic_extend(acc) * beta + Q_j`.
7. **Commit quotient** — Decompose Q into D chunks via fused iDFT + coefficient
   scaling + flatten + DFT pipeline. Commit via LMCS.
8. **Sample OOD point z** — Rejection-sampled to lie outside H and the LDE
   coset.
9. **Open via PCS** — Delegate to the internal `pcs` modules.

### Ordinary verifier

1. **Validate and bind instance shape** — Validate proof heights against the AIRs, including
   their fixed preprocessing heights. Observe the optional setup root, statement inputs and
   original trace shape in the same order as the prover.
2. **Read the header** — Replay the roots, auxiliary scalars and challenge draws through the
   OOD point `z`, then derive `z_next = z * omega_H` using the maximum trace subgroup generator.
   Structured replay and streaming verification use the same reader.
3. **Verify PCS openings** — Authenticate the openings at `[z, z_next]`.
4. **Evaluate constraints at OOD** — For each AIR, evaluate selectors and periodic polynomials
   at its lifted point `y_j = z^{r_j}`. Fold constraints with alpha and accumulate with beta.
5. **Evaluate external assertions** — Call `Statement::eval_external` with the challenges,
   auxiliary scalars and original heights in instance order. Check that each assertion is zero.
6. **Check the quotient identity** — Reconstruct `Q(z)` by barycentric interpolation over the
   `D` quotient chunks and check `accumulated == Q(z) * Z_H(z)`.
7. **Finalize the transcript** — Check that all proof bytes have been consumed and return the digest.

## Math Sketch

### Multi-Trace Lifting

Each trace j has height `n_j = n_max / r_j` where `r_j` is a power-of-two
lift ratio. The committed polynomial is `p_j(X^{r_j})`, so opening the LMCS
commitment at `z` yields `p_j(z^{r_j})`. The coset shift for trace j
is `g^{r_j}`, where `g` is the shift of the maximum LDE coset.

### Constraint Folding

For a single trace, constraints `C_0, C_1, ...` are folded via Horner
accumulation:

```
folded = (...((C_0 * alpha + C_1) * alpha + C_2)...) * alpha + C_k
```

This avoids precomputing alpha powers and does not require knowing the
constraint count ahead of time.

### Cross-Trace Accumulation

Per-AIR quotients from traces of increasing height are combined:

```
acc = cyclic_extend(acc) * beta + Q_j
```

where `Q_j` is the AIR's folded constraint numerator divided by its trace
vanishing polynomial on the native quotient coset `gJ_j`. If an AIR uses a
smaller quotient degree than the batch maximum, `Q_j` is first low-degree
extended along the quotient-degree axis. `cyclic_extend` then repeats the
accumulator via modular indexing (`i & (len - 1)`) to match the next trace's
quotient domain size.

Vanishing division is therefore per-AIR, not a final global division pass.

### Quotient Decomposition

The ordinary quotient has degree below `N * D`. Chunk `q_t` is the unique
polynomial of degree below `N` that agrees with `Q` on the coset `g · ω_J^t · H`.
The prover commits evaluations of all chunks over the LDE domain. The verifier
reconstructs `Q(z)` from their openings using barycentric interpolation.

```
Q(z) = (sum_t w_t * q_t(z)) / (sum_t w_t)
    where w_t = omega_S^t / (u - omega_S^t),  u = (z/g)^N
```

### Virtual OOD Point

For a trace with lift ratio `r_j`, the effective OOD evaluation point is
`y_j = z^{r_j}`. The verifier evaluates selectors and periodic polynomials
at `y_j`, and the opened trace values already correspond to `p_j(y_j)`.

## Optimizations

- **SIMD constraint evaluation** — Constraints are evaluated on `PackedVal::WIDTH`
  points simultaneously. Main trace stays in base field; only auxiliary columns
  use extension field arithmetic.
- **Horner folding** — Constraint accumulation via `acc = acc * alpha + C_i`
  avoids precomputing and storing alpha powers.
- **Fused quotient pipeline** — iDFT, coefficient scaling by `(omega^t)^{-k}`,
  flatten to base field, zero-pad, forward DFT — all in one pass, no redundant
  coset operations.
- **Periodic vanishing exploit** — On each AIR's quotient coset `gJ_j`,
  `Z_{H_j}(x)` takes only `D_j` distinct values; batch inverse computes those
  once.
- **Zero-copy quotient domain** — `split_rows().bit_reverse_rows()` gives a
  natural-order view of committed LDE data without copying.
- **Efficient periodic columns** — Only `max_period * blowup` LDE values
  stored per periodic table; accessed via modular indexing.
- **Cyclic extension** — Cross-trace accumulation uses bitwise AND for
  modular indexing (power-of-two sizes).
- **Parallel execution** — Rayon parallelism throughout constraint evaluation
  and per-AIR quotient division (gated by `concurrent` feature).

## Entry Points

| Item | Purpose |
|------|---------|
| `ProverInstance::prove` | Prove an ordinary batch of AIR instances |
| `ProverInstance::new_blinded` | Prepare a blinded batch and supply private randomness to its `prove` method |
| `ProverStatement` | Validated proving input: a `Statement` plus per-AIR main witness traces in instance order |
| `Statement` | A `MultiAir` plus validated per-proof caller inputs (`air_inputs`, optional `aux_inputs`) |
| `MultiAir` | Trusted statement definition: AIR instances, cross-AIR assertions, and statement observation hooks |
| `VerifierInstance::verify` | Verify a proof for the selected profile and return its transcript digest |
| `VerifierInstance::verify_with_capacity` | Verify and also return `log_max_capacity`, the base-two logarithm of the maximum PCS coefficient capacity |
| `MultiAir::eval_external` | Cross-AIR assertion hook: returns assertion expression values to be checked for zero (default: no assertions) |
| `Statement::air_inputs` | Public-input vectors in AIR instance order; only AIRs with no public inputs may be omitted |
| `Statement::aux_inputs` | Auxiliary public inputs consumed only by `eval_external` (empty unless provided) |
| `StarkProof` | Structured proof view. `log_trace_heights()` gives original heights in instance order. `air_order()[j]` identifies the AIR in main and auxiliary commitment slot `j`. |
| `StarkConfig` | PCS params + LMCS + DFT configuration |
| `pcs` | Structured PCS sub-proof types (DEEP / FRI) for inspection and error matching |

## Modules

| Path | Purpose |
|------|---------|
| `src/config.rs` | `StarkConfig` — wraps `PcsParams`, LMCS, and DFT |
| `src/domain.rs` | `TwoAdicSubgroup`, `TwoAdicCoset`, `LiftedDomain` — the domain hierarchy; `log_quotient_degree`, `DomainError` (incl. the `log_quotient_degree ≤ log_blowup` compat bound) |
| `src/selectors.rs` | `Selectors<T>` — generic container for row selectors |
| `src/prover/mod.rs` | `prove` — orchestration and protocol flow |
| `src/prover/commit.rs` | `Committed` — LDE, bit-reverse, LMCS tree construction |
| `src/prover/constraints/` | Constraint evaluation (SIMD) and layout discovery |
| `src/prover/periodic.rs` | `PeriodicLde` — precomputed periodic column LDEs |
| `src/prover/quotient.rs` | Quotient upsampling, cyclic extension, and commitment |
| `src/prover/quotient/evaluation.rs` | Per-AIR quotient evaluation and folding for both profiles |
| `src/blinding.rs` | Checked per-AIR sizing for the proof planner and memory estimator |
| `src/verifier/mod.rs` | `verify` — orchestration and identity check |
| `src/verifier/constraints.rs` | `ConstraintFolder` — OOD constraint evaluation, quotient reconstruction |
| `src/verifier/periodic.rs` | `PeriodicPolys` — polynomial coefficients for OOD evaluation |
| `src/proof.rs` | `StarkProofData`, `StarkProof` — wire artifact and structured parse-only view |
| `src/order.rs` | public `ShapeError` plus the crate-internal instance↔proof ordering helper; `TraceOrder` construction validates the proof's log heights against the AIRs |
| `src/debug.rs` | `check_constraints` (row-by-row), structural assertion (`assert_prover_setup`) over `miden_stark::air::debug::assert_multi_air_valid` |

## Conventions & Assumptions

- **Power-of-two heights** — All trace heights are powers of two and at least 2 rows.
- **Bit-reversed storage** — All evaluation matrices are in bit-reversed order.
- **Quotient degree** — Derived per AIR from symbolic constraint-degree analysis
  (`log_quotient_degree`); the proof uses the max over AIRs. Degree-2 AIRs are
  valid and use the protocol's minimum quotient chunk count. Each AIR must
  satisfy `log_quotient_degree(air) ≤ log_blowup`.
- **Transcript ordering** — `Statement::observe` absorbs statement-owned inputs;
  prover and verifier then observe the instance count and log trace heights in
  instance order. All later observe/squeeze steps must match exactly.
- **Extension field discipline** — Main trace and preprocessed data stay in
  the base field. Only auxiliary columns, challenges, alpha powers, and the
  accumulator use the extension field.
- **Periodic columns** — Column periods must be powers of two and divide the
  trace height. Columns are grouped by period for batch interpolation.

## Tests

The end-to-end unit-test suite lives in `src/testing/`. For external tests and benchmarks, the
`testing` feature exposes the hash configurations and example AIRs used by the full test and
benchmark matrix:

- **`test_tiny_air.rs`** — `TinyAir` exercising single-trace, multi-trace
  (same and different heights), periodic columns, and malformed transcript
  rejection.
- **`test_external_assertions.rs`** — `MultiAir::eval_external` and `aux_inputs`.
- **`test_multi_aux_alignment.rs`** — aux-trace alignment across multiple AIRs.
- **`test_per_air_degree.rs`** — per-AIR quotient degrees.

Run with:
```bash
cargo test -p miden-stark --features testing
```

## Security

The [prover](src/prover/README.md) and [verifier](src/verifier/README.md) guides detail transcript
ordering, lifting and quotient checks. Report suspected vulnerabilities through the
[workspace security policy](../../../SECURITY.md).

## License

Dual-licensed under MIT and Apache-2.0 at the workspace root.
