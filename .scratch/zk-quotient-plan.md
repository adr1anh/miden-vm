# Second patch after DEEP masking — the blinded quotient

The quotient prototype is implemented on top of the [witness planner and encoder](zk-plan.md#first-patch-after-deep-masking) at `1256e6b67`. The four-AIR test compares the complete doubled grid against a scalar oracle and checks the quotient equation using authenticated openings. [Evaluator](../crates/lifted-stark/src/prover/blinded.rs) · [Chunk commitment](../crates/lifted-stark/src/prover/quotient/blinded.rs) · [PCS test](../crates/lifted-stark/src/testing/test_blinded_quotient.rs)

The next prover stage supplies commitments, statement inputs, and folding challenges to `BlindedQuotientEvaluator`. Both calls use the witness planner's geometry. The commitment call also takes its mask length from the plan.

```rust
let samples = evaluator.aggregate(config.dft(), beta);
let quotient = commit_blinded_quotient(config, samples, &plan, fill_random)?;
```

## Handoff from the witness stage

Use `BlindingPlan`, indexed by original AIR instance, and the main/aux commitment trees in ascending `(M_i, instance_index)` order. Each entry supplies or lets us derive `N_i, M_i, m_i, ℓ_i, D_i, Δ_i`, the native PCS domain and the configured mask length `h`. Use the existing private `&mut dyn FnMut(&mut [F])` coefficient filler for fresh draws. For public setup use the original `TraceOrder` mapping from instance to setup matrix.

Derive two global AIR descriptors from the same sizes used by the witness planner. The native PCS commitments already use the global `pcs_max` at capacity `2L` and blowup `B`. Here `L = max M_i`, `D = max D_i`, and `γ = pcs_max.lde_shift()`.

```rust
let air_max = LiftedDomain::try_canonical(log_l, log_b + 1)?;
let aggregate_grid = air_max.evaluation_domain(log_d + 1); // 2DL samples
let reconstruction = air_max.evaluation_domain(log_d);     // D cosets of size L
```

All three share the global shift. Take both degree and height maxima independently. Size calculations use checked arithmetic before allocating. For the native honest quotient bound `K_i = D_i M_i + Δ_i`, the exclusive aggregate bound is `K = 1 + max_i ℓ_i(K_i−1) ≤ (D+1)L`. This is an interpolation bound derived by the prover. Verifier soundness uses the degrees admitted by the PCS. [Domain constructors and reconstruction](../crates/lifted-stark/src/domain.rs)

## 1. Evaluate and aggregate the native quotients

For each instance in **private commitment order**, construct both `native = air_max.try_sub_domain(log_M_i)?.evaluation_domain(log_D_i+1)` and `original = air_max.try_sub_domain(log_N_i)?.evaluation_domain(log_D_i+1)`. On the native grid let `Y` denote the sample point.

| Input to the packed evaluator | Source and indexing |
| --- | --- |
| Private main and aux windows | Take the `2D_i M_i` bit-reversed prefix at the private matrix index. Current point is `Y`, next point is `ω_M_i Y`, and next-row stride is `2D_i`. |
| Native divisor | Use `native.inv_vanishing_evals()`. The reciprocal of `Y^M_i−1` cycles through `2D_i` values. |
| First, last and transition selectors | Compute `original.selectors()`. At native row `t` read original row `t mod (2D_i N_i)`, giving the selector at `Y^m_i`. |
| Preprocessed current and next | Map the original instance to its setup matrix in `(N_i, instance_index)` order. Take its `2D_i N_i` prefix from the deterministic `2BN_i` encoding. The packed row reader already wraps both row indices against the height of that prefix. |
| Periodic/public inputs | `PeriodicLde::build(&native, ...)` evaluates a period-`p` column at `Y^(M_i/p)`. Pass public scalar values, auxiliary values and challenges through the usual AIR interface. |

Refactor `evaluate_constraints_into` to receive the selector data separately from the sample domain. Ordinary callers use selectors from their existing domain. Keep the packed contiguous read when it fits. Across a selector period boundary, wrap **each live lane**. Today `packed_at` takes a contiguous slice and the caller zero-pads when a grid is shorter than a pack. With repetition, live lanes can cycle through a shorter selector grid several times in the same pack. [Evaluator](../crates/lifted-stark/src/prover/constraints/mod.rs) · [Packed row reader](../crates/lifted-stark/src/prover/constraints/packed_row_bitrev.rs) · [Selector packing](../crates/lifted-stark/src/selectors.rs) · [Periodic evaluation](../crates/lifted-stark/src/prover/periodic.rs)

Pass the resulting natural-order `2D_i M_i` evaluations to `upsample_evals` with `log_D−log_D_i`. Then call `cyclic_extend_and_accumulate` in the same order used for folding constraints at the OOD point. This yields `2DL` samples of the beta-folded sum of `Q_i(X^ℓ_i)`. All native divisors become `X^L−1`. Reserve at most the aggregate grid size for this accumulator. [Current evaluation loop](../crates/lifted-stark/src/prover/mod.rs) · [Existing aggregation helpers](../crates/lifted-stark/src/prover/quotient.rs)

## 2. Recover the high coefficients and encode D chunks

Keep a private coefficient-to-chunks helper that can be tested independently of the AIR. The call sites below sketch its boundary.

```rust
let coeffs = dft.coset_idft_algebra(aggregate_evals, aggregate_grid.shift());
let chunks = blinded_chunk_coefficients(&coeffs, &reconstruction, k_bound, h, fill_random)?;
// chunks holds 2L rows × D extension coefficients, in natural degree order.
let chunk_lde = /* flatten to base limbs, pad to pcs_max.lde_height(), coset DFT */;
let quotient_tree = commit_chunks_with_deep_mask(config, chunk_lde, &pcs_max, fill_random);
```

The pinned DFT's coset IFFT removes the shift. Check the expected `2DL` input length and reject a nonzero coefficient at an index `≥ K` before discarding the zero tail. This gives a useful prover diagnostic for an unsatisfied trace or incorrect bound. Take `T` from coefficient indices `DL` and above, zero-extended to `L` rows. Reconstruction nodes occur at **even** indices of the doubled sample grid.

Use the actual reconstruction descriptor's existing `recomposition_inputs()` (make it crate-visible). Start at `a_0=γ^L` and `c_0=1/(D a_0^(D−1))`. Both sequences advance by `shift_ratio = ω_D`. For each chunk `j`:

```text
q_j[k] = Σ_b a_j^b · Q[bL+k]             for 0 ≤ k < L, treating absent coefficients as zero
u_j    = fresh h extension coefficients   for the first D−1 chunks
u_last = (T − Σ_{j<D−1} c_j u_j) / c_last
out[k,j]   = q_j[k] − a_j u_j[k]
out[L+k,j] = u_j[k]
```

Zero-extend each update to `L`; use independent base limbs for each extension-field draw. With `V_j=X^L−a_j`, `P=X^(DL)−γ^(DL)`, and `λ_j=c_j P/V_j`, the remainders reconstruct `Q mod P`. The updates add `P Σ c_j u_j = PT`. Thus the original `D` selectors reconstruct all of `Q`. For `D=1`, the only chunk is `Q` and the chunk helper draws zero random coefficients. [Recomposition constants and verifier formula](../crates/lifted-stark/src/domain.rs) · [Lagrange decomposition, §4.2](https://eprint.iacr.org/2024/1037.pdf)

Extract the part of `commit_quotient_with_deep_mask` that receives an already-encoded chunk LDE and commits it with `R`. Its ordinary caller continues using `quotient_chunk_lde`. The new caller supplies the corrected chunk matrix. Preserve two separately aligned matrices under one root, with logical base widths `[D * EF::DIMENSION, EF::DIMENSION]`. Passing `pcs_max` to the existing mask encoder draws `2L` fresh extension coefficients for `R`. The existing PCS authenticates matrix 1 at queries, excludes it from OOD claims, and uses `R(x) + β_DEEP · ordinary_DEEP(x)`. [Quotient commitment](../crates/lifted-stark/src/prover/quotient.rs) · [DEEP construction](../crates/lifted-stark/src/pcs/deep/prover.rs)

## 3. Acceptance checks

1. **Coefficient oracle.** On a non-unit shift, test `D=1,2,8`, a low-degree quotient, `Q=X^(DL)`, and highest degree `(D+1)L−1`. For the monomial the old remainders give `γ^(DL)`; the corrected openings must give `z^(DL)`. Check node agreement, the exact polynomial away from the grid, cancellation with two different mask draws, rejection beyond the supplied bound, and the chunk-mask draw count `(D−1)h · EF::DIMENSION`.
2. **Mixed-height oracle with a guaranteed tail.** Reuse stage one's four instances, `h=4, B=8, L=64, D=8` and private order `[2,0,1,3]`. Give instance 1 (`N=8,m=4,M=32,ℓ=2`) a nonconstant public polynomial `p`, original witness equal to `p`, and a mask `r` with nonzero cubic coefficient. Use the constraint `when_transition((main.next−preprocessed.next)^9 = 0)`. Its exact native quotient is `(Y⁴−ω₈⁻¹)(Y³²−1)^8 r(ω₃₂Y)^9`. Its degree is 287 and its global contribution has degree 574. The other instances' bounds are smaller. With nonzero folding weights the aggregate must occupy coefficient 574, giving 63 coefficients starting at `DL=512`. Compare against direct scalar evaluation at every native sample and on the global grid. Include first/last selectors, a periodic column, a flattened aux window, and a separate selector-packing case with period shorter than the pack. Build the test's public setup directly on `2BN_i` from known polynomials so it works independently of VM setup-cache changes.
3. **Authenticated quotient equation.** Commit sources and both quotient matrices. Use the existing PCS opening and verification calls at `[z, ω_L z]` with an extension-field OOD point sampled via `pcs_max`. Decode the `D` chunk values at `z` using `row_to_packed_ext`. Independently fold the fixture's AIR numerators with the same challenges and private order, including original selectors at `z^(L/N_i)`, public setup at that power, and period-`p` columns at `z^(L/p)`. Check `folded(z) = (z^L−1) · reconstruction.reconstruct_quotient(z, chunks_at_z)` and PCS transcript finalization. Require a nonzero top coefficient for the independent `R` fixture to exercise capacity `2L`. [PCS test harness](../crates/lifted-stark/src/pcs/tests.rs) · [Limb decoding](../crates/lifted-stark/src/util/packing.rs) · [Native verifier equation](../crates/lifted-stark/src/verifier/mod.rs)

The handoff to public protocol integration is the shared geometry, quotient tree, and checked OOD equation. A public proving mode also needs setup validation, mode/parameter transcript binding, native verifier and structured STARK replay using the same plan. The fixture establishes algebra for honestly repeated traces. Verifier-enforced repetition or an extraction argument, private VM LogUp scalars, the real opening budget (including base-limb OOD claims), and the soundness bound for rounded PCS capacity are still protocol decisions. [Open design questions](zk-design.md#decisions-that-affect-the-statement-and-the-opening-schedule)
