# Implementation plan for discussion

Step 0 is implemented at `96356318f`. It produces a native masked-DEEP proof with every `m_i=1` and the current PCS capacity `L`. Step 1 implements the isolated witness prototype at `1256e6b67`. Step 2 adds the [blinded quotient prototype](zk-quotient-plan.md). A mixed-height VM proof also needs a sound physical lift and a private lookup argument. The [design](zk-design.md) gives the equations and source map. The [investigation log](zk-log.md) records completed work.

| Step | Work | Evidence to record before moving on |
| --- | --- | --- |
| 0. Additive DEEP masking (complete) | Commit R as the second quotient matrix. Use the trusted optional matrix locator for native verification and structured replay. | Compare with direct polynomial evaluation, reject tampering, and verify both possible quotient-group indices. |
| 1. Plan and encode the witness (prototype complete) | Derive the lifts and native PCS domains. Use an explicit IFFT and forward coset FFT for main and flattened auxiliary matrices. | The four-AIR PCS test compares every returned opening with direct polynomial evaluation. |
| 2. Build the quotient (prototype complete) | Evaluate each native quotient on `2D_i M_i`, reuse the upsampling and beta fold, perform a full coset IFFT, and commit corrected, correlated chunks together with R. | The four-AIR test reconstructs a degree-574 quotient from eight authenticated chunks. Coefficient tests cover `D=1,2,8`, a nontrivial shift, and the largest allowed excess. |
| 3. Agree on protocol integration | Settle repetition soundness, private LogUp sums, opening schedule, mask budgets, and accepted degree bounds. Apply the shared plan to proof, setup, and replay, including the public transcript parameters. | Document what the verifier enforces and recover the intended original selectors, rotations, and public columns under the chosen lift. |
| 4. Open the masked PCS | Use the step 0 matrix layout and query equation on the doubled-capacity domain. Set the coefficient count for R and the FRI capacity to `2L` if the rounded bound is adopted. | A native prover/verifier round trip reproduces the direct masked DEEP evaluation at query points. The verifier rejects an inconsistent mask value, source claim, or layout. |
| 5. Integrate repetition, setup, and VM lookups | Exercise the agreed repetition rule and scalar protocol with all four AIRs. Regenerate and pin the public setup for the chosen encoding. Select private-tree salts independently of public setup. Bind the agreed parameters in the VM transcript and update the VM security calculation. | A mixed-height VM round trip with no individual private lookup sums on the wire. Document the accepted degree, opening ranks, trusted setup root, and transcript inputs. |
| 6. Address recursive verification | Update the advice layout, salt authentication, quotient-width handling, rotation and recomposition parameters, and ACE/MASM bindings for the agreed native transcript. | Native/recursive parity on the same proof and statement. The present [recursive adapter](../verifier/src/recursive/mod.rs) expects empty salts. |

The remaining work includes applying the shared plan to the STARK, and providing VM lookup scalar privacy. The repetition rule and lookup protocol require agreement before integration.

## First patch after DEEP masking

The prototype encodes a witness matrix and opens it with the existing native PCS. Its private helpers compile with the crate's unit tests. The later STARK integration gives them production callers. This step takes `log_h` as an input and assumes the degree envelope in the [design](zk-design.md). An end-to-end VM proof and the selection of a privacy-sufficient `log_h` are later milestones. [Planner](../crates/lifted-stark/src/blinding.rs) · [Encoder](../crates/lifted-stark/src/prover/commit.rs) · [Opening test](../crates/lifted-stark/src/testing/test_witness_blinding.rs)

### Planner and encoder interfaces

```rust
// AIRs and the original shape use statement instance order.
let plan = BlindingPlan::new(airs, &original_order, log_h, pcs_params)?;
let lde = blinded_trace_lde(dft, original_rows, &plan.airs[instance], fill_random)?;
```

- **Planner.** Put the shared sizing logic beside the domain code. Obtain original heights from the validated `TraceOrder` and derive each `D_i` with `log_quotient_degree(air)`. Require one AIR per height and `D_i ≤ B`. With `h = 2^log_h`, set `A=(D_i+1)(h−1)+1`, `m=next_power_of_two(ceil(A/(N−1)))`, `M=mN`, and `Δ=A+m`. This is the least power-of-two `m` with `Δ ≤ M`. The exclusive honest quotient bound is `D_i M + Δ`. Use checked powers, products, sums and power-of-two rounding. Pass the doubled global order through the existing field and host bounds before allocating. [Original-height validation](../crates/lifted-stark/src/order.rs) · [Chunk counts and domain constructors](../crates/lifted-stark/src/domain.rs)
- **Domains and order.** Set `L=max M_i`. Build `pcs_max=try_canonical(log_L+1, log_B)` and each `pcs_native=pcs_max.try_sub_domain(log_M_i+1)`. The shift then equals the global shift raised to `ℓ_i=L/M_i`. Entries stay in instance order, with a separate list of instance indices sorted by `(M_i, instance_index)` for private commitments. Each encoder call gets the native domain and mask length from its entry. The AIR-view domain and quotient sample arrays are needed when integrating the STARK.
- **Encoder.** Put `blinded_trace_lde` beside `commit_traces`. It consumes an owned base-field trace and accepts the same private `&mut dyn FnMut(&mut [F])` coefficient filler used for DEEP. Check the input height against the entry and the output element count before allocation. Call `idft_batch` on the original `N` rows. Scatter natural coefficient row `k` to row `m*k` in a zeroed matrix of `pcs_native.lde_height()` rows. Fill the contiguous rows `[M,M+h)` once and subtract that slice from `[0,h)`. Call `coset_dft_batch` using `pcs_native.lde_shift()`. Pass its returned view directly to `build_aligned_tree`. The forward transform covers all `2BM` points. This is the cost a future fused DFT API could reduce. [Trace commitment](../crates/lifted-stark/src/prover/commit.rs) · [Private randomness and auxiliary flattening](../crates/lifted-stark/src/prover/mod.rs)

### One mixed-height fixture

Use `h=4` and `B=8` as test inputs. Four small AIR shapes cover a tie in repeated heights, both kinds of lifting, a change in ordering, and equality in the degree bound.

| Instance | Original N | Dᵢ | Physical m | Repeated M | Excess Δ | Virtual ℓ | LDE rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 32 | 1 | 1 | 32 | 8 | 2 | 512 |
| 1 | 8 | 8 | 4 | 32 | 32 | 2 | 512 |
| 2 | 16 | 2 | 1 | 16 | 11 | 4 | 256 |
| 3 | 64 | 1 | 1 | 64 | 8 | 1 | 1024 |

Original height order is `[1,2,0,3]`. Private commitment order is `[2,0,1,3]`. Instance 1 determines the maximum chunk count and reaches `Δ=M`. Instance 3 determines `L=64`. Instances 0 and 1 open their masked witnesses at the same native point `Y=z²`, but their original polynomials are evaluated at `z²` and `z⁸`, respectively.

### Acceptance checks

1. **Planner.** Match the table, including the native shifts and the global capacity of 128 coefficients. Cover `h=1`, `D>B`, an overflowing `log_h`, and a doubled domain beyond the field limit. Return a sizing error before allocating for invalid sizes.
2. **Encoder.** Choose known polynomials `w_c` for each column, generate its original trace rows, and supply distinct deterministic coefficients for each mask `r_c`. Count exactly `h × width` values supplied per matrix. Compare every native LDE row against direct evaluation of `w_c(Y^m)+(Y^M−1)r_c(Y)`. Include nonzero top mask coefficients and multiple flattened auxiliary limbs. Check recovery of the original row `j mod N` on `H_M` from the encoded polynomial.
3. **PCS.** Build two aligned trees in commitment order, one for main and one for flattened auxiliary. Observe their roots in that order on both sides. Use the test PCS opening helper at `[z, ω_L z]` on `pcs_max`, with an extension-field OOD point and logical, unpadded base widths. Call `verify_aligned` with the ordinary source layout and check **each returned opening** against the direct formula at `Y=point^ℓ_i`. Check transcript finalization. The existing `run_pcs_case` discards the returned values, so use the underlying calls in the encoder's unit tests. Step 0 already exercises the additive DEEP mask independently. [PCS fixture](../crates/lifted-stark/src/pcs/tests.rs) · [Verified source openings](../crates/lifted-stark/src/pcs/verifier.rs)

The handoff to quotient work is the per-instance plan, the committed native LDEs, and an independent opening oracle. The quotient evaluator can then use the same `M_i`, `D_i`, and coset shift on its `2D_i M_i` samples.

The [second-patch quotient plan](zk-quotient-plan.md) builds on this fixture. It specifies the sampled AIR inputs, the corrected chunk commitment, and the authenticated OOD equation to check before exposing a combined proof mode.
