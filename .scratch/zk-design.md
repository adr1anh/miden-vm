# Zero knowledge for the lifted STARK

Design under discussion against Miden VM `6abb46392`. The goal is to hide the witness given the public statement and original trace heights. The native additive DEEP mask is implemented at the current capacity with physical lift one. The later quotient design uses the full doubled coset and the existing number of chunks.

## What a height means

Today a trace of height `N` determines the AIR rotation, the witness interpolation capacity, and (with a factor `D`) the quotient sampling grid. A witness mask needs more coefficients while the original AIR still describes `N` rows. Give a shared, verifier-derived plan one entry per original AIR instance.

| Quantity | Meaning | Where it is used |
| --- | --- | --- |
| `N_i` | Original trace height | Row selectors, raw auxiliary construction, public setup, external assertions |
| `M_i = m_i N_i` | Height after physical repetition | Native witness rotation and zerofier |
| `L = max M_i`, `ell_i = L/M_i` | Global AIR height and virtual lift | Mixed-height commitment openings and quotient accumulation |
| `2M_i` | Native polynomial capacity (coefficient count) | Private witness interpolation for the PCS |
| `2D_i M_i` | Native quotient sample count | Prover constraint evaluation |
| `DL`, where `D = max D_i` | Global quotient reconstruction grid | Defines the verifier's original `D` Lagrange selectors |

For each private column, IFFT the original rows, put coefficient `w[k]` at index `m_i*k`, then add an independent mask. On the repeated subgroup the mask vanishes. Advancing one native row advances one original row because `ω_M^m = ω_N`. Build the auxiliary rows from the original main rows after sampling the auxiliary challenges. Use base-field randomness for main columns and uniform extension-field randomness for auxiliary columns (equivalently independent base-coordinate coefficients).

```text
W(Y)        = w(Y^m) + (Y^M − 1) r(Y)       deg r < h
witness OOD = W(z^ell)
AIR inputs  = selectors_N(z^(m*ell)), public_poly(z^(m*ell))
next point  = ω_L z                           native point becomes ω_M z^ell
```

Public scalar inputs pass through directly. Periodic columns of period `p` reduce to evaluation at `z^(L/p)`. For example, if `L=65536`, AIRs of original heights 64 and 1024 can both have `M=1024`. Both witnesses open at `z^64`. Their original row selectors use `z^1024` and `z^64`, respectively. The current trace commit does an ordinary LDE and provides bit-reversed prefixes for quotient evaluation. [Trace commitments](../crates/lifted-stark/src/prover/commit.rs) · [Domain and selector definitions](../crates/lifted-stark/src/domain.rs)

## The planner's contract

Let `h = 2^log_h` be an agreed privacy budget in coefficients. Under the proposed envelope, a constraint has at most `D_i+1` factors of degree at most `M_i+h−1` and at most one additional transition factor of degree `m_i`. Division by the degree-`M_i` zerofier gives the following **exclusive honest quotient bound**. An original first/last selector is a full-degree factor in this estimate.

```text
A     = (D_i + 1)(h − 1) + 1
m_i   = next_power_of_two(max(1, ceil(A / (N_i − 1))))
delta = A + m_i
deg Q_i < D_i M_i + delta,     delta ≤ M_i
```

This calculation assumes `N_i ≥ 2`. Use checked arithmetic, original-height shape checks, and the existing PCS and field limits. For example, `N=64, D_i=8, h=64` gives `m=16, M=1024, delta=584`. This illustrates capacity planning only. The choice of `h` depends on the observations available to the verifier. Miden declares constraint degrees 9, 9, 3, 3 for Core, Chiplets, EidosCompression, and And8, yielding chunk counts 8, 8, 2, 2. The existing degree API alone does not certify the transition-factor bound. Recheck any added consistency or lookup constraints. [VM AIR degrees](../air/src/lib.rs) · [Symbolic degree calculation](../crates/lifted-air/src/air.rs) · [Chunk-count calculation](../crates/lifted-stark/src/domain.rs)

## Domain views and proof order

```rust
// Proposed call sites using the existing LiftedDomain constructors.
let air = LiftedDomain::try_canonical(log_l, log_b + 1)?;
let pcs = LiftedDomain::try_canonical(log_l + 1, log_b)?;
let sample = air.try_sub_domain(log_m)?.evaluation_domain(log_d_i + 1);
let reconstruct = air.evaluation_domain(log_d);
let selectors_at_z = air.try_sub_domain(log_n)?.selectors_at(z);
```

Both views have the same `2BL` LDE points because the canonical shift depends on total LDE order. Require `B ≥ D`, the existing positive log blowup, and `log_L+1+log_B ≤ min(F::TWO_ADICITY, usize::BITS−1)`. Use `pcs` for OOD sampling, PCS barycentric interpolation, and FRI. Use `air` for next-row rotation and reconstruction. On the prover, read masked rows and native inverse zerofiers on the `2D_i M_i` grid (next-row stride `2D_i`). Read original selectors and public preprocessed rows cyclically from a `2D_i N_i` grid, which evaluates them at `Y^m_i`. The current evaluator obtains all of these from one descriptor. [Constraint evaluator](../crates/lifted-stark/src/prover/constraints/mod.rs) · [Periodic columns](../crates/lifted-stark/src/prover/periodic.rs) · [PCS interpolation](../crates/lifted-stark/src/pcs/deep/interpolate.rs)

Bind the masking configuration, privacy parameters, setup identity, and original heights before the first commitment challenge. Both sides derive the same plan. Keep instance order for the statement and external checks, `(M_i, instance_index)` for private matrices and beta folding, and `(N_i, instance_index)` for public setup. Encode public setup deterministically on `2BN_i` points to get the intended power map `L/N_i`. The present And8 setup roots are pinned, and the prover caches by config type and blowup. Give the new encoding its own trusted roots and setup selection. [Trace order](../crates/lifted-stark/src/order.rs) · [Preprocessing](../crates/lifted-stark/src/preprocessed.rs) · [VM cache](../prover/src/lib.rs) · [Pinned roots and protocol parameters](../air/src/config.rs)

## Why a doubled grid still takes D openings

Evaluate each folded numerator divided by `Y^M_i−1` on the full native sample grid. Use `upsample_evals` to increase density from `D_i` to `D`. Use `cyclic_extend_and_accumulate` to compose with the power lift and fold with beta. The denominator then becomes `X^L−1` for every AIR. Interpolate the resulting `2DL` values with one coset IFFT, including descaling by the coset shift. The planner gives `deg Q < (D+1)L ≤ 2DL`. [Existing aggregation and quotient commitment](../crates/lifted-stark/src/prover/quotient.rs)

For reconstruction coset `j`, write `a_j=(γ ω_DL^j)^L`, `V_j=X^L−a_j`, `P=∏V_j=X^(DL)−γ^(DL)`, and `λ_j=c_j P/V_j`, where `c_j=1/∏_{k≠j}(a_j−a_k)`. The ordinary remainders reconstruct `Q mod P`. For instance, if `Q=X^(DL)`, every remainder is the constant `γ^(DL)`. The missing part is precisely `P`.

```text
q_j = Q mod V_j                            fold coefficient blocks with powers of a_j
T   = Q[DL..]                              coefficients of the quotient on division by P
choose u_0,...,u_(D−2) uniformly, deg < h
u_last = (T − Σ_{j<D−1} c_j u_j) / c_last
chunk_j = q_j + V_j u_j
```

Because `λ_j V_j = c_j P`, the corrections sum to `P T`. Thus `Σ λ_j chunk_j = Q` at every point and each chunk fits in `2L` coefficients. For `D=1` the resulting sole chunk is `Q`. Commit the chunks with a fresh, independent extension-field polynomial `R` in the same tree. The verifier calls `reconstruct_quotient(z, chunks)` with the original `D` values and checks `folded_constraints(z) = (z^L−1) Q(z)`. The doubled grid is prover work. The alternative with `2D` chunks reuses the current reshape with twice as many openings. Its chunk masks must still cancel in reconstruction. [Verifier equation](../crates/lifted-stark/src/verifier/mod.rs) · [Lagrange decomposition, §4.2](https://eprint.iacr.org/2024/1037.pdf)

## What the PCS must know

Use the existing hiding LMCS for private commitments with fresh, cryptographically secure randomness. Keep the public setup reproducible. The current STARK config uses one LMCS for its trees, so each group's salt policy and its verifier representation need to be explicit. A salt hides unopened commitment data. Witness and quotient polynomial masks protect the values that are opened. [Hiding LMCS](../crates/lifted-stark/src/lmcs/hiding_config.rs) · [STARK config](../crates/lifted-stark/src/config.rs)

The native DEEP milestone uses physical lift one and the existing PCS capacity `K=L`. The prover samples K independent extension-field coefficients through the caller's private cryptographic RNG and evaluates them on the shifted LDE coset. The quotient tree consists of two full-height, independently aligned matrices with logical base widths `[D * EF::DIMENSION, EF::DIMENSION]`. Its OOD source widths are `[D * EF::DIMENSION]`. At a query, decode the mask's first `EF::DIMENSION` authenticated limbs into one extension value.

The caller supplies an optional `DeepMaskLocation { group, matrix }`. In the STARK it identifies matrix 1 of quotient group 2, or group 3 when public setup is present. Proving, verification, and structured replay derive this trusted location and bind it in the challenger before observing the setup or statement. The locator is supplied to the PCS in memory. The public native entry points are `prove_with_deep_mask(challenger, &mut rng)` and `VerifierInstance::with_deep_mask()`. Ordinary opening batches use `None`.

```text
OOD claims     ordinary sources at the agreed points
FRI input      C(X) = R(X) + β · DEEP(ordinary sources and their claims)(X)
query check    C(x) = authenticated R(x) + β · recomputed ordinary DEEP(x)
```

The masked path gives the constant batching coefficient to R and weights the ordinary divided differences by β, β², … . Account for the extra power in the point-challenge bound (including β=0). The existing FRI capacity K admits degree-K source polynomials after one divided difference. In a later doubled-capacity protocol, with `R ∈ E[X]_{<2L}` and `deg C < 2L`, an ordinary divided difference of a degree-`2L` source still fits. Account for this one-degree slack and the full verifier-admitted source degrees in the soundness analysis. Protocol 2 in the paper uses a tighter DEEP degree bound. [DEEP prover](../crates/lifted-stark/src/pcs/deep/prover.rs) · [DEEP verifier](../crates/lifted-stark/src/pcs/deep/verifier.rs) · [Proof reader](../crates/lifted-stark/src/proof.rs) · [VM security estimator](../air/src/security.rs) · [Protocol 2](https://eprint.iacr.org/2024/1037.pdf)

## Decisions that affect the statement and the opening schedule

1. **Physical repetition.** On `H_M` the honest encoder produces `W(Y)=w(Y^m)`. A degree bound of `2M` alone allows arbitrary residues modulo `Y^M−1`. An accepted trace must yield an original `N`-row witness. Check wraparound reads from the last row of each copy into the next copy. Miden anchors its LogUp accumulator on each first row, which helps that particular register. A generic way to bind repetition is to constrain `W(ω_M^N Y)=W(Y)` **on the subgroup** for each repeated private column. This enforces constancy on the fibers of `Y ↦ Y^m` while leaving off-subgroup masks free. It adds a rotation at `ω_L^N z` for affected AIRs. Use this as the baseline unless there is an extraction argument for the supported relation. [Cyclic LogUp recurrence](../air/src/lookup/constraint.rs)
2. **LogUp scalars.** All four VM AIRs send a normalized lookup sum `s_i = σ_i/N_i` in the clear. For example, And8 has public table columns and execution-dependent multiplicities. Both the row recurrence and the external identity use `s_i`. A candidate design is to store `s_i` in a masked auxiliary column, constrain it constant on its trace, and use its current row in the recurrence. Enforce `Σ N_i S_i(X^ell_i) + public_boundary = 0` on `H_L` through a **global** quotient contribution. The honest constant is then never sent separately. This needs a proof for the lookup argument, a degree/privacy check, and a supported interface for the cross-AIR constraint. Individual summands need only cancel globally. [Aux builder](../air/src/lookup/aux_builder.rs) · [AIR and external check](../air/src/lib.rs) · [And8 columns](../air/src/constraints/and8_lookup/columns.rs)
3. **Privacy budget.** Fix the actual opening schedule before selecting `log_h`. Include extension OOD values for each flattened base column, query rows, rotations implied by reconstructing the quotient, and any repetition checks. For example, opening all chunks at `ω_L z` also reveals `Q(ω_L z)`, which can depend on witness values at `ω_L² z`. The paper's §4.2 bounds assume its specific query schedule. The proposed VM scheme also needs a simulation argument for its messages and lifting. Original trace heights remain public metadata. [Actual DEEP claims](../crates/lifted-stark/src/pcs/deep/prover.rs) · [Paper, §4.2](https://eprint.iacr.org/2024/1037.pdf)
