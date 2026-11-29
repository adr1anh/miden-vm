# Investigation log

## 2026-11-29 — Design pass

- Compared the active worktree with the default checkout at `~/Dev/miden-vm`. Both point to `6abb46392d9266dd64e6f4450c14b6f52247b774`. The [design](zk-design.md) refers to this revision.
- Traced raw auxiliary construction, proof ordering, native quotient evaluation, degree upsampling, height lifting, chunk commitment, verifier reconstruction, PCS claim and query layout, and VM preprocessing back to their call sites.
- Checked the four VM degree declarations and inspected the generated constraints. Counting full-degree and transition factors separately gave respective upper bounds of `(9,1)` for Core and Chiplets, `(3,1)` for EidosCompression, and `(3,0)` for And8. This is a snapshot of the current generated expressions. A maintained degree check would need to cover any new lookup or repetition constraints. [Generated VM AIRs](../air/src/constraints/generated.rs)
- Compared the correlated chunk updates with §4.2 and the additive DEEP mask with Protocol 2. Recorded the rounded-degree difference and the need to account for the VM's actual wire openings. [Haböck and Al Kindi, *A note on adding zero-knowledge to STARKs*](https://eprint.iacr.org/2024/1037.pdf)
- Independently checked the quotient algebra with a small Python calculation over `F_193`. Used shift 5, `L=4`, `D∈{1,2,4,8}`, and highest occupied degree `DL−1`, `DL`, or `(D+1)L−1`. All 12 full coset IFFTs recovered the original coefficients. The randomized chunks reconstructed the polynomial at all 193 field elements per case, and the barycentric formula agreed wherever its denominators were defined. This covers scalar arithmetic in a prime field. Integration, privacy, and soundness remain open.
- Identified two questions that affect the relation itself. Physical repetition is an honest-encoder property until extraction or a consistency check establishes it. Each VM AIR also sends a normalized lookup sum used by both the row recurrence and the external assertion.
- Deliverable for this step is the proposed [design](zk-design.md) and [implementation plan](zk-plan.md). Only scratch notes were written. No Rust build or test was run.

For each later step, append the decision or change, the revision and affected paths, the checks actually run and their outcomes, and any remaining question.

## 2026-11-29 — Native additive DEEP mask

- Implemented step 0 in `crates/lifted-stark` on base `6abb46392`. All physical lifts are one. A caller supplies a private `CryptoRng` to `prove_with_deep_mask`. The quotient commitment encodes a fresh polynomial with `L` uniform extension-field coefficients in matrix 1. The full coset encoding is checked against a polynomial with a nonzero top coefficient. [Commitment code and coefficient test](../crates/lifted-stark/src/prover/quotient.rs)
- `VerifierInstance::with_deep_mask()` selects the same matrix for verification and structured transcript replay. Both sides derive its group from setup presence, bind the layout before the statement, and use the existing proof data type. OOD claims contain the sources. At each query the verifier authenticates both quotient matrices and checks FRI against `R(x) + β·ordinary_DEEP(x)`. [PCS opening](../crates/lifted-stark/src/pcs/prover.rs) · [Query equation](../crates/lifted-stark/src/pcs/deep/verifier.rs)
- Checked one and two OOD points, group indices 2 and 3, mixed heights, padded rows, and agreement of prover, verifier, and replay digests. A modified mask limb fails Merkle authentication. With authentic rows, a FRI final polynomial omitting R fails the FRI consistency check. [Direct polynomial tests](../crates/lifted-stark/src/pcs/deep/tests.rs) · [PCS tests](../crates/lifted-stark/src/pcs/tests.rs) · [STARK round trips](../crates/lifted-stark/src/testing/test_preprocessed.rs)
- Ran the crate library suite with the default concurrent feature and with `--no-default-features` on Rust 1.99.0. All 136 tests passed in each configuration. All-target, all-feature Clippy passed with warnings denied. The pinned nightly's formatting check and `git diff --check` passed.
- The mask covers the native DEEP composition. Witness openings, quotient chunk openings, and auxiliary scalar messages still expose their ordinary values. The doubled domain and the privacy and soundness accounting for the full protocol are later steps.

## 2026-11-29 — First witness-blinding patch planned

- Pinned the [first-patch scope and acceptance checks](zk-plan.md#first-patch-after-deep-masking) to `96356318f`. The proposed encoder uses the pinned DFT's original-height IFFT and full coset FFT. The prototype uses the existing private coefficient-filler interface for main and flattened auxiliary matrices.
- Checked the four-AIR fixture's lift arithmetic, domain sizes, and both orderings. Inspected the PCS fixture and the verified-openings return type. The planned test will compare each opening with an independently evaluated polynomial.
- Only the planning notes changed in this step. The encoder, planner, and Rust checks are pending.

## 2026-11-29 — Second quotient patch planned

- Used the [first-stage handoff](zk-plan.md#first-patch-after-deep-masking) to write the [quotient-stage interfaces, implementation sequence, and acceptance cases](zk-quotient-plan.md). Confirmed that the packed matrix reader wraps by its own height, while the current selector reader needs cyclic handling for shorter original grids. The existing two-matrix DEEP commitment can accept the new chunk encoding through a shared commitment helper.
- Checked the mixed-height fixture's high-degree contribution independently with Python over `F_12289`, using a nonconstant public quadratic and a witness mask of degree three. All 1024 shifted samples matched the explicit quotient. A coset IFFT recovered degree 574 and a 63-coefficient tail above the 512-coefficient reconstruction capacity. Direct values agreed at five additional points. This calculation covered the degree-nine AIR contribution over the base field. The multi-AIR Rust and extension-field PCS checks are planned.
- Only scratch notes were edited for this planning step.

## 2026-11-29 — First witness-blinding patch implemented

- Implemented the isolated prototype on base `96356318f`. The [planner](../crates/lifted-stark/src/blinding.rs) takes an explicit `log_h`, computes the least admissible power-of-two physical lift under the agreed degree envelope, and derives each native PCS coset from the global capacity. It keeps original AIR indices and orders commitments by repeated height.
- The [encoder](../crates/lifted-stark/src/prover/commit.rs) interpolates the original rows, spaces their coefficients by the physical lift, adds the vanishing-polynomial mask, and runs a full native coset FFT. Each private base-field column consumes exactly `h` sampled coefficients. The same helper handles the limbs of flattened extension-field auxiliary columns.
- The [four-AIR test](../crates/lifted-stark/src/testing/test_witness_blinding.rs) checks the native LDE against direct polynomial evaluation, recovers the original values on every repeated trace row, and verifies each main and auxiliary opening at both global points. It includes two AIRs with the same repeated height and different physical lifts, and one AIR with excess `Δ=M`.
- All 140 crate library tests passed with default features and all 140 passed with `--no-default-features`. All-target, all-feature Clippy passed with warnings denied. The pinned nightly formatting check and `git diff --check` passed.
- The planner and encoder are gated by `cfg(test)`. The [next step](zk-quotient-plan.md) connects the blinded witness degree and coordinates to quotient sampling and reconstruction. The privacy budget and physical-lift soundness remain protocol-level questions.

## 2026-11-29 — Second quotient patch implemented

- Built the test-only [quotient evaluator](../crates/lifted-stark/src/prover/blinded.rs) on the witness prototype at `1256e6b67`. The planner derives the aggregate sampling grid, the reconstruction domain, and the exclusive degree bound. Private inputs rotate on the repeated grid. Setup columns and original selectors cycle on their own grids.
- The [chunk commitment](../crates/lifted-stark/src/prover/quotient/blinded.rs) interpolates the aggregate, checks its degree, corrects the high coefficients, and draws independent masks for the first `D−1` chunks. The last chunk enforces the reconstruction identity. The shared DEEP commitment helper adds a fresh mask at capacity `2L`.
- The [four-AIR test](../crates/lifted-stark/src/testing/test_blinded_quotient.rs) matched a direct scalar oracle at every native point and all 1024 aggregate points. The highest nonzero coefficient was at index 574 with exclusive bound 575. Eight authenticated chunk openings reconstructed the quotient and satisfied the folded AIR equation. The test also checked both source-opening rows, the full-capacity DEEP mask, and transcript finalization.
- All 144 library tests passed with default features and all 144 passed with `--no-default-features`. All-target, all-feature Clippy passed with warnings denied. The next integration stage covers native STARK proving, verification, and structured replay.
