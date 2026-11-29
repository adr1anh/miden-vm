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

## 2026-11-29 — First witness-blinding patch implemented

- Implemented the isolated prototype on base `96356318f`. The [planner](../crates/lifted-stark/src/blinding.rs) takes an explicit `log_h`, computes the least admissible power-of-two physical lift under the agreed degree envelope, and derives each native PCS coset from the global capacity. It keeps original AIR indices and orders commitments by repeated height.
- The [encoder](../crates/lifted-stark/src/prover/commit.rs) interpolates the original rows, spaces their coefficients by the physical lift, adds the vanishing-polynomial mask, and runs a full native coset FFT. Each private base-field column consumes exactly `h` sampled coefficients. The same helper handles the limbs of flattened extension-field auxiliary columns.
- The [four-AIR test](../crates/lifted-stark/src/testing/test_witness_blinding.rs) checks the native LDE against direct polynomial evaluation, recovers the original values on every repeated trace row, and verifies each main and auxiliary opening at both global points. It includes two AIRs with the same repeated height and different physical lifts, and one AIR with excess `Δ=M`.
- All 140 crate library tests passed with default features and all 140 passed with `--no-default-features`. All-target, all-feature Clippy passed with warnings denied. The pinned nightly formatting check and `git diff --check` passed.
- The planner and encoder are gated by `cfg(test)`. The next step connects the blinded witness degree and coordinates to quotient sampling and reconstruction. The privacy budget and physical-lift soundness remain protocol-level questions.
