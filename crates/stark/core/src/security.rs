//! Security contracts shared by the VM and precompile relations.

use alloc::vec::Vec;

use miden_core::{
    Felt,
    field::{BasedVectorSpace, PrimeField64, QuadFelt, TwoAdicField},
    proof::HashFunction,
};
use p3_security::{
    ErrorBits, GrindingSites, LowDegreeTest, StarkAirParams, budget::report::LOOKUP_LABEL,
    fri::FriRegime,
};

use crate::{grinding::GrindingSchedule, pcs::PcsParams};

mod conjectured;
mod fixed;
mod report;

pub use report::{Round, RoundBounds, SecurityReport};

/// Number of fractional bits in the recursive estimator's Q16 encoding.
pub const FIXED_POINT_FRACTIONAL_BITS: u32 = fixed::FRACTIONAL_BITS;
/// One bit in the recursive estimator's Q16 encoding.
pub const FIXED_POINT_ONE: u64 = fixed::ONE;
/// Q16 upper bound on log₂(e) used by the recursive estimator.
pub const LOG2_E: u64 = fixed::LOG2_E;

/// A nonnegative security bound in bits, with 16 fractional bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub struct FixedBits(u64);

impl FixedBits {
    /// Raw Q16 representation used by the recursive verifier.
    pub const fn as_q16(self) -> u64 {
        self.0
    }

    /// Whole security bits, rounded down.
    pub const fn whole_bits(self) -> u32 {
        fixed::to_bits(self.0)
    }

    /// Security bits including the fractional part.
    pub const fn as_f64(self) -> f64 {
        self.0 as f64 / fixed::ONE as f64
    }
}

/// Conjectured security per FRI query over the quadratic extension of Goldilocks.
/// The rate depends on the field size even when the challenger samples a subset.
pub const fn bits_per_query(log_blowup: u8) -> FixedBits {
    FixedBits(fixed::bits_per_query(log_blowup as u32, CHALLENGE_FIELD_BITS))
}

/// Upper bound on log₂(2 · (arity − 1)), the coefficient in the FRI folding error.
///
/// # Panics
/// Panics if the log arity is outside the range supported by the PCS.
pub const fn folding_coefficient(log_arity: u8) -> FixedBits {
    let fold = crate::pcs::fri::fold::FriFold::new(log_arity).expect("unsupported FRI arity");
    FixedBits(fixed::ceil_log2(2 * (fold.arity() as u64 - 1)))
}

/// Each column opens at the local and next points, `z` and `z * h`.
pub const NUM_OOD_POINTS: u32 = 2;

/// Shape of the lifted AIR relation, including commitment alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AirShape {
    /// Constraint slots plus one cross-AIR batching slot per AIR after the first.
    pub num_composed_constraints: u32,
    /// Largest raw constraint degree among the AIRs.
    pub max_constraint_degree: u32,
    /// Number of committed quotient chunks from the compiler's checked allocation.
    pub num_quotient_chunks: u32,
    /// Padded committed base-field columns plus one slot per opening point.
    pub num_deep_terms: u32,
    /// Aggregated lookup argument, absent for relations without a lookup challenge.
    pub lookup: Option<LookupShape>,
}

/// Denominator factors across all buses, including both sends and receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupShape {
    /// Per-row fractions, charging every AIR at the largest trace height.
    pub fractions_per_row: u32,
    /// Additional fractions emitted once, including any claim-dependent messages.
    pub fractions_per_proof: u32,
    /// Largest power of the message compression challenge in any denominator.
    pub max_message_width: u32,
}

/// Proven soundness terms for one decoding regime.
#[derive(Clone, Debug, serde::Serialize)]
pub struct RegimeReport {
    pub regime: p3_security::Regime,
    terms: Vec<p3_security::SecurityTerm>,
}

impl RegimeReport {
    // Plonky3 exposes read-only regime terms. Grade each candidate before allocating the
    // adjusted term list for the winning report.
    fn graded_terms(
        report: &p3_security::RegimeReport,
        composition_bits: usize,
    ) -> impl Iterator<Item = p3_security::SecurityTerm> + '_ {
        report.terms().iter().copied().map(move |mut term| {
            if term.label == p3_security::report::ALI_LABEL {
                term.bits = p3_security::grinding::boost(term.bits, composition_bits);
            }
            term
        })
    }

    fn with_composition_grinding(report: p3_security::RegimeReport, bits: usize) -> Self {
        Self {
            regime: report.regime,
            terms: Self::graded_terms(&report, bits).collect(),
        }
    }

    /// Soundness terms used to grade this regime.
    pub fn terms(&self) -> &[p3_security::SecurityTerm] {
        &self.terms
    }

    /// The term with the fewest security bits.
    pub fn binding(&self) -> p3_security::SecurityTerm {
        self.terms
            .iter()
            .copied()
            .min_by(|a, b| a.bits.bits().total_cmp(&b.bits.bits()))
            .expect("a regime report contains at least one term")
    }

    /// Security bits of the binding term.
    pub fn security_bits(&self) -> f64 {
        self.binding().bits.bits()
    }
}

/// Proven soundness breakdown in the unique- and list-decoding regimes.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ProvenSecurityReport {
    pub udr: RegimeReport,
    pub ldr: Option<RegimeReport>,
}

impl ProvenSecurityReport {
    /// A report with zero security, for parameters that no verified proof has.
    fn zero() -> Self {
        let term = p3_security::SecurityTerm::new(
            p3_security::report::LDT_LABEL,
            ErrorBits::from_log2(0.0),
        );
        Self {
            udr: RegimeReport {
                regime: p3_security::Regime::UniqueDecoding,
                terms: alloc::vec![term],
            },
            ldr: None,
        }
    }

    /// The stronger of the unique- and list-decoding bounds.
    pub fn security_bits(&self) -> f64 {
        self.udr
            .security_bits()
            .max(self.ldr.as_ref().map_or(0.0, RegimeReport::security_bits))
    }

    /// The stronger regime and its binding term.
    pub fn binding(&self) -> (p3_security::Regime, p3_security::SecurityTerm) {
        let report = match &self.ldr {
            Some(ldr) if ldr.security_bits() > self.udr.security_bits() => ldr,
            _ => &self.udr,
        };
        (report.regime, report.binding())
    }
}

/// Base field elements per challenge-field element.
const EXTENSION_DEGREE: usize = <QuadFelt as BasedVectorSpace<Felt>>::DIMENSION;

pub const COMMITMENT_ALIGNMENT: usize = miden_crypto::hash::eidos::BLOCK_LEN;
pub const COLLISION_RESISTANCE: u32 = HashFunction::Eidos.collision_resistance();

/// Security parameters of a verified Miden STARK proof.
///
/// Native MVM and PVM verifiers return these parameters after deriving them from the proof, the
/// commitment scheme used to verify it, and the AIR relation selected by the verifier. Callers
/// pass the returned value to a security estimator and apply their own acceptance policy.
/// Constructing this type directly does not authenticate its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofSecurityParameters {
    /// PCS geometry and query count bound by the transcript.
    pub pcs: PcsParams,
    /// Difficulties before the verifier challenges.
    pub grinding: GrindingSchedule,
    /// Commitment hash and corresponding Fiat-Shamir challenger.
    pub hash_fn: HashFunction,
    /// Base-two logarithm of the largest verified trace height.
    pub log_max_height: u8,
    /// Relation geometry for this commitment alignment and public claim.
    pub air: AirShape,
}

impl ProofSecurityParameters {
    /// Check dimensions before shifting by a height or taking any logarithms. Verified
    /// parameters already satisfy these conditions. Synthetic inputs may violate them.
    fn num_rounds(&self) -> Option<usize> {
        let log_lde = usize::from(self.log_max_height) + usize::from(self.pcs.log_blowup());
        if self.log_max_height == 0
            || log_lde > Felt::TWO_ADICITY
            || self.air.num_composed_constraints == 0
            || !self.air.num_quotient_chunks.is_power_of_two()
            || self.air.num_deep_terms == 0
            || self
                .air
                .lookup
                .is_some_and(|shape| shape.fractions_per_row == 0 && shape.fractions_per_proof == 0)
        {
            return None;
        }
        let rounds = self
            .pcs
            .fri
            .fold
            .num_rounds(self.log_max_height.into(), self.pcs.log_final_degree().into())?;
        self.grinding.pcs().folding().validate_rounds(rounds).ok()?;
        Some(rounds)
    }

    /// Pair each active fold's input log height with the grinding before its challenge.
    fn active_folds(&self, rounds: usize) -> impl Iterator<Item = (u8, usize)> {
        let schedule = self.grinding.pcs().folding();
        let log_arity = self.pcs.log_folding_arity();
        (0..rounds).map(move |i| {
            let parent = self.log_max_height - i as u8 * log_arity;
            (parent, schedule.bits(i).expect("validated folding schedule"))
        })
    }

    /// Degree after clearing the two opening factors in the DEEP-ALI identity.
    /// Each constraint factor has degree at most H + 1. The quotient side uses the
    /// actual padded chunk count. At H ≤ 2³¹ both products fit in a u64.
    fn ood_degree(&self) -> u64 {
        const { assert!(NUM_OOD_POINTS == 2) };
        let height = 1u64 << self.log_max_height;
        let degree = u64::from(self.air.max_constraint_degree.max(1));
        let chunks = u64::from(self.air.num_quotient_chunks);
        (degree * (height + 1) + (height - 1)).max((chunks + 1) * height + 1)
    }
}

/// Conservative Q16 lower bound on the log2 of the challenge-field cardinality.
///
/// The challenge field is the quadratic extension of the Goldilocks base field. This value doubles
/// the rounded-down Q16 value for the base field. Rounding before doubling keeps the result
/// conservative.
pub const CHALLENGE_FIELD_BITS: u64 = EXTENSION_DEGREE as u64 * fixed::floor_log2(Felt::ORDER_U64);

/// Size of the Eidos quadratic-extension challenge support, in Q16 bits.
///
/// Each basis coefficient is a uniform 63-bit integer under the Eidos pseudorandomness assumption,
/// so the support has `2^126` elements. Root-counting bounds use this size; the FRI query rate uses
/// the cardinality of the field in which the polynomials are defined instead.
pub const EIDOS_CHALLENGE_SAMPLE_BITS: u64 = fixed::from_bits(63 * EXTENSION_DEGREE as u32);

impl ProofSecurityParameters {
    /// Computes proven round-by-round security bounds in both decoding regimes.
    ///
    /// Each list-decoding candidate is graded with the configured grinding at every grinding site
    /// before selecting the strongest complete bound. The report retains both decoding regimes
    /// and their binding terms. It assumes parameters returned by successful verification and
    /// retains the hash and Fiat-Shamir assumptions of the Plonky3 bounds. An unsupported domain
    /// or a schedule that does not cover its folds yields a single zero-bit LDT term.
    ///
    /// The Eidos sampling support is rounded down to 125 bits, which also covers rejecting
    /// base-field OOD points. Lookup challenges follow the main-trace commitment, so each
    /// list-decoding candidate is composed with the lookup term charged its own list size.
    pub fn proven_security_report(&self) -> ProvenSecurityReport {
        use p3_security::{
            proximity::{list_size_ldr_m, list_size_udr},
            stark::proven_security_report,
        };

        let Some(num_rounds) = self.num_rounds() else {
            return ProvenSecurityReport::zero();
        };
        let active_folds = match self.grinding.pcs().folding().per_round_bits() {
            Some(schedule) if schedule.len() < num_rounds => return ProvenSecurityReport::zero(),
            Some(schedule) => Some(&schedule[..num_rounds]),
            None => None,
        };
        let ProvenInputs { fri, air, shape, grinding, lookup_bits } =
            self.proven_inputs(num_rounds);
        // Without a lookup round there is no lookup challenge to charge.
        let lookup = |list_size: f64| {
            self.air.lookup.map(|_| {
                // `from_prob(L)` carries `-log2(L)` bits, so this subtracts the list-size loss.
                let bits = lookup_bits + ErrorBits::from_prob(list_size).bits();
                p3_security::SecurityTerm::new(LOOKUP_LABEL, ErrorBits::from_log2(bits.max(0.0)))
            })
        };

        // Plonky3 already grades a uniform schedule at its largest domain. For an explicit
        // schedule, start from its query-only bound and charge the active folds below.
        let baseline = match active_folds {
            None => fri,
            Some(_) => FriRegime { max_log_arity: 0, ..fri },
        };
        let with_folds = |base, m| match active_folds {
            None => base,
            Some(bits) => scheduled_fri_error(base, &fri, &shape, bits, m),
        };
        let udr_error =
            with_folds(p3_security::fri::proven_error_udr(&baseline, &air, &shape), None);
        let unique = FriCandidate { fri, udr_error, ldr: None };
        // Plonky3 reports zero for an invalid composition shape. Grinding only credits a
        // composition challenge for which the underlying bound applies.
        let composition_bits = if air.num_constraints == 0 || shape.modulus_bits == 0 {
            0
        } else {
            self.grinding.composition()
        };
        let udr = RegimeReport::with_composition_grinding(
            proven_security_report(
                &unique,
                &air,
                &shape,
                lookup(list_size_udr()).as_slice(),
                &grinding,
            )
            .udr,
            composition_bits,
        );
        let ldr = p3_security::fri::ldr_candidates(&baseline, &air, &shape)
            .into_iter()
            .filter_map(|(m, bound)| {
                let list_size = list_size_ldr_m(fri.log_blowup, m);
                let ldt = FriCandidate {
                    ldr: Some((m, with_folds(bound, Some(m)))),
                    ..unique
                };
                proven_security_report(&ldt, &air, &shape, lookup(list_size).as_slice(), &grinding)
                    .ldr
            })
            .map(|report| {
                let score = RegimeReport::graded_terms(&report, composition_bits)
                    .map(|term| term.bits.bits())
                    .fold(f64::INFINITY, f64::min);
                (score, report)
            })
            .max_by(|(a, _), (b, _)| a.total_cmp(b))
            .map(|(_, report)| RegimeReport::with_composition_grinding(report, composition_bits));
        ProvenSecurityReport { udr, ldr }
    }

    /// Returns the stronger proven security bound, in whole bits rounded down.
    pub fn proven_security_level(&self) -> u32 {
        self.proven_security_report().security_bits() as u32
    }

    /// Plonky3 inputs shared by both proven regimes.
    fn proven_inputs(&self, num_rounds: usize) -> ProvenInputs {
        let params = self.pcs;
        let log_height = self.log_max_height as usize;
        let log_blowup = params.log_blowup() as usize;
        let log_arity = params.log_folding_arity() as usize;
        let fri = FriRegime {
            log_blowup,
            num_queries: params.num_queries as usize,
            // Plonky3 counts folds from the final LDE size. The last full fold can leave
            // fewer coefficients than the configured remainder cap.
            log_final_poly_len: log_height - num_rounds * log_arity + log_blowup,
            max_log_arity: if num_rounds == 0 { 0 } else { log_arity },
            commit_pow_bits: self.grinding.pcs().folding().uniform_bits().unwrap_or(0),
            query_pow_bits: self.grinding.pcs().query(),
        };
        let sampling_bits = match self.hash_fn {
            HashFunction::Eidos => fixed::to_bits(EIDOS_CHALLENGE_SAMPLE_BITS) - 1,
            _ => fixed::to_bits(CHALLENGE_FIELD_BITS),
        };
        let shape = p3_security::InstanceShape {
            log_trace_length: log_height,
            modulus_bits: sampling_bits as usize,
            collision_resistance: self.hash_fn.collision_resistance() as usize,
            // The stored count includes both column- and opening-point-batching slots. It
            // conservatively bounds the sum of the two independent challenges' curve degrees.
            num_batched_functions: self.air.num_deep_terms as usize,
        };
        let air = StarkAirParams {
            num_constraints: self.air.num_composed_constraints as usize,
            max_constraint_degree: self.air.max_constraint_degree as usize,
            num_quotient_chunks: self.air.num_quotient_chunks as usize,
            max_combo: NUM_OOD_POINTS as usize,
        };
        // This lookup term is a Schwartz-Zippel bound and does not use the proximity conjecture.
        let grinding = GrindingSites {
            out_of_domain: self.grinding.ood(),
            batch_combination: self.grinding.pcs().deep(),
            ..GrindingSites::NONE
        };
        ProvenInputs {
            fri,
            air,
            shape,
            grinding,
            lookup_bits: self.lookup_bits().map_or(0.0, FixedBits::as_f64),
        }
    }
}

/// Plonky3 inputs for [`ProofSecurityParameters::proven_security_report`].
struct ProvenInputs {
    fri: FriRegime,
    air: StarkAirParams,
    shape: p3_security::InstanceShape,
    grinding: GrindingSites,
    /// Lookup round before any list-size loss, in bits.
    lookup_bits: f64,
}

/// FRI restricted to unique decoding or to one list-decoding candidate, so that
/// [`ProofSecurityParameters::proven_security_report`] can charge each candidate's list size.
#[derive(Clone, Copy)]
struct FriCandidate {
    fri: FriRegime,
    udr_error: ErrorBits,
    ldr: Option<(usize, ErrorBits)>,
}

impl LowDegreeTest for FriCandidate {
    fn log_blowup(&self) -> usize {
        self.fri.log_blowup
    }

    fn proven_error_udr(
        &self,
        _air: &StarkAirParams,
        _shape: &p3_security::InstanceShape,
    ) -> ErrorBits {
        self.udr_error
    }

    fn best_ldr(
        &self,
        _air: &StarkAirParams,
        _shape: &p3_security::InstanceShape,
    ) -> Option<(usize, ErrorBits)> {
        self.ldr
    }

    fn conjectured_error(&self, shape: &p3_security::InstanceShape) -> ErrorBits {
        p3_security::fri::conjectured_error(&self.fri, shape)
    }
}

/// Combines the query bound with the commit bound at the input domain of each active fold.
fn scheduled_fri_error(
    mut result: ErrorBits,
    fri: &FriRegime,
    shape: &p3_security::InstanceShape,
    active_folds: &[u8],
    m: Option<usize>,
) -> ErrorBits {
    for (round, &bits) in active_folds.iter().enumerate() {
        let layer = p3_security::InstanceShape {
            log_trace_length: shape.log_trace_length.saturating_sub(round * fri.max_log_arity),
            ..*shape
        };
        let layer_fri = FriRegime {
            commit_pow_bits: usize::from(bits),
            ..*fri
        };
        let commit = match m {
            Some(m) => p3_security::fri::commit_phase_error_ldr_m(&layer_fri, &layer, m),
            None => p3_security::fri::commit_phase_error_udr(&layer_fri, &layer),
        };
        if let Some(commit) = commit {
            result = ErrorBits::min(&[result, commit]);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::grinding::{FoldingGrinding, PcsGrinding};

    fn parameters() -> ProofSecurityParameters {
        ProofSecurityParameters {
            pcs: PcsParams::new(3, 2, 7, 150).unwrap(),
            grinding: grinding(FoldingGrinding::uniform(20)),
            log_max_height: 29,
            hash_fn: HashFunction::Eidos,
            air: AirShape {
                num_composed_constraints: 1024,
                max_constraint_degree: 9,
                num_quotient_chunks: 8,
                num_deep_terms: 1024,
                lookup: Some(LookupShape {
                    max_message_width: 6,
                    fractions_per_row: 128,
                    fractions_per_proof: 0,
                }),
            },
        }
    }

    fn grinding(folds: FoldingGrinding) -> GrindingSchedule {
        GrindingSchedule::new(31, 31, 31, PcsGrinding::new(31, folds, 31).unwrap()).unwrap()
    }

    #[test]
    fn folding_degree_bound_matches_the_pcs() {
        use crate::{domain::LiftedDomain, pcs::PcsParamsError};

        let pcs = PcsParams::new(3, 3, 1, 20).unwrap();
        let mut parameters = parameters();
        parameters.pcs = pcs;
        parameters.grinding = GrindingSchedule::NONE;

        // At height 256, full folds reduce the coefficient bound to 32 and then 4.
        // Neither fits the two-coefficient cap, and another arity-eight fold exceeds the bound.
        for (log_height, final_coefficients) in [(7, Some(2)), (8, None), (9, Some(1))] {
            let domain = LiftedDomain::<Felt>::try_canonical(log_height, pcs.log_blowup()).unwrap();
            let validation = pcs.validate_domain(&domain, &PcsGrinding::NONE);
            parameters.log_max_height = log_height;
            let conjectured = parameters.conjectured_security_level();
            let (_, proven) = parameters.proven_security_report().binding();
            if let Some(expected) = final_coefficients {
                validation.unwrap();
                assert_eq!(pcs.fri.final_poly_len(&domain), expected);
                assert!(conjectured > 0 && proven.bits.bits() > 0.0);
            } else {
                assert!(matches!(validation, Err(PcsParamsError::FoldingExceedsDegree { .. })));
                assert_eq!(conjectured, 0);
                assert_eq!(proven.label, p3_security::report::LDT_LABEL);
                assert_eq!(proven.bits, ErrorBits::from_log2(0.0));
            }
        }
    }

    #[test]
    fn reports_grade_only_active_folds() {
        let mut parameters = parameters();
        let uniform = parameters.conjectured_security_report();
        let proven_uniform = parameters.proven_security_report();
        let mut extended = vec![20; 11];
        extended.extend([0, 31]);
        parameters.grinding = grinding(FoldingGrinding::per_round(&extended).unwrap());
        assert_eq!(parameters.conjectured_security_report(), uniform);
        let explicit = parameters.proven_security_report();
        assert_eq!(explicit.udr.terms(), proven_uniform.udr.terms());
        assert_eq!(explicit.ldr.unwrap().terms(), proven_uniform.ldr.as_ref().unwrap().terms());
        let mut schedule = vec![20; 11];
        schedule[1] = 0;
        parameters.grinding = grinding(FoldingGrinding::per_round(&schedule).unwrap());
        let mixed = parameters.proven_security_level();
        parameters.grinding = grinding(FoldingGrinding::uniform(0));
        assert!(parameters.proven_security_level() < mixed);
        assert!(f64::from(mixed) < proven_uniform.security_bits());

        parameters.grinding = grinding(FoldingGrinding::per_round(&[20; 10]).unwrap());
        assert_eq!(parameters.conjectured_security_level(), 0);
        assert_eq!(parameters.proven_security_level(), 0);
        parameters.pcs = PcsParams::new(3, 2, 29, 150).unwrap();
        parameters.grinding = grinding(FoldingGrinding::per_round(&[]).unwrap());
        assert_eq!(parameters.conjectured_security_report().fri_folding, None);
        assert!(parameters.proven_security_level() > 0);
    }

    #[test]
    fn weakest_fold_uses_its_parent_domain() {
        use p3_security::{Regime, fri, report::LDT_LABEL};

        let mut params = parameters();
        params.hash_fn = HashFunction::Blake3_256;
        params.log_max_height = 10;

        // Each entry is a parent trace log height before a fold. With arity 4 or 8, the last
        // fold leaves fewer coefficients than the remainder cap. Give one fold zero bits and all
        // others 31.
        for (log_arity, parents) in
            [(1, &[10, 9, 8, 7, 6, 5, 4][..]), (2, &[10, 8, 6, 4]), (3, &[10, 7, 4])]
        {
            params.pcs = PcsParams::new(3, log_arity, 3, 150).unwrap();
            for (round, &log_height) in parents.iter().enumerate() {
                let mut schedule = vec![31; parents.len()];
                schedule[round] = 0;
                params.grinding = grinding(FoldingGrinding::per_round(&schedule).unwrap());
                let fold = params.conjectured_security_report().fri_folding.unwrap();
                let degree = 2 * ((1u64 << log_arity) - 1) * (1u64 << (log_height + 3));
                let expected =
                    CHALLENGE_FIELD_BITS as f64 / fixed::ONE as f64 - (degree as f64).log2();
                assert!((0.0..=2.0 / fixed::ONE as f64).contains(&(expected - fold.as_f64())));

                let ProvenInputs { fri, air, shape, .. } = params.proven_inputs(parents.len());
                let layer = p3_security::InstanceShape {
                    log_trace_length: log_height as usize,
                    ..shape
                };
                let query_only = FriRegime { max_log_arity: 0, ..fri };
                let proven = params.proven_security_report();
                for regime in [proven.udr, proven.ldr.unwrap()] {
                    let (query, commit) = match regime.regime {
                        Regime::UniqueDecoding => (
                            fri::proven_error_udr(&query_only, &air, &shape),
                            fri::commit_phase_error_udr(&fri, &layer),
                        ),
                        Regime::ListDecoding { m } => (
                            fri::proven_error_ldr_m(&query_only, &air, &shape, m),
                            fri::commit_phase_error_ldr_m(&fri, &layer, m),
                        ),
                        _ => unreachable!(),
                    };
                    let ldt = regime.terms().iter().find(|t| t.label == LDT_LABEL).unwrap();
                    assert_eq!(ldt.bits, ErrorBits::min(&[query, commit.unwrap()]));
                }
            }
        }
    }

    #[test]
    fn outer_grinding_is_credited_to_its_own_term() {
        let mut parameters = parameters();
        let pcs = *parameters.grinding.pcs();
        parameters.grinding = GrindingSchedule::from_pcs(pcs);
        let baseline = parameters.conjectured_security_report();
        let proven = parameters.proven_security_report();
        for (label, proven_label, bits) in [
            (Round::Lookup, LOOKUP_LABEL, [3, 0, 0]),
            (Round::Composition, p3_security::report::ALI_LABEL, [0, 3, 0]),
            (Round::OutOfDomain, p3_security::report::DEEP_LABEL, [0, 0, 3]),
        ] {
            let mut changed = parameters;
            changed.grinding = GrindingSchedule::new(bits[0], bits[1], bits[2], pcs).unwrap();
            let report = changed.conjectured_security_report();
            for ((round, before), (other, after)) in baseline.terms().zip(report.terms()) {
                assert_eq!(round, other);
                let credit = if round == label { 3 * fixed::ONE } else { 0 };
                assert_eq!(
                    after.as_q16(),
                    (before.as_q16() + credit).min(baseline.collision.as_q16())
                );
            }
            let changed = changed.proven_security_report();
            for (before, after) in proven.udr.terms().iter().zip(changed.udr.terms()) {
                let credit = if before.label == proven_label { 3.0 } else { 0.0 };
                assert_eq!(after.bits.bits(), before.bits.bits() + credit);
            }
        }
        parameters.air.num_composed_constraints = 0;
        parameters.grinding = GrindingSchedule::new(0, 3, 0, pcs).unwrap();
        assert_eq!(parameters.conjectured_security_level(), 0);
        assert_eq!(parameters.proven_security_level(), 0);
    }

    /// A relation without a lookup argument has no lookup challenge, so no regime charges one.
    #[test]
    fn lookup_free_shapes_charge_no_lookup_round() {
        let mut parameters = parameters();
        parameters.air.lookup = None;
        let conjectured = parameters.conjectured_security_report();
        assert_eq!(conjectured.lookup, None);
        let proven = parameters.proven_security_report();
        for regime in [Some(&proven.udr), proven.ldr.as_ref()].into_iter().flatten() {
            assert!(regime.terms().iter().all(|t| t.label != LOOKUP_LABEL));
        }
    }

    #[test]
    fn unsupported_domains_report_zero_security() {
        let mut parameters = parameters();
        parameters.log_max_height = 29;
        assert!(parameters.proven_security_level() > 0);
        for log_max_height in [0, 30, 32, 61, u8::MAX] {
            parameters.log_max_height = log_max_height;
            assert_eq!(parameters.conjectured_security_level(), 0, "log height {log_max_height}");
            assert_eq!(parameters.proven_security_level(), 0, "log height {log_max_height}");
        }
        assert!(PcsParams::new(0, 2, 7, 150).is_err());
    }

    #[test]
    fn lookup_combines_all_denominators_before_rounding() {
        let mut params = parameters();
        params.grinding = GrindingSchedule::NONE;
        for (row, boundary, width) in
            [(0, 16, 6), (1, 0, 6), (73, 258, 18), (u32::MAX, u32::MAX, u32::MAX)]
        {
            params.air.lookup = Some(LookupShape {
                fractions_per_row: row,
                fractions_per_proof: boundary,
                max_message_width: width,
            });
            let factors =
                f64::from(row) * (1u64 << params.log_max_height) as f64 + f64::from(boundary);
            let exact = 126.0 - ((f64::from(width) + 2.0) * factors).log2();
            let actual = params.conjectured_security_report().lookup.unwrap().as_f64();
            assert!((0.0..=2.0 / fixed::ONE as f64).contains(&(exact - actual)));
        }
    }

    #[test]
    fn malformed_shapes_cannot_earn_security_from_grinding() {
        let air = parameters().air;
        for air in [
            AirShape { num_composed_constraints: 0, ..air },
            AirShape { num_quotient_chunks: 3, ..air },
            AirShape { num_deep_terms: 0, ..air },
            AirShape {
                lookup: Some(LookupShape {
                    fractions_per_row: 0,
                    fractions_per_proof: 0,
                    max_message_width: 1,
                }),
                ..air
            },
        ] {
            let params = ProofSecurityParameters { air, ..parameters() };
            assert_eq!(params.conjectured_security_level(), 0);
            assert_eq!(params.proven_security_level(), 0);
        }
    }

    /// Composition grinding raises the ALI term, so the strongest list-decoding multiplicity can
    /// move. Selecting the multiplicity before crediting the grind would keep the old winner.
    #[test]
    fn composition_grinding_can_change_the_winning_multiplicity() {
        let ldr = |composition: u8| {
            let pcs = PcsGrinding::new(31, FoldingGrinding::uniform(31), 0).unwrap();
            let mut parameters = parameters();
            parameters.pcs = PcsParams::new(3, 2, 7, 60).unwrap();
            parameters.grinding = GrindingSchedule::new(0, composition, 31, pcs).unwrap();
            parameters.log_max_height = 20;
            parameters.air.num_composed_constraints = u32::MAX;
            parameters.air.num_deep_terms = 1;
            parameters.air.lookup = None;
            parameters.proven_security_report().ldr.unwrap()
        };
        let multiplicity = |report: &RegimeReport| match report.regime {
            p3_security::Regime::ListDecoding { m } => m,
            _ => unreachable!(),
        };
        let without = ldr(0);
        let with = ldr(31);
        assert!(multiplicity(&with) > multiplicity(&without));
        // Crediting the grind at the old winner yields less than the new winner.
        let boosted_old = without
            .terms()
            .iter()
            .map(|term| {
                let credit = if term.label == p3_security::report::ALI_LABEL {
                    31.0
                } else {
                    0.0
                };
                term.bits.bits() + credit
            })
            .fold(f64::INFINITY, f64::min);
        assert!(with.security_bits() > boosted_old + 1.0);
    }
}
