//! Per-round bounds, in transcript order.

use super::FixedBits;

/// A challenge or commitment assumption limiting proof security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Round {
    Lookup,
    Composition,
    OutOfDomain,
    DeepComposition,
    FriFolding,
    FriQuery,
    Collision,
}

/// Security contributed by each round in a single analysis.
///
/// A skipped round has no bound and does not enter the minimum. A present zero-bit
/// bound means the analysis gives no security guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct RoundBounds<T> {
    /// Compression of lookup messages and denominators, if present.
    pub lookup: Option<T>,
    /// Random linear combination of AIR constraints.
    pub composition: T,
    /// Consistency of the claimed openings and the quotient identity.
    pub out_of_domain: T,
    /// DEEP batching of columns and opening points. For a synthetic single slot the
    /// conjectured bound charges the full domain and the proven degree is zero.
    pub deep_composition: Option<T>,
    /// Weakest active FRI fold, accounting for its own grinding.
    pub fri_folding: Option<T>,
    /// Independent FRI queries.
    pub fri_query: T,
    /// Commitment collision resistance, capped by the challenge field size in
    /// the conjectured analysis.
    pub collision: T,
}

impl<T: Copy> RoundBounds<T> {
    /// Bounds for the active rounds, in transcript order, followed by the commitment cap.
    pub fn terms(&self) -> impl Iterator<Item = (Round, T)> + use<T> {
        [
            (Round::Lookup, self.lookup),
            (Round::Composition, Some(self.composition)),
            (Round::OutOfDomain, Some(self.out_of_domain)),
            (Round::DeepComposition, self.deep_composition),
            (Round::FriFolding, self.fri_folding),
            (Round::FriQuery, Some(self.fri_query)),
            (Round::Collision, Some(self.collision)),
        ]
        .into_iter()
        .filter_map(|(round, bits)| Some((round, bits?)))
    }

    const fn zero(zero: T) -> Self {
        Self {
            lookup: None,
            composition: zero,
            out_of_domain: zero,
            deep_composition: None,
            fri_folding: None,
            fri_query: zero,
            collision: zero,
        }
    }
}

/// Conjectured security bounds in fixed-point bits.
pub type SecurityReport = RoundBounds<FixedBits>;

impl RoundBounds<FixedBits> {
    pub(super) const ZERO: Self = Self::zero(FixedBits(0));

    /// The first round attaining the minimum security bound.
    pub fn binding_term(&self) -> (Round, FixedBits) {
        self.terms()
            .min_by_key(|&(_, bits)| bits)
            .expect("composition is always present")
    }

    /// Security level in whole bits, rounded down.
    pub fn security_level(&self) -> u32 {
        self.binding_term().1.whole_bits()
    }
}

impl RoundBounds<f64> {
    pub(super) const ZERO: Self = Self::zero(0.0);

    /// The first round attaining the minimum security bound.
    pub fn binding_term(&self) -> (Round, f64) {
        self.terms()
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .expect("composition is always present")
    }

    /// Security in bits for this decoding regime.
    pub fn security_bits(&self) -> f64 {
        self.binding_term().1
    }
}

/// Decoding regime used to obtain a proven security bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Decoding {
    Unique,
    List { m: usize },
}

/// Strongest list-decoding bound and the multiplicity used in every round.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct ListDecodingReport {
    pub m: usize,
    pub bounds: RoundBounds<f64>,
}

/// Proven bounds under the commitment and Fiat-Shamir assumptions.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct ProvenSecurityReport {
    pub unique: RoundBounds<f64>,
    /// Absent if the domain admits no list-decoding multiplicity.
    pub list: Option<ListDecodingReport>,
}

impl ProvenSecurityReport {
    /// The stronger regime, its binding round and the bound in bits. Unique decoding wins ties.
    pub fn binding(&self) -> (Decoding, Round, f64) {
        let (round, bits) = self.unique.binding_term();
        if let Some(list) = self.list {
            let (list_round, list_bits) = list.bounds.binding_term();
            if list_bits > bits {
                return (Decoding::List { m: list.m }, list_round, list_bits);
            }
        }
        (Decoding::Unique, round, bits)
    }

    /// Security of the stronger complete decoding bound.
    pub fn security_bits(&self) -> f64 {
        self.binding().2
    }
}
