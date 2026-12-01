//! AIR instance order, commitment order, and validation of proof-carried trace heights.
//!
//! Instance order follows the statement. Each trace commitment stores its matrices shortest first,
//! breaking ties by instance index. Ordinary witnesses and public setup use original heights.
//! Blinded witnesses use repeated heights. Repeating one trace more than another can change
//! which is shorter.

extern crate alloc;

use alloc::vec::Vec;

use p3_challenger::CanObserve;
use p3_field::Field;
use thiserror::Error;

use crate::air::{LiftedAir, log2_strict_u8};

// ============================================================================
// TraceOrder
// ============================================================================

/// Validated original trace heights in [statement order](crate::air::MultiAir::airs).
/// Maps each instance to its optional setup slot when traversing either commitment order.
#[derive(Clone, Debug)]
pub(crate) struct TraceOrder {
    /// Original log heights followed, in ZK mode, by the log physical lifts.
    shape: Vec<u8>,
    instance_indices: Vec<u8>,
    /// Setup matrix slot by instance. Empty when the batch has no preprocessed columns.
    preprocessed_indices: Vec<Option<u8>>,
}

/// For one AIR, `commitment` indexes its main and auxiliary matrices, `instance` indexes
/// the statement's AIR and inputs, and `preprocessed` indexes its optional setup matrix.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AirPosition {
    pub(crate) commitment: usize,
    pub(crate) instance: usize,
    pub(crate) preprocessed: Option<usize>,
}

pub(crate) fn validate_air_count(count: usize) -> Result<(), ShapeError> {
    if count == 0 {
        return Err(ShapeError::Empty);
    }
    // Commitment slots use u8 indices, including slot 255.
    if count > usize::from(u8::MAX) + 1 {
        return Err(ShapeError::TooManyInstances { count });
    }
    Ok(())
}

impl TraceOrder {
    /// Build from raw (non-log) trace heights in instance order, validated
    /// against `airs`.
    ///
    /// Validates that every height is a power of two and at least 2, that the
    /// log-height fits in `u8` and within the host's `usize` width, that the
    /// instance indices fit in `u8`, and (via [`Self::from_log_heights`])
    /// that the heights match the AIRs.
    pub(crate) fn from_trace_heights<F, EF, A>(
        airs: &[A],
        trace_heights: &[usize],
    ) -> Result<Self, ShapeError>
    where
        F: Field,
        A: LiftedAir<F, EF>,
    {
        validate_air_count(trace_heights.len())?;
        let log_heights: Vec<u8> = trace_heights
            .iter()
            .map(|&h| {
                if !h.is_power_of_two() {
                    return Err(ShapeError::InvalidTraceHeight { height: h });
                }
                Ok(log2_strict_u8(h))
            })
            .collect::<Result<_, _>>()?;
        Self::from_log_heights::<F, EF, A>(airs, log_heights)
    }

    /// Build from instance-order log trace heights, validated against `airs`.
    ///
    /// Used on the verifier side, where heights are read straight off the
    /// (untrusted) proof as `u8`s. Power-of-two-ness is automatic (heights are
    /// stored as log₂). Checks: non-emptiness, at least 2 rows per trace,
    /// host-`usize` bound, the u8 instance-count limit, `airs.len()` matches the
    /// height count, per AIR `(1 << log_h) >= air.max_periodic_length()`, and equality with
    /// the AIR-declared preprocessing height where present.
    /// Holding a `TraceOrder` thus guarantees the proof's heights are feasible
    /// for the AIRs.
    pub(crate) fn from_log_heights<F, EF, A>(
        airs: &[A],
        log_heights: Vec<u8>,
    ) -> Result<Self, ShapeError>
    where
        F: Field,
        A: LiftedAir<F, EF>,
    {
        validate_air_count(log_heights.len())?;
        let max_log = (usize::BITS - 1) as u8;
        for (idx, &h) in log_heights.iter().enumerate() {
            if h == 0 {
                return Err(ShapeError::TraceHeightTooSmall { air: idx });
            }
            if h > max_log {
                return Err(ShapeError::LogTraceHeightTooLarge { log_h: h, max: max_log });
            }
        }
        if airs.len() != log_heights.len() {
            return Err(ShapeError::TraceCountMismatch {
                airs: airs.len(),
                heights: log_heights.len(),
            });
        }
        let mut has_preprocessed = false;
        for (idx, (air, &log_h)) in airs.iter().zip(log_heights.iter()).enumerate() {
            let trace_height = 1usize << log_h as usize;
            match (air.preprocessed_width(), air.log_preprocessed_height()) {
                (0, None) => {},
                (1.., Some(log_preprocessed_height)) => {
                    has_preprocessed = true;
                    if log_h != log_preprocessed_height {
                        return Err(ShapeError::PreprocessedHeightMismatch {
                            air: idx,
                            log_trace_height: log_h,
                            log_preprocessed_height,
                        });
                    }
                },
                (width, log_height) => {
                    return Err(ShapeError::InvalidPreprocessedDimensions {
                        air: idx,
                        width,
                        log_height,
                    });
                },
            }
            let max_period = air.max_periodic_length();
            if trace_height < max_period {
                return Err(ShapeError::TraceHeightBelowPeriod {
                    air: idx,
                    trace_height,
                    max_period,
                });
            }
        }
        let n = log_heights.len();
        // `0..n as u8` would wrap to an empty range at the boundary n == 256
        // (`256 as u8 == 0`), which the `TooManyInstances` guard above permits.
        let mut instance_indices: Vec<u8> = (0..n).map(|i| i as u8).collect();
        instance_indices.sort_by_key(|&i| (log_heights[i as usize], i));
        let mut preprocessed_indices = Vec::new();
        if has_preprocessed {
            preprocessed_indices.resize(n, None);
            let with_setup = instance_indices
                .iter()
                .copied()
                .map(usize::from)
                .filter(|&i| airs[i].preprocessed_width() > 0);
            for (slot, instance) in with_setup.enumerate() {
                preprocessed_indices[instance] = Some(slot as u8);
            }
        }
        Ok(Self {
            shape: log_heights,
            instance_indices,
            preprocessed_indices,
        })
    }

    /// Number of AIR instances.
    fn len(&self) -> usize {
        self.instance_indices.len()
    }

    /// Log trace heights in instance order. Matches
    /// [`MultiAir::airs`](crate::air::MultiAir::airs).
    pub(crate) fn log_heights(&self) -> &[u8] {
        &self.shape[..self.len()]
    }

    pub(crate) fn shape(&self) -> &[u8] {
        &self.shape
    }

    pub(crate) fn is_zk(&self) -> bool {
        self.shape.len() != self.len()
    }

    /// Canonical setup slots are already assigned. Sort the single private commitment
    /// permutation by repeated height and retain the public exponents in statement order.
    pub(crate) fn apply_log_lifts(&mut self, log_lifts: &[u8]) {
        debug_assert_eq!(log_lifts.len(), self.len());
        // A uniform lift preserves both height ordering and the instance-index tie break.
        if log_lifts.iter().any(|&lift| lift != log_lifts[0]) {
            self.instance_indices.sort_unstable_by_key(|&i| {
                let j = usize::from(i);
                (self.shape[j] + log_lifts[j], i)
            });
        }
        self.shape.extend_from_slice(log_lifts);
    }

    /// AIR indices in the original-height order used by the public setup.
    pub(crate) fn setup_instances(&self) -> Vec<usize> {
        let count = self.preprocessed_indices.iter().flatten().count();
        let mut instances = alloc::vec![0; count];
        for (i, slot) in self.preprocessed_indices.iter().enumerate() {
            if let Some(slot) = slot {
                instances[usize::from(*slot)] = i;
            }
        }
        instances
    }

    /// Instance indices sorted by private commitment height, then by instance index.
    pub(crate) fn instance_indices(&self) -> &[u8] {
        &self.instance_indices
    }

    /// Matrix slot for this statement instance in the public setup.
    pub(crate) fn preprocessed_index(&self, instance: usize) -> Option<usize> {
        debug_assert!(instance < self.len());
        self.preprocessed_indices.get(instance).copied().flatten().map(usize::from)
    }

    /// Traverse AIRs in original-height commitment order.
    pub(crate) fn positions(&self) -> impl ExactSizeIterator<Item = AirPosition> {
        self.positions_in(&self.instance_indices)
    }

    /// Traverse this batch in the given private commitment permutation. Setup slots
    /// still refer to the subset of AIRs with preprocessed columns in original-height order.
    pub(crate) fn positions_in<'a>(
        &'a self,
        private_order: &'a [u8],
    ) -> impl ExactSizeIterator<Item = AirPosition> + 'a {
        debug_assert_eq!(private_order.len(), self.len());
        private_order.iter().enumerate().map(|(commitment, &i)| {
            let instance = usize::from(i);
            let preprocessed = self.preprocessed_index(instance);
            AirPosition { commitment, instance, preprocessed }
        })
    }

    pub(crate) fn into_parts(mut self) -> (Vec<u8>, Vec<u8>) {
        self.shape.truncate(self.len());
        (self.shape, self.instance_indices)
    }

    /// Bind protocol-owned instance shape into Fiat-Shamir.
    ///
    /// Prefixing the complete shape with its length distinguishes ordinary proofs
    /// (one byte per AIR) from ZK proofs (two), even when all physical lifts are one.
    pub(crate) fn observe_shape<F, C>(&self, challenger: &mut C)
    where
        F: Field,
        C: CanObserve<F>,
    {
        challenger.observe(F::from_usize(self.shape.len()));
        for &log_h in &self.shape {
            challenger.observe(F::from_u8(log_h));
        }
    }

    /// The largest original log trace height.
    pub(crate) fn max_log_height(&self) -> u8 {
        *self.log_heights().iter().max().expect("TraceOrder is non-empty")
    }
}

/// Permute owned data from instance order into the supplied commitment order.
/// After the call, `data[slot]` contains the original value at `order[slot]`.
pub(crate) fn reorder_to_commitment<T>(data: &mut [T], order: &[u8]) {
    let n = data.len();
    assert_eq!(n, order.len());
    let mut visited = alloc::vec![false; n];
    // Cycle decomposition: each cycle of the permutation is rotated in
    // place via swaps along the cycle.
    for start in 0..n {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        let mut current = start;
        loop {
            let next = usize::from(order[current]);
            if next == start {
                break;
            }
            data.swap(current, next);
            visited[next] = true;
            current = next;
        }
    }
}

// ============================================================================
// Errors
// ============================================================================

/// Errors from parsing or validating proof shape metadata (the
/// caller-order `&[u8]` of log trace heights carried on the proof).
#[derive(Debug, Error)]
pub enum ShapeError {
    #[error("no instances provided")]
    Empty,
    #[error("trace height {height} is not a power of two")]
    InvalidTraceHeight { height: usize },
    #[error("AIR {air}: trace height must be at least 2 rows")]
    TraceHeightTooSmall { air: usize },
    #[error("log trace height {log_h} exceeds {max} (would overflow usize on this target)")]
    LogTraceHeightTooLarge { log_h: u8, max: u8 },
    #[error("more than 256 instances ({count}) — exceeds the u8 caller-index limit")]
    TooManyInstances { count: usize },
    #[error("airs().len() = {airs} does not match log trace heights length {heights}")]
    TraceCountMismatch { airs: usize, heights: usize },
    #[error("proof shape contains {actual} bytes; expected {expected}")]
    InvalidShapeLength { expected: usize, actual: usize },
    #[error("AIR {air}: log PCS capacity exceeds u8")]
    LogCapacityOverflow { air: usize },
    #[error("AIR {air} does not support extraction from physically lifted witnesses")]
    UnsupportedPhysicalLift { air: usize },
    #[error("AIR {air}: invalid preprocessed dimensions: width {width}, log height {log_height:?}")]
    InvalidPreprocessedDimensions {
        air: usize,
        width: usize,
        log_height: Option<u8>,
    },
    #[error(
        "AIR {air}: log trace height {log_trace_height} does not match log preprocessed height \
         {log_preprocessed_height}"
    )]
    PreprocessedHeightMismatch {
        air: usize,
        log_trace_height: u8,
        log_preprocessed_height: u8,
    },
    #[error(
        "AIR {air}: trace height = {trace_height} is less than max periodic column \
         length {max_period}"
    )]
    TraceHeightBelowPeriod {
        air: usize,
        trace_height: usize,
        max_period: usize,
    },
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use p3_goldilocks::Goldilocks;
    use p3_matrix::dense::RowMajorMatrix;

    use super::*;
    use crate::air::{BaseAir, LiftedAirBuilder};

    type TF = Goldilocks;

    /// Minimal AIR with no periodic columns, for shape and ordering tests.
    #[derive(Clone, Default)]
    struct OrderTestAir {
        preprocessed_width: usize,
        log_preprocessed_height: Option<u8>,
    }

    impl BaseAir<TF> for OrderTestAir {
        fn width(&self) -> usize {
            1
        }
        fn preprocessed_width(&self) -> usize {
            self.preprocessed_width
        }
    }

    impl LiftedAir<TF, TF> for OrderTestAir {
        type EvalData<B: p3_field::Algebra<TF>, E: p3_field::Algebra<B>> = ();
        fn log_preprocessed_height(&self) -> Option<u8> {
            self.log_preprocessed_height
        }

        fn num_randomness(&self) -> usize {
            0
        }
        fn aux_width(&self) -> usize {
            1
        }
        fn num_aux_values(&self) -> usize {
            0
        }
        fn build_aux_trace(
            &self,
            _main: &RowMajorMatrix<TF>,
            _air_inputs: &[TF],
            _aux_inputs: &[TF],
            _challenges: &[TF],
        ) -> (RowMajorMatrix<TF>, Vec<TF>) {
            // Unused: these tests only exercise the height permutation.
            (RowMajorMatrix::new(Vec::new(), 1), Vec::new())
        }
        fn eval<AB: LiftedAirBuilder<F = TF>>(&self, _builder: &mut AB, _data: &()) {}
    }

    fn airs(n: usize) -> Vec<OrderTestAir> {
        vec![OrderTestAir::default(); n]
    }

    #[test]
    fn rejects_invalid_preprocessed_dimensions() {
        for (width, log_height) in [(1, None), (0, Some(2))] {
            let air = OrderTestAir {
                preprocessed_width: width,
                log_preprocessed_height: log_height,
            };
            assert!(matches!(
                TraceOrder::from_log_heights::<TF, TF, _>(&[air], vec![2]),
                Err(ShapeError::InvalidPreprocessedDimensions { air: 0, .. })
            ));
        }
    }

    #[test]
    fn checks_preprocessed_height_in_instance_order() {
        for (log_trace_height, log_preprocessed_height) in [(1, 2), (3, 2), (2, 0), (2, u8::MAX)] {
            let airs = [
                OrderTestAir::default(),
                OrderTestAir {
                    preprocessed_width: 1,
                    log_preprocessed_height: Some(log_preprocessed_height),
                },
            ];
            assert!(matches!(
                TraceOrder::from_trace_heights::<TF, TF, _>(&airs, &[4, 1usize << log_trace_height]),
                Err(ShapeError::PreprocessedHeightMismatch {
                    air: 1,
                    log_trace_height: actual_trace,
                    log_preprocessed_height: actual_preprocessed,
                }) if actual_trace == log_trace_height && actual_preprocessed == log_preprocessed_height
            ));
        }
    }

    #[test]
    fn trace_order_canonical_ordering() {
        // Instance order: heights [8, 2, 8, 4]. Sort by (log_h, idx) →
        // [1 (log=1), 3 (log=2), 0 (log=3), 2 (log=3)].
        let order = TraceOrder::from_trace_heights::<TF, TF, _>(&airs(4), &[8, 2, 8, 4]).unwrap();
        assert_eq!(order.instance_indices(), &[1, 3, 0, 2]);
        assert_eq!(order.log_heights(), &[3, 1, 3, 2]);
        assert!(order.positions().all(|pos| pos.preprocessed.is_none()));
        assert_eq!(order.max_log_height(), 3);
    }

    #[test]
    fn private_traversal_preserves_original_setup_slots() {
        let mut airs = airs(4);
        for (instance, log_height) in [(0, 3), (3, 2)] {
            airs[instance] = OrderTestAir {
                preprocessed_width: 1,
                log_preprocessed_height: Some(log_height),
            };
        }
        let order = TraceOrder::from_trace_heights::<TF, TF, _>(&airs, &[8, 2, 8, 4]).unwrap();
        // Original-height order is [1, 3, 0, 2], so setup slots 0 and 1 belong to AIRs 3 and 0.
        let positions: Vec<_> = order
            .positions_in(&[0, 2, 3, 1])
            .map(|pos| (pos.commitment, pos.instance, pos.preprocessed))
            .collect();
        assert_eq!(positions, [(0, 0, Some(1)), (1, 2, None), (2, 3, Some(0)), (3, 1, None)]);
    }

    #[test]
    fn trace_order_reorder_in_place_matches_traversal() {
        // Mix of singletons and longer cycles in the permutation, plus
        // ties broken by instance index.
        let cases: &[&[usize]] = &[
            &[8, 2, 8, 4],
            &[2, 4, 8, 16],    // already sorted (identity permutation)
            &[16, 8, 4, 2],    // reverse-sorted
            &[4, 4, 4, 4],     // all equal (identity by tiebreak)
            &[8, 2, 4, 16, 4], // mixed
        ];
        for &heights in cases {
            let order =
                TraceOrder::from_trace_heights::<TF, TF, _>(&airs(heights.len()), heights).unwrap();
            let instance_data: Vec<usize> = (0..heights.len()).collect();
            let expected: Vec<_> =
                order.positions().map(|pos| instance_data[pos.instance]).collect();
            let mut data = instance_data;
            reorder_to_commitment(&mut data, order.instance_indices());
            assert_eq!(data, expected, "in-place mismatch for heights {heights:?}");
        }
    }

    #[test]
    fn trace_order_accepts_max_instances() {
        // The boundary n == 256 (= u8::MAX + 1) is the largest accepted count;
        // index construction must not wrap `256 as u8` to an empty range.
        let n = 256;
        let air = OrderTestAir {
            preprocessed_width: 1,
            log_preprocessed_height: Some(1),
        };
        let order = TraceOrder::from_log_heights::<TF, TF, _>(&vec![air; n], vec![1; n]).unwrap();
        assert_eq!(order.positions().len(), n);
        for (i, pos) in order.positions().enumerate() {
            assert_eq!((pos.commitment, pos.instance, pos.preprocessed), (i, i, Some(i)));
        }
    }
}
