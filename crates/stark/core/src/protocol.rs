use p3_field::{ExtensionField, TwoAdicField};

use crate::{
    air::{MultiAir, Statement},
    blinding::BlindingParams,
    domain::{Coset, LiftedDomain},
    order::TraceOrder,
    transcript::{Channel, TranscriptChallenger},
};

/// Bind the opening layout, trusted public setup, statement inputs and original
/// trace heights in the same order for proving, verification and transcript replay.
pub(crate) fn observe_instance<F, EF, MA, C>(
    challenger: &mut impl TranscriptChallenger<F, C>,
    statement: &Statement<F, EF, MA>,
    order: &TraceOrder,
    setup_root: Option<C>,
    blinding: Option<BlindingParams>,
) where
    F: TwoAdicField,
    EF: ExtensionField<F>,
    MA: MultiAir<F, EF>,
{
    if let Some(params) = blinding {
        params.observe::<F, _>(challenger);
        // The mask is matrix 1 of the final [quotient chunks, R] commitment.
        // Keep its physical coordinates in the Fiat–Shamir transcript.
        challenger.observe(F::from_u32(u32::from_be_bytes(*b"DEEP")));
        challenger.observe(F::from_usize(2 + usize::from(setup_root.is_some())));
        challenger.observe(F::ONE);
    }
    if let Some(root) = setup_root {
        challenger.observe(root);
    }
    statement.observe(challenger, order.log_heights());
    order.observe_shape::<F, _>(challenger);
}

/// Sample outside the PCS domain, then advance one row on the global AIR trace.
pub(crate) fn opening_points<F: TwoAdicField, EF: ExtensionField<F>>(
    pcs_max: &LiftedDomain<F>,
    air_max: &LiftedDomain<F>,
    channel: &mut impl Channel<F = F>,
) -> [EF; 2] {
    let z: EF = pcs_max.sample_ood_point(channel);
    [z, z * air_max.trace_subgroup().generator()]
}
