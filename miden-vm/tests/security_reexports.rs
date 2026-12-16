use miden_vm::{
    Decoding, FixedBits, ListDecodingReport, ProofSecurityParameters, ProvenSecurityReport, Round,
    RoundBounds, SecurityReport,
};

#[test]
fn security_types_are_available_through_the_vm_crate() {
    fn check(params: &ProofSecurityParameters) {
        let conjectured: SecurityReport = params.conjectured_security_report();
        let _: (Round, FixedBits) = conjectured.binding_term();
        let proven: ProvenSecurityReport = params.proven_security_report();
        let _: RoundBounds<f64> = proven.unique;
        let _: Option<ListDecodingReport> = proven.list;
        let _: (Decoding, Round, f64) = proven.binding();
    }
    let _: fn(&ProofSecurityParameters) = check;
}

#[test]
fn proven_security_estimator_root_is_available_through_the_vm_crate() {
    assert_eq!(
        miden_vm::proven_security_estimator_root(),
        miden_core_lib::CoreLibrary::default().proven_security_estimator_root(),
    );
}
