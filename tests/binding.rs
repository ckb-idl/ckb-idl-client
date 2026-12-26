mod common;

use ckb_idl_client::{IdlClient, IdlError};
use sha2::{Digest, Sha256};

fn minimal_idl() -> Vec<u8> {
    serde_json_canonicalizer::to_vec(&serde_json::json!({
        "idl_version": "0.1.0",
        "interfaces": [{
            "encoding": { "id": "ckb-idl-linear-0.1.0" },
            "fields": [],
            "id": "lock_witness",
            "kind": "witness_args.lock"
        }]
    }))
    .expect("minimal IDL is canonicalisable")
}

#[test]
fn verify_binding_reports_exact_local_evidence() {
    let idl = minimal_idl();
    let clean = b"clean executable bytes";
    let bound = common::trailer_one(&idl, None, clean);

    let report = IdlClient::verify_binding(&bound, &idl).expect("binding should verify");

    let digest: [u8; 32] = Sha256::digest(&idl).into();
    assert_eq!(report.idl_sha256, digest);
    assert_eq!(report.clean_executable_bytes, clean.len());
    assert_eq!(report.bound_code_data_bytes, bound.len());
    assert_eq!(report.trailer_version, 1);
    assert_eq!(report.trailer_flags, 0);
}

#[test]
fn verify_binding_rejects_each_trailer_framing_failure() {
    let idl = minimal_idl();
    let valid = common::trailer_one(&idl, None, b"clean");
    let trailer_offset = valid.len() - 46;

    let mut bad_magic = valid.clone();
    *bad_magic.last_mut().expect("valid trailer") ^= 1;
    assert!(matches!(
        IdlClient::verify_binding(&bad_magic, &idl),
        Err(IdlError::InvalidTrailer { .. })
    ));

    let mut bad_version = valid.clone();
    bad_version[trailer_offset] = 2;
    assert!(matches!(
        IdlClient::verify_binding(&bad_version, &idl),
        Err(IdlError::InvalidTrailer { .. })
    ));

    let mut bad_flags = valid.clone();
    bad_flags[trailer_offset + 1] = 1;
    assert!(matches!(
        IdlClient::verify_binding(&bad_flags, &idl),
        Err(IdlError::InvalidTrailer { .. })
    ));

    let mut bad_length = valid;
    let length_offset = bad_length.len() - 12;
    bad_length[length_offset..length_offset + 4].copy_from_slice(&0_u32.to_le_bytes());
    assert!(matches!(
        IdlClient::verify_binding(&bad_length, &idl),
        Err(IdlError::InvalidTrailer { .. })
    ));
}

#[test]
fn verify_binding_rejects_noncanonical_and_mismatched_idl_bytes() {
    let canonical = minimal_idl();
    let pretty = serde_json::to_vec_pretty(
        &serde_json::from_slice::<serde_json::Value>(&canonical).unwrap(),
    )
    .expect("pretty JSON serializes");
    let pretty_bound = common::trailer_one(&pretty, None, b"clean");
    assert!(matches!(
        IdlClient::verify_binding(&pretty_bound, &pretty),
        Err(IdlError::NonCanonicalDocument)
    ));

    let mismatched = br#"{"idl_version":"0.1.0","interfaces":[]}"#;
    let bound = common::trailer_one(&canonical, None, b"clean");
    assert!(matches!(
        IdlClient::verify_binding(&bound, mismatched),
        Err(IdlError::HashMismatch { .. })
    ));
}

#[test]
fn verify_binding_rejects_schema_invalid_idl_after_commitment_check() {
    let invalid = br#"{"idl_version":"0.1.0","interfaces":[]}"#;
    let bound = common::trailer_one(invalid, None, b"clean");

    assert!(matches!(
        IdlClient::verify_binding(&bound, invalid),
        Err(IdlError::MissingLockWitnessInterface)
    ));
}

#[test]
fn verify_binding_reports_insufficient_code_data() {
    let idl = minimal_idl();

    assert!(matches!(
        IdlClient::verify_binding(&[0_u8; 45], &idl),
        Err(IdlError::InsufficientData { actual: 45 })
    ));
}
