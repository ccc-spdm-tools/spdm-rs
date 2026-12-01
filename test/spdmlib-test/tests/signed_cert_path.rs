// Copyright (c) 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

//! Certificate path rules checked on ephemerally signed chains, through both
//! GET_CERTIFICATE and the encapsulated GET_CERTIFICATE.

#![cfg(all(feature = "mut-auth", feature = "hashed-transcript-data"))]

use spdmlib::error::SPDM_STATUS_INVALID_CERT;
use spdmlib_test::common::signed_cert::*;

// ── C07: Validly linked signed intermediate missing keyCertSign ──

#[test]
fn signed_intermediate_missing_key_cert_sign_rejected_in_both_directions() {
    let root_key = gen_p256_key();
    let inter_key = gen_p256_key();
    let leaf_key = gen_p256_key();

    let root = sign_cert(
        1,
        "Test Root CA",
        "Test Root CA",
        &root_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    let leaf = sign_cert(
        3,
        "Test Inter CA",
        "Test Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
        ],
    );

    // Control: intermediate asserts keyCertSign -> accepted in both directions.
    let good_inter = sign_cert(
        2,
        "Test Root CA",
        "Test Inter CA",
        &inter_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    assert_eq!(
        verify_both(&root, &[&root, &good_inter, &leaf]),
        (Ok(()), Ok(()))
    );

    // Negative: validly linked intermediate omits keyCertSign (both critical & non-critical BC).
    for bc_critical in [true, false] {
        let bad_inter = sign_cert(
            2,
            "Test Root CA",
            "Test Inter CA",
            &inter_key,
            &root_key,
            &[
                ext_bc(bc_critical, true, None),
                ext_ku(true, KU_DIGITAL_SIGNATURE),
            ],
        );
        assert_eq!(
            verify_both(&root, &[&root, &bad_inter, &leaf]),
            (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT))
        );
    }
}

// ── C09: Signed URI and DNS Name Constraints through both acceptance flows ──

#[test]
fn signed_uri_and_dns_name_constraints_enforced_in_both_directions() {
    let root_key = gen_p256_key();
    let inter_key = gen_p256_key();
    let leaf_key = gen_p256_key();

    // Permitted URI constraint: .example.com
    let uri_base = der_tlv(0x86, b".example.com");
    let root_uri = sign_cert(
        1,
        "URI NC Root",
        "URI NC Root",
        &root_key,
        &root_key,
        &[
            ext_bc(true, true, None),
            ext_ku(true, KU_KEY_CERT_SIGN),
            ext_name_constraints(Some(&uri_base), None),
        ],
    );
    let inter_uri = sign_cert(
        2,
        "URI NC Root",
        "URI NC Inter",
        &inter_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    let good_uri_leaf = sign_cert(
        3,
        "URI NC Inter",
        "URI Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
            ext_san_uri("https://device.example.com/spdm"),
        ],
    );
    let bad_uri_leaf = sign_cert(
        4,
        "URI NC Inter",
        "URI Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
            ext_san_uri("https://attacker.invalid/spdm"),
        ],
    );

    assert_eq!(
        verify_both(&root_uri, &[&root_uri, &inter_uri, &good_uri_leaf]),
        (Ok(()), Ok(()))
    );
    assert_eq!(
        verify_both(&root_uri, &[&root_uri, &inter_uri, &bad_uri_leaf]),
        (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT))
    );

    // Corrupting the signature on the accepting URI-NC leaf must still fail.
    let mut corrupt_leaf = good_uri_leaf;
    *corrupt_leaf.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_both(&root_uri, &[&root_uri, &inter_uri, &corrupt_leaf]),
        (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT))
    );

    // Excluded URI constraint: .forbidden.example + Permitted DNS: example.com
    let excl_uri = der_tlv(0x86, b".forbidden.example");
    let perm_dns = der_tlv(0x82, b"example.com");
    let root_excl = sign_cert(
        5,
        "Mixed NC Root",
        "Mixed NC Root",
        &root_key,
        &root_key,
        &[
            ext_bc(true, true, None),
            ext_ku(true, KU_KEY_CERT_SIGN),
            ext_name_constraints(Some(&perm_dns), Some(&excl_uri)),
        ],
    );
    let inter_excl = sign_cert(
        6,
        "Mixed NC Root",
        "Mixed NC Inter",
        &inter_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    let good_dns_leaf = sign_cert(
        7,
        "Mixed NC Inter",
        "DNS Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
            ext_san_dns("node.example.com"),
        ],
    );
    let excluded_uri_leaf = sign_cert(
        8,
        "Mixed NC Inter",
        "Excluded URI Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
            ext_san_uri("https://svc.forbidden.example/x"),
        ],
    );
    assert_eq!(
        verify_both(&root_excl, &[&root_excl, &inter_excl, &good_dns_leaf]),
        (Ok(()), Ok(()))
    );
    assert_eq!(
        verify_both(&root_excl, &[&root_excl, &inter_excl, &excluded_uri_leaf]),
        (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT))
    );
}

// ── Leaf KeyUsage without digitalSignature ──

#[test]
fn signed_leaf_without_digital_signature_rejected_in_both_directions() {
    let root_key = gen_p256_key();
    let inter_key = gen_p256_key();
    let leaf_key = gen_p256_key();

    let root = sign_cert(
        1,
        "KU Root",
        "KU Root",
        &root_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    let inter = sign_cert(
        2,
        "KU Root",
        "KU Inter",
        &inter_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    let leaf_no_ds = sign_cert(
        3,
        "KU Inter",
        "Leaf NoDS",
        &leaf_key,
        &inter_key,
        &[ext_bc(true, false, None), ext_ku(true, KU_KEY_ENCIPHERMENT)],
    );
    assert_eq!(
        verify_both(&root, &[&root, &inter, &leaf_no_ds]),
        (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT))
    );
}

// ── S01 / C02: Signed absent-EKU leaf, issuer-placed EKU, and chain ordering ──

#[test]
fn signed_eku_placement_and_chain_ordering_vectors() {
    let root_key = gen_p256_key();
    let inter_key = gen_p256_key();
    let leaf_key = gen_p256_key();

    let root = sign_cert(
        1,
        "EKU Root",
        "EKU Root",
        &root_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );
    let inter = sign_cert(
        2,
        "EKU Root",
        "EKU Inter",
        &inter_key,
        &root_key,
        &[ext_bc(true, true, None), ext_ku(true, KU_KEY_CERT_SIGN)],
    );

    // 1. Signed leaf with NO EKU extension -> accepted for both roles.
    let no_eku_leaf = sign_cert(
        3,
        "EKU Inter",
        "No EKU Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
        ],
    );
    assert_eq!(
        verify_both(&root, &[&root, &inter, &no_eku_leaf]),
        (Ok(()), Ok(()))
    );

    // 2. Signed leaf with Responder-only vs Requester-only EKU.
    let rsp_only_leaf = sign_cert(
        4,
        "EKU Inter",
        "Rsp EKU Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
            ext_eku(false, &[OID_SPDM_RSP_AUTH]),
        ],
    );
    assert_eq!(
        verify_both(&root, &[&root, &inter, &rsp_only_leaf]),
        (Ok(()), Err(SPDM_STATUS_INVALID_CERT))
    );

    let req_only_leaf = sign_cert(
        5,
        "EKU Inter",
        "Req EKU Leaf",
        &leaf_key,
        &inter_key,
        &[
            ext_bc(true, false, None),
            ext_ku(true, KU_DIGITAL_SIGNATURE),
            ext_eku(false, &[OID_SPDM_REQ_AUTH]),
        ],
    );
    assert_eq!(
        verify_both(&root, &[&root, &inter, &req_only_leaf]),
        (Err(SPDM_STATUS_INVALID_CERT), Ok(()))
    );

    // 3. Issuer-placed EKU does not block a leaf with valid EKU.
    let inter_with_eku = sign_cert(
        6,
        "EKU Root",
        "EKU Inter",
        &inter_key,
        &root_key,
        &[
            ext_bc(true, true, None),
            ext_ku(true, KU_KEY_CERT_SIGN),
            ext_eku(false, &[OID_SPDM_REQ_AUTH]),
        ],
    );
    assert_eq!(
        verify_both(&root, &[&root, &inter_with_eku, &rsp_only_leaf]),
        (Ok(()), Err(SPDM_STATUS_INVALID_CERT))
    );

    // 4. Reordered chain [root, leaf, inter] and missing intermediate [root, leaf] rejected (C02).
    assert_eq!(
        verify_both(&root, &[&root, &no_eku_leaf, &inter]),
        (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT))
    );
    assert_eq!(
        verify_both(&root, &[&root, &no_eku_leaf]),
        (Err(SPDM_STATUS_INVALID_CERT), Err(SPDM_STATUS_INVALID_CERT))
    );
}
