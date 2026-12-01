// Copyright (c) 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

//! Ephemerally signed P-256 X.509 v3 certificates for certificate path tests.

use crate::common::device_io::{FakeSpdmDeviceIoReceve, SharedBuffer};
use crate::common::transport::PciDoeTransportEncap;
use crate::common::util::create_info;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use spdmlib::crypto;
use spdmlib::protocol::*;
use spdmlib::requester::RequesterContext;
use spdmlib::responder::ResponderContext;
use spin::Mutex;
use std::sync::{Arc, Once};

// ── Minimal DER builder for ephemerally signed P-256 X.509 v3 test chains ──

pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

pub fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

pub fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

pub fn der_oid(raw_body: &[u8]) -> Vec<u8> {
    der_tlv(0x06, raw_body)
}

pub fn der_int_u8(v: u8) -> Vec<u8> {
    der_tlv(0x02, &[v])
}

pub fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

pub fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

pub fn der_name_cn(cn: &str) -> Vec<u8> {
    // 2.5.4.3 = id-at-commonName
    let cn_oid = der_oid(&[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0c, cn.as_bytes());
    let atv = der_seq(&[&cn_oid, &cn_val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

pub fn der_ecdsa_sha256_alg() -> Vec<u8> {
    // 1.2.840.10045.4.3.2
    let oid = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    der_seq(&[&oid])
}

pub fn der_p256_spki(pub_bytes: &[u8]) -> Vec<u8> {
    // id-ecPublicKey (1.2.840.10045.2.1), secp256r1 (1.2.840.10045.3.1.7)
    let ec_oid = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    let p256_oid = der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let alg = der_seq(&[&ec_oid, &p256_oid]);
    let pk = der_bit_string(0, pub_bytes);
    der_seq(&[&alg, &pk])
}

pub fn der_ext(oid_body: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_body);
    let oct = der_octet_string(value);
    if critical {
        let crit = der_bool(true);
        der_seq(&[&oid, &crit, &oct])
    } else {
        der_seq(&[&oid, &oct])
    }
}

// Extension OID bodies
pub const OID_BC: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
pub const OID_KU: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
pub const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
pub const OID_NC: &[u8] = &[0x55, 0x1d, 0x1e]; // 2.5.29.30
pub const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37

// SPDM EKU OID bodies
pub const OID_SPDM_RSP_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x1c, 0x82, 0x12, 0x03];
pub const OID_SPDM_REQ_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x1c, 0x82, 0x12, 0x04];

pub fn ext_bc(critical: bool, ca: bool, path_len: Option<u8>) -> Vec<u8> {
    let mut body = Vec::new();
    if ca {
        body.extend_from_slice(&der_bool(true));
    }
    if let Some(pl) = path_len {
        body.extend_from_slice(&der_int_u8(pl));
    }
    let val = der_tlv(0x30, &body);
    der_ext(OID_BC, critical, &val)
}

pub fn ext_ku(critical: bool, bits: u8) -> Vec<u8> {
    let unused = bits.trailing_zeros().min(7) as u8;
    let val = der_bit_string(unused, &[bits]);
    der_ext(OID_KU, critical, &val)
}

pub fn ext_eku(critical: bool, oid_bodies: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for oid in oid_bodies {
        body.extend_from_slice(&der_oid(oid));
    }
    let val = der_tlv(0x30, &body);
    der_ext(OID_EKU, critical, &val)
}

pub fn ext_san_uri(uri: &str) -> Vec<u8> {
    // [6] IMPLICIT IA5String (uniformResourceIdentifier)
    let gn = der_tlv(0x86, uri.as_bytes());
    let val = der_seq(&[&gn]);
    der_ext(OID_SAN, false, &val)
}

pub fn ext_san_dns(dns: &str) -> Vec<u8> {
    // [2] IMPLICIT IA5String (dNSName)
    let gn = der_tlv(0x82, dns.as_bytes());
    let val = der_seq(&[&gn]);
    der_ext(OID_SAN, false, &val)
}

pub fn ext_name_constraints(permitted_gn: Option<&[u8]>, excluded_gn: Option<&[u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(gn) = permitted_gn {
        let subtree = der_seq(&[gn]);
        body.extend_from_slice(&der_tlv(0xa0, &subtree));
    }
    if let Some(gn) = excluded_gn {
        let subtree = der_seq(&[gn]);
        body.extend_from_slice(&der_tlv(0xa1, &subtree));
    }
    let val = der_tlv(0x30, &body);
    der_ext(OID_NC, true, &val)
}

pub fn gen_p256_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

pub fn sign_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_key: &EcdsaKeyPair,
    issuer_key: &EcdsaKeyPair,
    extensions: &[Vec<u8>],
) -> Vec<u8> {
    let version = der_tlv(0xa0, &der_int_u8(2)); // v3
    let serial_der = der_int_u8(serial);
    let sig_alg = der_ecdsa_sha256_alg();
    let issuer = der_name_cn(issuer_cn);
    let not_before = der_tlv(0x17, b"260101000000Z");
    let not_after = der_tlv(0x17, b"360101000000Z");
    let validity = der_seq(&[&not_before, &not_after]);
    let subject = der_name_cn(subject_cn);
    let spki = der_p256_spki(subject_key.public_key().as_ref());

    let mut tbs_fields: Vec<Vec<u8>> = vec![
        version, serial_der, sig_alg, issuer, validity, subject, spki,
    ];
    if !extensions.is_empty() {
        let mut ext_body = Vec::new();
        for ext in extensions {
            ext_body.extend_from_slice(ext);
        }
        let exts_seq = der_tlv(0x30, &ext_body);
        tbs_fields.push(der_tlv(0xa3, &exts_seq));
    }
    let refs: Vec<&[u8]> = tbs_fields.iter().map(|v| v.as_slice()).collect();
    let tbs = der_seq(&refs);

    let rng = SystemRandom::new();
    let sig = issuer_key.sign(&rng, &tbs).unwrap();
    let sig_bits = der_bit_string(0, sig.as_ref());
    let outer_sig_alg = der_ecdsa_sha256_alg();
    der_seq(&[&tbs, &outer_sig_alg, &sig_bits])
}

// KeyUsage bit masks (MSB-first in X.509 BIT STRING)
pub const KU_DIGITAL_SIGNATURE: u8 = 0x80; // bit 0
pub const KU_KEY_ENCIPHERMENT: u8 = 0x20; // bit 2
pub const KU_KEY_CERT_SIGN: u8 = 0x04; // bit 5

fn init_crypto() {
    static CRYPTO_INIT: Once = Once::new();
    CRYPTO_INIT.call_once(|| {
        let ca = include_bytes!("../../../../test_key/ecp256/ca.cert.der");
        assert!(crypto::hash::hash_all(SpdmBaseHashAlgo::TPM_ALG_SHA_256, ca).is_some());
        assert!(crypto::cert_operation::verify_cert_chain(
            ca,
            SpdmBaseAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256,
            SpdmPqcAsymAlgo::empty(),
            SpdmBaseHashAlgo::TPM_ALG_SHA_256,
        )
        .is_ok());
    });
}

/// A Requester and a Responder with `root_der` provisioned as the peer trust anchor.
pub fn contexts_with_root(root_der: &[u8]) -> (RequesterContext, ResponderContext) {
    init_crypto();
    let (req_config, mut req_provision) = create_info();
    let (rsp_config, mut rsp_provision) = create_info();
    req_provision.peer_root_cert_data.fill(None);
    rsp_provision.peer_root_cert_data.fill(None);
    let mut root_data = SpdmCertChainData {
        data_size: root_der.len() as u32,
        ..Default::default()
    };
    root_data.data[..root_der.len()].copy_from_slice(root_der);
    req_provision.peer_root_cert_data[0] = Some(root_data.clone());
    rsp_provision.peer_root_cert_data[0] = Some(root_data);

    let io = Arc::new(Mutex::new(FakeSpdmDeviceIoReceve::new(Arc::new(
        SharedBuffer::new(),
    ))));
    let transport = Arc::new(Mutex::new(PciDoeTransportEncap {}));
    let mut requester =
        RequesterContext::new(io.clone(), transport.clone(), req_config, req_provision);
    let mut responder = ResponderContext::new(io, transport, rsp_config, rsp_provision);
    for common in [&mut requester.common, &mut responder.common] {
        common.negotiate_info.spdm_version_sel = SpdmVersion::SpdmVersion13;
        common.negotiate_info.base_hash_sel = SpdmBaseHashAlgo::TPM_ALG_SHA_256;
        common.negotiate_info.base_asym_sel = SpdmBaseAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256;
        common.negotiate_info.req_asym_sel = SpdmReqAsymAlgo::TPM_ALG_ECDSA_ECC_NIST_P256;
    }
    (requester, responder)
}

/// A CertificateChain buffer with `certs[0]` as the root.
pub fn chain_buffer(certs: &[&[u8]]) -> SpdmCertChainBuffer {
    init_crypto();
    let root_hash = crypto::hash::hash_all(SpdmBaseHashAlgo::TPM_ALG_SHA_256, certs[0]).unwrap();
    let hash_len = root_hash.data_size as usize;
    let body: Vec<u8> = certs.iter().copied().flatten().copied().collect();
    let total_len = 4 + hash_len + body.len();
    let mut buf = SpdmCertChainBuffer {
        data_size: total_len as u32,
        ..Default::default()
    };
    buf.data[..4].copy_from_slice(&(total_len as u32).to_le_bytes());
    buf.data[4..4 + hash_len].copy_from_slice(root_hash.as_ref());
    buf.data[4 + hash_len..total_len].copy_from_slice(&body);
    buf
}

/// Verify the chain `certs` as a Responder chain (Requester side) and as a
/// Requester chain (Responder side).
pub fn verify_both(
    root: &[u8],
    certs: &[&[u8]],
) -> (
    Result<(), spdmlib::error::SpdmStatus>,
    Result<(), spdmlib::error::SpdmStatus>,
) {
    let (mut req, mut rsp) = contexts_with_root(root);
    let buf = chain_buffer(certs);
    req.common.peer_info.peer_cert_chain_temp = Some(buf.clone());
    rsp.common.peer_info.peer_cert_chain_temp = Some(buf);
    (
        req.verify_spdm_certificate_chain(),
        rsp.verify_spdm_certificate_chain(),
    )
}
