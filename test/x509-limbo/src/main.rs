// Copyright (c) 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

//! Runs every x509-limbo testcase through the spdm-rs certificate-chain
//! acceptance of one crypto backend and compares the outcomes with a committed
//! baseline of known divergences.
//!
//! Each testcase is treated as a peer that may send any ordered chain built
//! from its certificates: the harness searches leaf-to-root paths that end at a
//! trusted self-signed root (the provisioned trust anchor), validates each path
//! as spdmlib does, and then applies spdmlib's leaf checks for a Responder leaf.
//! Time decisions are disabled. CRLs, TLS peer names and the upstream
//! validation time are not evaluated: accepted testcases that need them are
//! only counted, every other divergence is listed by id.

use serde::{Deserialize, Serialize};
use spdm_x509::x509::validator::ValidationOptions;
use spdm_x509::{Certificate, CertificateChain, SpdmValidator};
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

#[cfg(any(
    all(feature = "ring", feature = "aws-lc"),
    all(feature = "ring", feature = "mbedtls"),
    all(feature = "aws-lc", feature = "mbedtls"),
    not(any(feature = "ring", feature = "aws-lc", feature = "mbedtls"))
))]
compile_error!("enable exactly one of the `ring`, `aws-lc` and `mbedtls` features");

#[cfg(feature = "ring")]
mod backend {
    pub const NAME: &str = "ring";
    pub use spdmlib::crypto::RingBackend as Backend;
}

#[cfg(feature = "aws-lc")]
mod backend {
    pub const NAME: &str = "aws-lc";
    pub use spdmlib_crypto_aws_lc::cert_operation_impl::AwsLcBackend as Backend;
}

#[cfg(feature = "mbedtls")]
mod backend {
    pub const NAME: &str = "mbedtls";
    pub use spdmlib_crypto_mbedtls::cert_operation_impl::MbedtlsBackend as Backend;
}

/// Bounds the path search so pathological testcases cannot stall the run.
const MAX_STEPS: usize = 4096;

#[derive(Deserialize)]
struct Limbo {
    version: u32,
    testcases: Vec<Testcase>,
}

#[derive(Deserialize)]
struct Testcase {
    id: String,
    trusted_certs: Vec<String>,
    untrusted_intermediates: Vec<String>,
    peer_certificate: String,
    expected_result: Outcome,
    expected_peer_name: Option<PeerName>,
    validation_time: Option<String>,
    max_chain_depth: Option<usize>,
    #[serde(default)]
    extended_key_usage: Vec<String>,
    #[serde(default)]
    crls: Vec<String>,
}

#[derive(Deserialize)]
struct PeerName {
    kind: String,
    value: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Outcome {
    Success,
    Failure,
}

#[derive(Deserialize, Serialize)]
struct Baseline {
    revision: String,
    backend: String,
    /// Whether `ValidationOptions::strict_rfc5280` was set.
    strict_rfc5280: bool,
    testcases: usize,
    /// Counts of wrongly accepted testcases that need an unmodelled input.
    unmodelled: BTreeMap<String, usize>,
    /// Other testcases upstream expects to FAIL that spdm-rs accepts.
    wrongly_accepted: BTreeSet<String>,
    /// Upstream expects SUCCESS; maps each id to the spdm-rs error.
    wrongly_rejected: BTreeMap<String, String>,
}

struct Entry {
    der: Vec<u8>,
    cert: Certificate,
    trusted: bool,
}

struct Args {
    limbo: String,
    revision: String,
    baseline: String,
    strict: bool,
    update: bool,
}

fn parse_args() -> Result<Args, String> {
    let usage =
        "usage: x509-limbo <limbo.json> --revision <sha> --baseline <file> [--strict] [--update]";
    let mut args = std::env::args().skip(1);
    let (mut limbo, mut revision, mut baseline) = (None, None, None);
    let (mut strict, mut update) = (false, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--revision" => revision = args.next(),
            "--baseline" => baseline = args.next(),
            "--strict" => strict = true,
            "--update" => update = true,
            _ if limbo.is_none() && !arg.starts_with('-') => limbo = Some(arg),
            _ => return Err(usage.into()),
        }
    }
    match (limbo, revision, baseline) {
        (Some(limbo), Some(revision), Some(baseline)) => Ok(Args {
            limbo,
            revision,
            baseline,
            strict,
            update,
        }),
        _ => Err(usage.into()),
    }
}

fn decode(pem: &str) -> Result<(Vec<u8>, Certificate), String> {
    let (label, der) = pem_rfc7468::decode_vec(pem.as_bytes()).map_err(|e| format!("PEM: {e}"))?;
    if label != "CERTIFICATE" {
        return Err(format!("unexpected PEM label {label}"));
    }
    let cert = Certificate::from_der(&der).map_err(|e| format!("{e:?}"))?;
    Ok((der, cert))
}

fn is_self_issued(cert: &Certificate) -> bool {
    cert.tbs_certificate.subject == cert.tbs_certificate.issuer
}

fn leaf_has_name(leaf: &Certificate, peer: &PeerName) -> bool {
    use der::Decode;
    use spdm_x509::certificate::name::{GeneralName, SubjectAltName};
    use spdm_x509::x509::extensions::SUBJECT_ALT_NAME;

    let Some(san) = leaf
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.find(&SUBJECT_ALT_NAME))
        .and_then(|ext| SubjectAltName::from_der(ext.value()).ok())
    else {
        return false;
    };
    let ip = peer
        .value
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        });
    san.names
        .iter()
        .any(|name| match (peer.kind.as_str(), name) {
            ("DNS", GeneralName::DnsName(dns)) => {
                dns.eq_ignore_ascii_case(&peer.value)
                    || dns.strip_prefix("*.").is_some_and(|suffix| {
                        peer.value
                            .split_once('.')
                            .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix))
                    })
            }
            ("IP", GeneralName::IpAddress(bytes)) => ip.as_deref() == Some(bytes.as_slice()),
            ("RFC822", GeneralName::Rfc822Name(email)) => email == &peer.value,
            _ => false,
        })
}

/// Parse an RFC 3339 UTC validation time, ignoring fractional seconds.
fn parse_time(value: &str) -> Option<spdm_x509::time::Time> {
    let utc = value
        .strip_suffix("+00:00")
        .or_else(|| value.strip_suffix('Z'))?;
    let utc = utc.split('.').next()?;
    let field = |range: core::ops::Range<usize>| utc.get(range)?.parse::<u16>().ok();
    let date_time = der::DateTime::new(
        field(0..4)?,
        field(5..7)? as u8,
        field(8..10)? as u8,
        field(11..13)? as u8,
        field(14..16)? as u8,
        field(17..19)? as u8,
    )
    .ok()?;
    Some(spdm_x509::time::Time::new_generalized(
        der::asn1::GeneralizedTime::from_date_time(date_time),
    ))
}

/// Why an accepted testcase that upstream rejects needs an input that this
/// harness does not evaluate.
fn unmodelled_input(testcase: &Testcase, path: &[Certificate]) -> Option<&'static str> {
    if !testcase.crls.is_empty() {
        return Some("CRLs");
    }
    // spdm-rs bounds the total number of certificates instead.
    if testcase.max_chain_depth.is_some() {
        return Some("logical intermediate depth limit");
    }
    if let Some(time) = testcase.validation_time.as_deref().and_then(parse_time) {
        if path
            .iter()
            .any(|cert| !cert.tbs_certificate.validity.is_valid_at(&time))
        {
            return Some("certificate validity at the validation time");
        }
    }
    let leaf = decode(&testcase.peer_certificate).ok()?.1;
    if !testcase.extended_key_usage.is_empty() && !leaf_allows_eku(&leaf, testcase) {
        return Some("TLS extended key usage");
    }
    match &testcase.expected_peer_name {
        Some(peer) if !leaf_has_name(&leaf, peer) => {
            Some("TLS peer name not in the leaf subjectAltName")
        }
        _ => None,
    }
}

/// Whether a leaf EKU, when present, allows one of the upstream purposes.
fn leaf_allows_eku(leaf: &Certificate, testcase: &Testcase) -> bool {
    use spdm_x509::x509::extensions::{ExtendedKeyUsage, EXTENDED_KEY_USAGE};

    let Some(ext) = leaf
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.find(&EXTENDED_KEY_USAGE))
    else {
        return true;
    };
    let Ok(eku) = ExtendedKeyUsage::from_extension(ext) else {
        return false;
    };
    testcase.extended_key_usage.iter().any(|purpose| {
        let oid = match purpose.as_str() {
            "serverAuth" => "1.3.6.1.5.5.7.3.1",
            "clientAuth" => "1.3.6.1.5.5.7.3.2",
            "anyExtendedKeyUsage" => "2.5.29.37.0",
            _ => return false,
        };
        der::asn1::ObjectIdentifier::new(oid).is_ok_and(|oid| eku.has_purpose(&oid))
    })
}

/// Validate one leaf-to-root path as spdmlib accepts a peer chain.
fn accept(entries: &[Entry], path: &[usize], options: &ValidationOptions) -> Result<(), String> {
    let chain = CertificateChain::new(path.iter().map(|&i| entries[i].cert.clone()).collect());
    SpdmValidator::with_backend(backend::Backend)
        .validate_chain(&chain, options)
        .map_err(|e| format!("{e:?}"))?;
    spdmlib::crypto::check_leaf_certificate(&entries[path[0]].der, false, false)
        .map_err(|_| "check_leaf_certificate rejected the leaf".to_string())
}

struct Search<'a> {
    entries: &'a [Entry],
    options: ValidationOptions,
    steps: usize,
    first_error: Option<String>,
    accepted: Vec<usize>,
}

impl Search<'_> {
    fn note(&mut self, error: String) {
        self.first_error.get_or_insert(error);
    }

    fn extend(&mut self, path: &mut Vec<usize>) -> bool {
        self.steps += 1;
        let node = &self.entries[*path.last().unwrap()];
        if node.trusted {
            if is_self_issued(&node.cert) {
                return match accept(self.entries, path, &self.options) {
                    Ok(()) => {
                        self.accepted = path.clone();
                        true
                    }
                    Err(error) => {
                        self.note(error);
                        false
                    }
                };
            }
            // spdmlib only accepts a self-signed root as a provisioned anchor.
            self.note("trust anchor is not a self-signed root".into());
        }
        if path.len() >= self.options.max_chain_depth {
            self.note("no trusted root within the maximum chain depth".into());
            return false;
        }
        for next in 0..self.entries.len() {
            if self.steps >= MAX_STEPS {
                self.note("path search limit reached".into());
                return false;
            }
            if path.contains(&next)
                || self.entries[next].cert.tbs_certificate.subject
                    != node.cert.tbs_certificate.issuer
            {
                continue;
            }
            path.push(next);
            if self.extend(path) {
                return true;
            }
            path.pop();
        }
        false
    }
}

fn run(testcase: &Testcase, strict: bool) -> Result<Vec<Certificate>, String> {
    let (der, cert) =
        decode(&testcase.peer_certificate).map_err(|e| format!("peer certificate: {e}"))?;
    let mut entries = vec![Entry {
        der,
        cert,
        trusted: false,
    }];
    let pool = testcase
        .untrusted_intermediates
        .iter()
        .map(|pem| (pem, false))
        .chain(testcase.trusted_certs.iter().map(|pem| (pem, true)));
    // A certificate that does not decode cannot be part of a chain we accept.
    for (der, cert, trusted) in
        pool.filter_map(|(pem, trusted)| decode(pem).ok().map(|(der, cert)| (der, cert, trusted)))
    {
        match entries.iter_mut().find(|entry| entry.der == der) {
            Some(entry) => entry.trusted |= trusted,
            None => entries.push(Entry { der, cert, trusted }),
        }
    }

    let mut search = Search {
        entries: &entries,
        options: ValidationOptions {
            check_time: false,
            strict_rfc5280: strict,
            ..ValidationOptions::default().with_partial_chain()
        },
        steps: 0,
        first_error: None,
        accepted: Vec::new(),
    };
    if search.extend(&mut vec![0]) {
        Ok(search
            .accepted
            .iter()
            .map(|&i| entries[i].cert.clone())
            .collect())
    } else {
        Err(search
            .first_error
            .unwrap_or_else(|| "no path to a trusted root".into()))
    }
}

fn namespace(id: &str) -> String {
    id.split("::").take(2).collect::<Vec<_>>().join("::")
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(usage) => {
            eprintln!("{usage}");
            return ExitCode::from(2);
        }
    };
    let limbo = match std::fs::read_to_string(&args.limbo)
        .map_err(|e| e.to_string())
        .and_then(|json| serde_json::from_str::<Limbo>(&json).map_err(|e| e.to_string()))
    {
        Ok(limbo) if limbo.version == 1 => limbo,
        Ok(_) => {
            eprintln!("error: unsupported limbo.json version");
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!("error: cannot read {}: {error}", args.limbo);
            return ExitCode::FAILURE;
        }
    };

    let mut current = Baseline {
        revision: args.revision.clone(),
        backend: backend::NAME.into(),
        strict_rfc5280: args.strict,
        testcases: limbo.testcases.len(),
        unmodelled: BTreeMap::new(),
        wrongly_accepted: BTreeSet::new(),
        wrongly_rejected: BTreeMap::new(),
    };
    let mut by_namespace: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for testcase in &limbo.testcases {
        let counts = by_namespace.entry(namespace(&testcase.id)).or_default();
        counts.0 += 1;
        match (run(testcase, args.strict), testcase.expected_result) {
            (Ok(path), Outcome::Failure) => match unmodelled_input(testcase, &path) {
                Some(input) => {
                    *current.unmodelled.entry(input.into()).or_default() += 1;
                    continue;
                }
                None => {
                    current.wrongly_accepted.insert(testcase.id.clone());
                }
            },
            (Err(error), Outcome::Success) => {
                current.wrongly_rejected.insert(testcase.id.clone(), error);
            }
            _ => continue,
        }
        counts.1 += 1;
    }

    let unmodelled: usize = current.unmodelled.values().sum();
    let diverging = current.wrongly_accepted.len() + current.wrongly_rejected.len();
    println!(
        "x509-limbo {} ({} backend{}): {} testcases, {} match upstream, {} accepted for an unmodelled input, {} wrongly accepted, {} wrongly rejected",
        args.revision,
        backend::NAME,
        if args.strict { ", strict RFC 5280" } else { "" },
        current.testcases,
        current.testcases - unmodelled - diverging,
        unmodelled,
        current.wrongly_accepted.len(),
        current.wrongly_rejected.len()
    );
    for (input, count) in &current.unmodelled {
        println!("  unmodelled input, {input}: {count}");
    }
    for (name, (total, diverging)) in by_namespace.iter().filter(|(_, c)| c.1 != 0) {
        println!("  {name}: {diverging} of {total} diverge");
    }

    if args.update {
        let json = serde_json::to_string_pretty(&current).expect("serializable baseline") + "\n";
        if let Err(error) = std::fs::write(&args.baseline, json) {
            eprintln!("error: cannot write {}: {error}", args.baseline);
            return ExitCode::FAILURE;
        }
        println!("updated {}", args.baseline);
        return ExitCode::SUCCESS;
    }

    let baseline: Baseline = match std::fs::read_to_string(&args.baseline)
        .map_err(|e| e.to_string())
        .and_then(|json| serde_json::from_str(&json).map_err(|e| e.to_string()))
    {
        Ok(baseline) => baseline,
        Err(error) => {
            eprintln!("error: cannot read {}: {error}", args.baseline);
            return ExitCode::FAILURE;
        }
    };
    if baseline.revision != current.revision
        || baseline.backend != current.backend
        || baseline.strict_rfc5280 != current.strict_rfc5280
    {
        eprintln!(
            "error: baseline is for {} ({}, strict {}), not {} ({}, strict {})",
            baseline.revision,
            baseline.backend,
            baseline.strict_rfc5280,
            current.revision,
            current.backend,
            current.strict_rfc5280
        );
        return ExitCode::FAILURE;
    }

    let mut mismatches = 0;
    if current.unmodelled != baseline.unmodelled {
        mismatches += 1;
        eprintln!(
            "unmodelled-input counts changed: {:?}, baseline {:?}",
            current.unmodelled, baseline.unmodelled
        );
    }
    for id in current
        .wrongly_accepted
        .difference(&baseline.wrongly_accepted)
    {
        mismatches += 1;
        eprintln!("newly accepted, upstream expects FAILURE: {id}");
    }
    for (id, error) in &current.wrongly_rejected {
        if !baseline.wrongly_rejected.contains_key(id) {
            mismatches += 1;
            eprintln!("newly rejected, upstream expects SUCCESS: {id}: {error}");
        }
    }
    let fixed = baseline
        .wrongly_accepted
        .difference(&current.wrongly_accepted)
        .chain(
            baseline
                .wrongly_rejected
                .keys()
                .filter(|id| !current.wrongly_rejected.contains_key(*id)),
        );
    for id in fixed {
        mismatches += 1;
        eprintln!("now matches upstream, remove from the baseline: {id}");
    }
    if mismatches != 0 {
        eprintln!(
            "error: {mismatches} outcome(s) differ from {}; rerun with --update after review",
            args.baseline
        );
        return ExitCode::FAILURE;
    }
    println!("all outcomes match {}", args.baseline);
    ExitCode::SUCCESS
}
