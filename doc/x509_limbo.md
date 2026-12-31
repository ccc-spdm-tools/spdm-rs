# x509-limbo conformance

spdm-rs certificate-chain acceptance is checked against
[C2SP/x509-limbo](https://github.com/C2SP/x509-limbo) at the revision pinned by
`spdmlib/src/crypto/spdm_x509/etc/x509_limbo_capabilities.json` in two ways:

- The [full-corpus harness](#full-corpus-harness) runs every upstream testcase
  through each production crypto backend and compares the outcomes with a
  committed baseline of known divergences.
- The [curated fixtures](#curated-fixtures) run a classified subset offline in
  `cargo test -p spdm_x509`, adding signature-corruption variants and rejection
  categories.

## Full-corpus harness

`test/x509-limbo` reads the upstream `limbo.json` and treats each testcase as a
peer that may send any ordered chain built from its certificates. It searches
leaf-to-root paths that end at a trusted self-signed root, which plays the
provisioned trust anchor, and accepts the testcase if one path passes:

- the chain validation of `spdm_x509::x509::chain::verify_cert_chain_with_backend`
  with the selected backend (`RingBackend`, `AwsLcBackend`, or `MbedtlsBackend`),
  with time decisions disabled; and
- spdmlib's `check_leaf_certificate` for a Responder leaf.

A trusted certificate that is not a self-signed root cannot be an anchor, as in
spdmlib. The SPDM 1.4 field profile, framing, and RootHash are not applied:
x509-limbo certificates are generic X.509, not SPDM certificates.

```sh
curl -fsSL -o limbo.json \
  https://raw.githubusercontent.com/C2SP/x509-limbo/<revision>/limbo.json
cargo run --release -p x509-limbo -- limbo.json --revision <revision> \
  --baseline test/x509-limbo/baseline/ring.json
cargo run --release -p x509-limbo --no-default-features --features aws-lc -- \
  limbo.json --revision <revision> --baseline test/x509-limbo/baseline/aws-lc.json
```

The run fails if any outcome differs from the baseline in either direction.
After reviewing the change, rerun with `--update`. With `--strict` the harness
sets `ValidationOptions::strict_rfc5280` and compares with
`test/x509-limbo/baseline/<backend>-strict.json`. The `x509-limbo` workflow
runs both profiles for all three backends on every pull request.

Each baseline lists by id every testcase that spdm-rs accepts although upstream
expects a failure (`wrongly_accepted`), and every testcase that it rejects
although upstream expects success (`wrongly_rejected`, with the error). An
accepted testcase is only counted (`unmodelled`) when its expected failure
needs an input that the harness does not evaluate: CRLs, a TLS peer name that
is not in the leaf subjectAltName, a TLS EKU that the leaf does not allow, an
upstream `max_chain_depth`, or a certificate outside its validity at the
upstream validation time.

### Strict RFC 5280 profile

`ValidationOptions::strict_rfc5280` (default from the `strict-rfc5280` feature
of `spdm_x509`, also exposed by `spdmlib`) additionally enforces the
requirements that RFC 5280 places on conforming CAs but that path validation
(§6.1) does not check:

- serial numbers that are positive and at most 20 octets (§4.1.2.2);
- an AKI with a keyIdentifier in every certificate except self-issued ones,
  and a non-critical AKI (§4.2.1.1);
- an SKI in every CA certificate, and a non-critical SKI (§4.2.1.2);
- critical Basic Constraints in every CA certificate, including the trust
  anchor (§4.2.1.9, see #457);
- critical Policy Constraints (§4.2.1.11);
- no key establishment or encryption key usage for ML-DSA keys (RFC 9881 §5).

The profile is off by default. The libspdm sample certificates in `test_key`
use non-critical intermediate Basic Constraints and ML-DSA certificates that
assert `keyEncipherment`, and an old public root with serial number zero
(`online::fastly.com`) is rejected under it.

### Results

Results for all 9,807 testcases at `b12423782a`:

| Backend | Profile | Match upstream | Unmodelled input | Wrongly accepted | Wrongly rejected |
| --- | --- | --- | --- | --- | --- |
| Ring | default | 7,009 | 2,745 | 44 | 9 |
| Ring | strict | 7,021 | 2,744 | 32 | 10 |
| AWS-LC | default | 7,010 | 2,745 | 46 | 6 |
| AWS-LC | strict | 7,024 | 2,744 | 32 | 7 |
| mbedTLS | default | 7,009 | 2,745 | 44 | 9 |
| mbedTLS | strict | 7,021 | 2,744 | 32 | 10 |

The unmodelled inputs are 2,713 TLS peer names (mostly BetterTLS Name
Constraints testcases), 15 CRL testcases, 14 expired or not-yet-valid
certificates, two upstream logical depth limits, and one TLS EKU.

Wrongly accepted under the default profile and fixed by the strict one: AKI/SKI
presence and criticality (`rfc5280::aki`, `rfc5280::ski`), non-critical Policy
Constraints (`rfc5280::pc::ica-noncritical-pc`), zero and over-long serial
numbers (`rfc5280::serial`; the SPDM 1.4 profile rejects a zero serial), root
Basic Constraints that are missing or non-critical, the AKI without a
keyIdentifier in `webpki::aki::root-with-aki-missing-keyidentifier`, and, on
AWS-LC, ML-DSA leaves that assert `keyAgreement` or `keyEncipherment`.

Wrongly accepted under both profiles, outside the scope of SPDM certificate
validation:

- **TLS EKU chaining**: an intermediate restricted to `emailProtection`
  (`bettertls::pathbuilding`, 6 testcases).
- **Web PKI policy** (`webpki::*`, 27 testcases, 26 with the strict profile):
  AKI on roots, common-name matching, EKU rules, forbidden key types and sizes,
  malformed AIA, public-suffix wildcards, and SAN criticality.

Wrongly rejected under both profiles, by SPDM policy:

- A trust anchor that is not a self-signed root (`cve::cve-2024-0567`,
  `rfc5280::root-and-intermediate-swapped`).
- SPDM leaf rules: a CA certificate or a path length in the leaf
  (`rfc5280::ca-as-leaf`, `pathlen::validation-ignores-pathlen-in-leaf`).
- Name Constraints fail closed on a wildcard dNSName and require a critical
  extension (`webpki::nc::nc-permits-dns-san-pattern`,
  `webpki::nc::permitted-dns-match-noncritical`).

The Ring and mbedTLS backends do not verify ML-DSA themselves (mbedTLS
dispatches it to a registered PQC verifier, which the harness does not
register), so `rfc9881::ml-dsa-*` are wrongly rejected on them.

Fixed in the validator and backends for every profile:

- An intermediate must carry Basic Constraints with `cA=TRUE` (RFC 5280
  §6.1.4(k)); `keyCertSign` alone no longer makes it a CA
  (`bettertls::pathbuilding`, 6 testcases).
- Name Constraints work is bounded to 250,000 name and subtree combinations per
  chain (`pathological::nc-dos-1`, `nc-dos-2`).
- The mbedTLS backend accepts only 2,048- to 8,192-bit RSA keys, like Ring and
  AWS-LC (`webpki::forbidden-weak-rsa-key-in-root`).

## Curated fixtures

The `spdm_x509` unit tests use curated certificate-path cases from x509-limbo.
These tests never access the network: fixtures are generated from a local
checkout at the pinned revision and committed to the repository.

Each manifest entry has one of these statuses:

- `supported`: copied into its suite fixture and enforced by the Rust runner.
- `unsupported`: omitted with a required explanation of the missing capability.
- `not-applicable`: omitted with a required explanation of why the case is
  outside the SPDM certificate profile.

To regenerate the fixtures from a checkout at the pinned revision:

```sh
python3 sh_script/update_x509_limbo.py /path/to/x509-limbo/limbo.json
```

Use `--check` in automation to detect fixture drift without modifying files.
The `x509-limbo` workflow runs the importer tests and this check against the
pinned revision.
For a standalone `limbo.json`, pass its verified commit using
`--source-revision`. The importer rejects an unpinned or mismatched revision,
missing testcase IDs, duplicate classifications, unknown statuses, and outputs
that escape the manifest directory.

Generated testcases preserve the upstream fields except `peer_certificate_key`.
The certificate-validation runner does not use private keys, so the importer
omits that field rather than vendoring unnecessary key material. Certificate
PEMs, expected results, and source provenance remain unchanged.

The curated runner assembles a single leaf-to-root chain. Do not classify
path-building cases with alternate or unrelated intermediates as `supported`;
the full-corpus harness covers them.

### Current suites

All three suites enable signature and extension validation and disable
time-based decisions. Their selected cases do not require a validation time,
CRLs, algorithm allowlists, or the upstream logical-intermediate depth option.

| Suite | Cases | Accept | Reject | Path-rule coverage |
| --- | --- | --- | --- | --- |
| `name_constraints` | 53 | 15 | 38 | DNS, IP, directory, email, and URI names; email and URI apex/subdomain boundaries; cumulative constraints; self-issued exceptions; empty subtrees; malformed and unsupported constrained forms. |
| `rfc5280_core` | 9 | 3 | 6 | CA flags and Key Usage consistency, unknown critical extensions at every position, duplicate extensions, and optional leaf extensions. |
| `rfc5280_pathlen` | 7 | 5 | 2 | Path-length boundaries, increasing intermediate limits, and self-issued rollover certificates. |

Run the 69 curated cases with:

```sh
cargo test -p spdm_x509 x509_limbo_conformance -- --nocapture
```

For each accepting chain, the tests additionally corrupt each certificate's
signature in turn and require a signature-verification error. Rejecting chains
must fail in the intended error category, not because of an unrelated
unsupported algorithm, missing issuer, or certificate-decoding failure. The
deliberately malformed IP SAN case and the two cases with an empty
`permittedSubtrees`/`excludedSubtrees` specifically permit their ASN.1
decoding error. Existing signature-disabled unit tests remain useful isolation tests,
but are not substituted for these signed chains.

These are path-rule tests, not complete SPDM endpoint acceptance tests. The
runner does not evaluate upstream TLS peer-name or client/server EKU inputs.
In particular, the core suite's missing-leaf-extension cases establish generic
path behavior, not permission to omit mandatory SPDM leaf fields.

The manifest classifies all 55 pinned `rfc5280::nc` cases: 53 supported and two
requiring path discovery. Across the three suites, it classifies 88 cases:
69 supported, 11 unsupported, and eight not applicable. The full-corpus harness
runs all 9,807 upstream cases.

Explicit skips include time-based acceptance, TLS-purpose EKU, alternate-path
discovery, and CA-as-final-target cases. Unsupported entries include ML-DSA
verification in the test-only Ring backend and upstream `max_chain_depth`,
which counts logical intermediates rather than our total-certificate limit.
The pinned `rfc5280::ica-ku-keycertsign` case omits the intermediate described
by its documentation; it is not counted as successful Key Usage coverage
merely because the supplied chain cannot link.

The capability manifest records the current adapter and implementation
boundaries. Its missing-root-Basic-Constraints skip is not a general SPDM
exemption: DSP0274 1.4.0 clause 10.9.2 requires Basic Constraints for leaf,
intermediate, and root certificates. Review that classification when extending
the suite; accepting an existing fixture is not evidence of specification
conformance.

## SPDM certificate requirements-to-tests matrix

### Native SPDM 1.4 field enforcement

For negotiated SPDM 1.4 connections, both GET_CERTIFICATE and encapsulated
GET_CERTIFICATE acceptance run a shared, backend-independent field check:

- Every supplied certificate is v3 with a positive serial number.
- Root/intermediate Basic Constraints is present with `cA=TRUE`.
- Leaf Basic Constraints is present with `cA=FALSE` and no path length.
- DeviceCert/AliasCert leaf Key Usage is present; GenericCert may omit it.
  Present leaf Key Usage includes `digitalSignature` and excludes `keyCertSign`.
- Present Extended Key Usage is well-formed and nonempty at every position.

Multi-key connections use the selected slot's certificate model from DIGESTS.
Missing/invalid models and GenericCert in slot 0 are rejected. Single-key
Responder connections use ALIAS_CERT_CAP; single-key Requester connections
have no model flag, but DeviceCert/AliasCert have identical mandatory-field
requirements. Both directions share `SpdmContext::verify_peer_certificate_chain`,
which applies the field profile to the supplied certificates only: a root
omitted on the wire and taken from the provisioned trust anchors is not
field-checked.

Encapsulated DIGESTS uses MULTI_KEY_CONN_REQ for 1.4 encoding/decoding,
retains packed per-slot metadata, and computes digests before encoding so
metadata is not overwritten by digest patching. Normal DIGESTS continues to
use MULTI_KEY_CONN_RSP.

The additional field profile does not apply to SPDM 1.0-1.3; their leaf-field
handling is unchanged. Peer-role EKU validation and SPDM 1.2+ negotiated
endpoint-key checks apply separately as described below. The legacy leaf and
`SpdmValidator` helpers remain compatibility APIs, not independent proof of 1.4
conformance. Generic Limbo validation does not run the additional SPDM field
profile; its missing-Basic-Constraints capability exclusions remain intentional.

The [native field tests][spdm-validator] exercise rejection categories at each
certificate position and the model-specific leaf matrix. Mutated unit-test
certificates test fields only, not signatures. The [acceptance tests][native-tests]
reuse signed public DeviceCert/AliasCert chains and the signed missing-leaf-BC
regression in both directions, verify version gating and slot/model selection,
and check that corrupt signatures still fail. No private keys are added.

```sh
cargo test -p spdm_x509 test_spdm14
cargo test -p spdmlib-test --test spdm14_certificate_fields
```

Single-certificate model restrictions and the remaining algorithm cases in S05
remain follow-up work. Time decisions and deployment trust policy are
unchanged.

### Peer-role EKU enforcement

Both retrieval directions validate the leaf's SPDM Extended Key Usage role via
`check_leaf_certificate` (independently of crypto backend callbacks):
GET_CERTIFICATE verifies a Responder leaf, and encapsulated GET_CERTIFICATE
verifies a Requester leaf. A leaf containing only the opposite SPDM auth OID is
rejected; both OIDs and alternate OIDs remain permissible. EKU omission is
permitted. This does not add TLS peer-name or TLS client/server policy.

This role distinction is defined in clause 10.8.2.1 of both
[DSP0274 1.2.0](https://www.dmtf.org/sites/default/files/standards/documents/DSP0274_1.2.0.pdf)
and [DSP0274 1.3.0](https://www.dmtf.org/sites/default/files/standards/documents/DSP0274_1.3.0.pdf),
as well as clause 10.9.2.1 of 1.4. The version gate for the additional
mandatory-field profile remains 1.4; peer-role EKU enforcement does not enable
that profile, multi-key metadata, or the 1.4 chain-length format for earlier
revisions.

The [acceptance matrix][native-tests] runs four signed leaf variants in both
directions across SPDM 1.0-1.4 and verifies signature corruption in both
directions. The 1.4 [field tests][spdm-validator] reject empty, malformed-OID,
truncated, and invalid-tag EKU values at every chain position. These field
mutations are not claimed as signed malformed-EKU fixtures.

The [shared backend matrix][role-backend-tests] exercises the Ring, AWS-LC, and
mbedTLS `SpdmCertOperation` callbacks together with `check_leaf_certificate`
using the same signed role cases, classical endpoint-key cases, mixed-issuer
chains, and signature corruption.

```sh
cargo test -p spdmlib-test --test spdm14_certificate_fields
cargo test -p spdmlib --features spdm-ring cert_operation_impl::tests
cargo test -p spdmlib_crypto_aws_lc --lib cert_operation_impl::tests
cargo test -p spdmlib_crypto_mbedtls --lib cert_operation_impl::tests
```

### Negotiated endpoint authentication keys

For SPDM 1.2+, both acceptance paths perform backend-independent leaf-key
matching before invoking the certificate-chain verification callback:

- Responder certificates use `base_asym_sel` / `pqc_asym_sel`.
- Requester certificates use `req_asym_sel` / `pqc_req_asym_sel`.
- Exactly one classical or PQC selection is required; overlapping classical/PQC
  bit values are never interpreted in the same namespace.
- RSA uses the actual modulus bit length, not its rounded byte length, and
  rejects trailing `RSAPublicKey` bytes and invalid parameters. EC keys require
  correctly decoded named-curve parameters and a correctly sized compressed or
  uncompressed point. EdDSA/ML-DSA key OIDs, absent parameters, and encoded
  lengths must match the selection.
- Unsupported selections, missing/malformed EC parameters, wrong key families,
  curves, sizes, and malformed encodings fail explicitly.

Issuer signatures remain cryptographically verified using each issuer's actual
key and the backend's supported certificate-signature algorithms. The selected
SPDM transcript hash is not a CA-signature hash policy. This distinction follows
DSP0274 1.2 clauses 10.4/10.6.1 and 1.4 clauses 10.7/10.32.1; the latter also
requires presented slots to match the negotiated leaf algorithm in multi-key
connections. The new production checks are gated to 1.2+, independently of the
1.4-only field/model and wire-format rules. Direct `verify_cert_chain_with_backend`
calls with a classical asymmetric argument share the strict leaf-key matcher
even when the hash argument is absent; the hash argument is retained for API
compatibility, not as a certificate-signature restriction.

The [native key matrix][signature] covers RSA-2048/3072/4096, P-256/384/521,
Ed25519/Ed448, and ML-DSA-44/65/87, including cross-algorithm rejections and
malformed parameter/length cases. This does not enable new algorithms in the
protocol negotiator or claim mathematical public-key validation at this layer.
The [signed acceptance tests][native-tests] negotiate different Requester and
Responder curves for every 1.2-1.4 revision. A public
[mixed-issuer fixture](../test_key/ecp256/end_responder_rsa_issuer.cert.der) reissues the existing
P-256 leaf under the existing RSA test intermediate using RSA/SHA-384; its
Authority Key Identifier is updated, with the original leaf fields/extensions
otherwise retained. No new private key is added. Both directions accept it
with SHA-256 and SHA-512 RootHash framing, and reject signature corruption.
The [shared backend matrix][role-backend-tests] additionally exercises classical
key selections, issuer independence, and corruption through Ring, AWS-LC, and
mbedTLS. AWS-LC also checks ML-DSA-44/65/87 selected-key matching and real chain
verification; a full PQC protocol-acceptance matrix remains follow-up work.

### Scope and interpretation

The normative baseline for this inventory is
[DSP0274 1.4.0](https://www.dmtf.org/sites/default/files/standards/documents/DSP0274_1.4.0.pdf),
particularly clauses 7.2.1.1, 10.4, 10.7, and 10.9.2. RFC 5280 supplies the
underlying X.509 rules referenced by DSP0274. This is a coverage inventory and
implementation backlog, not a declaration of complete SPDM conformance.

The protocol [version type](../spdmlib/src/protocol/version.rs) represents
SPDM 1.0 through 1.4. That does not establish certificate conformance for every
revision. New native cases must identify the SPDM revision, role, certificate
model, slot, and relevant negotiated capabilities. Earlier revisions need their
own normative mapping before claiming equivalent coverage; do not apply a
1.4-only wire format or capability to an older revision.

Status meanings:

- **Partial**: named tests exercise part of the requirement, but do not establish
  complete coverage or coverage through every production caller.
- **Gap**: implementation behavior or the test adapter does not yet represent
  the stated requirement.
- **Out of scope**: deliberately excluded from this work, not silently passed.

Each row needs both accepting and rejecting cases where applicable. Assertions
must identify the expected rejection category: an unrelated unsupported
algorithm or parsing failure must not stand in for the rule under test.

### Path validation and certificate fields

| ID | Requirement and normative reference | Current evidence | Status and next cases |
| --- | --- | --- | --- |
| C01 | Certificates are DER-encoded X.509 v3; serial numbers are positive. DSP0274 10.7 and 10.9.2, Table 48. | The 1.4 field profile checks every certificate. [Native tests][spdm-validator]: `test_spdm14_version_and_serial_at_every_position` and `test_spdm14_der_boundaries_and_negative_serial` cover v1/v2, zero/negative serials, positive sign-padding, malformed DER, truncation, and trailing bytes. Both [acceptance paths][native-tests] invoke the profile. | **Partial.** Structural mutations isolate the field rule; extend signed per-position field vectors through both production paths. No earlier-revision conformance claim. |
| C02 | A supplied chain has at least one certificate, is ordered toward the leaf, and each certificate after the first is signed by its predecessor. DSP0274 10.7. | [Chain tests][chain]: `test_verify_cert_chain_ecp256_real`, `test_verify_cert_chain_empty_rejected`; [validator tests][validator]: `test_validate_chain_wrong_order_rejected`, `test_validate_chain_issuer_mismatch_rejected`, `test_verify_signature_wrong_issuer_fails`; all accepting Limbo chains reject signature corruption at each position. [Signed path tests][signed-path]: `signed_eku_placement_and_chain_ordering_vectors` rejects a reordered chain and a missing intermediate in both directions. | **Partial.** Extend signature mutations and depth-boundary cases through both production acceptance paths. |
| C03 | The first supplied certificate may be the root or a certificate signed by the root. The final certificate authenticates the endpoint; single-certificate model restrictions apply. DSP0274 10.7. | [Shared peer chain verification][peer-chain] accepts a chain whose root is omitted on the wire, matching RootHash against the provisioned trust anchors. [Omitted-root tests][omitted-root] cover matching, mismatching, and unprovisioned anchors and first-certificate linkage in both directions. | **Partial.** Add permitted and forbidden single-certificate model/capability combinations. General-purpose unordered path building is not required for these ordered-chain cases. |
| C04 | Intermediate and root certificates contain Basic Constraints with `cA=TRUE`. DSP0274 10.9.2, after Table 48; RFC 5280 4.2.1.9. | The 1.4 field profile requires the extension and `cA=TRUE`. [Native tests][spdm-validator]: `test_spdm14_issuer_field_matrix` isolates missing, malformed, and false-CA errors at root/intermediate positions. Generic X.509 validation requires Basic Constraints with `cA=TRUE` on every intermediate; the trust anchor may omit it unless `strict_rfc5280` is set, which also requires critical Basic Constraints on every CA. | **Partial.** Add signed missing/malformed issuer vectors through both acceptance paths and address extension criticality separately. Generic Limbo's missing-root exclusion is not a SPDM profile exemption. |
| C05 | Leaf Basic Constraints is mandatory and has `cA=FALSE` for DeviceCert, AliasCert, and GenericCert. DSP0274 10.9.2, Table 48. | [Native tests][spdm-validator]: `test_spdm14_leaf_field_matrix` covers all three models, missing/malformed BC, `cA=TRUE`, and forbidden leaf path length. [Acceptance tests][native-tests] accept signed chains and reject the signed missing-BC leaf in both 1.4 directions, while preserving 1.0-1.3 behavior. | **Partial.** The production 1.4 checks are wired; extend the signed value/malformed matrix. Permissive legacy helper expectations are not 1.4 conformance tests. |
| C06 | Leaf Key Usage is mandatory for DeviceCert/AliasCert, optional for GenericCert; if present it includes `digitalSignature`. DSP0274 10.9.2, Table 48. | The 1.4 profile enforces presence by the negotiated model; all versions reject leaf `keyCertSign` and a leaf path length. [Native tests][spdm-validator]: `test_spdm14_leaf_field_matrix` covers absent, malformed, correct, and incorrect KU for each model. [Acceptance tests][native-tests] exercise per-slot model selection in both directions; [signed path tests][signed-path] and [signed leaf tests][signed-leaf] reject a signed leaf without `digitalSignature`, with `keyCertSign`, or with a path length in both directions. | **Partial.** Extend signed missing-KU vectors through both production acceptance paths; native field mutations do not prove cryptographic acceptance. |
| C07 | CA Key Usage and path-length limits obey the applicable RFC 5280 rules, including self-issued handling. DSP0274 10.9.2 references RFC 5280; RFC 5280 4.2.1.3, 4.2.1.9, and 6.1. | [Validator][validator] checks issuer `keyCertSign` and counts non-self-issued intermediates for path length. `test_pathlen_x509_limbo_conformance` covers seven signed paths, including rollover and exceeded limits; the core suite rejects inconsistent root CA/Key Usage. [Signed path tests][signed-path]: `signed_intermediate_missing_key_cert_sign_rejected_in_both_directions`. | **Partial.** Distinguish implementation depth limits from certificate path constraints; the upstream logical-depth cases remain explicitly unsupported. |
| C08 | Process applicable critical extensions and reject malformed/duplicate extensions as required by RFC 5280. DSP0274 10.9.2; RFC 5280 4.2 and 6.1. | Core Limbo cases cover unknown critical extensions in the root, intermediate, and leaf, duplicate extensions, and non-critical AIA acceptance. [Validator tests][validator] include `test_duplicate_extension_oids_are_rejected_before_constraint_processing`. Basic Constraints, Key Usage, and EKU are decoded at every position whether or not critical; [signed extension tests][signed-extensions] reject malformed non-critical values in both directions. | **Partial.** Extend malformed recognized-extension values to every position and extension type through the production SPDM acceptance flows. |
| C09 | Enforce Name Constraints across the supplied path for each applicable name form. DSP0274 10.9.2; RFC 5280 4.2.1.10 and 6.1. | 53 signed Limbo cases plus [validator regressions][validator], including `test_every_present_name_is_checked_and_absent_forms_are_allowed`, `test_mailbox_constraints_require_exact_san_representation`, and `test_directory_constraint_comparison_errors_fail_closed`. [Signed path tests][signed-path]: `signed_uri_and_dns_name_constraints_enforced_in_both_directions`. | **Partial.** The signed cases cover cumulative constraints, excluded precedence, self-issued boundaries, empty subtrees, DNS/IP/directory/email/URI names (including email and URI apex/subdomain boundaries), and unsupported-name handling. Extend IP/directory/email constraints through the production acceptance flows. |

### SPDM purpose, model, and integration

| ID | Requirement and normative reference | Current evidence | Status and next cases |
| --- | --- | --- | --- |
| S01 | SPDM EKU OIDs identify Requester and Responder authentication; both may be present, and alternate OIDs are permissible. DSP0274 1.2/1.3 10.8.2.1 and 1.4 10.9.2.1. | `check_leaf_certificate` in [crypto][crypto] and the [acceptance matrix][native-tests] exercise signed matching/opposite/both/alternate OIDs in both directions across SPDM 1.0-1.4. [Signed path tests][signed-path] accept a signed leaf without EKU and check issuer EKU placement in both directions. The 1.4 [field tests][spdm-validator] reject malformed/empty EKU. | **Partial.** Peer-role EKU is enforced independently of backend callbacks across both directions. Add signed malformed-EKU vectors; do not confuse field mutations with signed-path evidence. |
| S02 | The optional SPDM extension is non-critical and follows the specified nested OID/value format. DSP0274 10.9.2.2. | The strict [SPDM extension parser][spdm-validator] rejects critical extensions, bare OIDs, empty containers, extra fields, and trailing bytes; `Validator::validate_extensions` applies it to every certificate of a chain. | **Partial.** Add signed malformed SPDM extension vectors through both production acceptance paths. |
| S03 | Hardware Identity is recommended for DeviceCert/device CA, not universally mandatory; it is forbidden in alias certificates. Its definition value is absent. DSP0274 7.2.1.1 and 10.9.2.2.1. | [Shared peer chain verification][peer-chain] applies the chain Hardware Identity rules of the selected slot model in both directions and all versions. [Hardware Identity tests][hwid-tests] accept a device CA with Hardware Identity, reject an alias leaf with it, accept DeviceCert with or without the SPDM extension, and use the multi-key slot model over ALIAS_CERT_CAP. | **Partial.** Add signed forbidden-definition-byte vectors and alias intermediate placement through both production acceptance paths. |
| S04 | Certificate models depend on the slot and negotiated capabilities; GenericCert requires the applicable multi-key connection mode and is not allowed in slot 0. DSP0274 10.7. | Both 1.4 acceptance paths resolve the selected slot's model, reject missing/invalid multi-key models and GenericCert in slot 0, and distinguish Requester/Responder connection mode. [Acceptance tests][native-tests] cover slots 0/3, model values, asymmetric multi-key flags, and packed encapsulated DIGESTS metadata/hash roundtrips. | **Partial.** Add single-certificate restrictions and the remaining capability/model combinations. Single-key Requester model identity is not advertised by a capability flag. |
| S05 | Validate certificate signatures and endpoint public-key compatibility at the appropriate algorithm-negotiation layer. DSP0274 10.4, 10.7, 10.9.2 Table 48, and 10.32.1. | A shared [key matcher][signature] checks classical/PQC identity, exact RSA sizes, named curves, and key encodings. Both [1.2+ acceptance paths][native-tests] use the peer's negotiated selection. A signed RSA-issued P-256 leaf proves independence from the issuer's signature family/hash; signatures remain verified. | **Partial.** Extend certificate-signature parameter vectors and the signed mixed-algorithm/PQC protocol matrix. Native key checks do not imply mathematical key validation or protocol support for every tested algorithm. |
| S06 | Check certificate-chain framing and RootHash using the selected hash algorithm. DSP0274 10.7, Table 39; certificate retrieval in 10.9. | [Chain tests][chain] cover header parsing and hashing; [shared peer chain verification][peer-chain] checks the Length field per version and the RootHash. [Framing tests][framing-tests]: `framing_and_root_hash_mismatches_are_rejected_in_both_directions`; [retrieval tests][retrieval-tests] include `test_case0_send_receive_spdm_certificate` and `test_handle_spdm_certificate_partial_response`. | **Partial.** Add wrong-hash-selection cases through every backend's certificate callback. |
| S07 | Requester and Responder certificate retrieval exchange roles for mutual authentication. DSP0274 10.9.1. | [Acceptance tests][native-tests] run signed field/model, role-EKU, differing negotiated-curve, and mixed-issuer cases in both directions. Both directions check peer-role EKU; 1.2+ uses peer-role classical/PQC key selections; Requester multi-key DIGESTS metadata remains separately gated to 1.4. | **Partial.** Peer roles and selected key algorithms are wired for 1.2-1.4, with additional fields/leaf models for 1.4. Extend actual PQC protocol acceptance and the remaining capability combinations before claiming full symmetry. |
| S08 | Establish trust in the root separately from verifying a chain's internal consistency. DSP0274 7.2.1.1 and 10.7; deployment trust provisioning is an explicit input. | [Shared peer chain verification][peer-chain] compares provisioned roots when present and allows an unprovisioned mode. [Framing tests][framing-tests]: `root_trust_policy_provisioned_match_mismatch_and_unprovisioned_modes`; [omitted-root tests][omitted-root] cover the same policies for an omitted root. | **Partial.** A valid RootHash or self-signature must not be reported as proof that a root is authorized. Do not change the unprovisioned policy as part of test expansion. |
| S09 | Results should be consistent for each backend's supported algorithm set. Test strategy for the preceding requirements, not a separate wire-protocol requirement. | The [shared backend matrix][role-backend-tests] runs signed EKU, classical key selection, mixed-issuer, and corruption cases through Ring, AWS-LC, and mbedTLS callbacks; AWS-LC also checks ML-DSA key matching and signatures. The [full-corpus harness](#full-corpus-harness) runs every x509-limbo testcase through the Ring, AWS-LC, and mbedTLS backends and records their differences. | **Partial.** Extend signature-parameter/PQC coverage across backends, reporting unsupported algorithms explicitly. The harness records the remaining backend difference: only AWS-LC verifies ML-DSA. |

### Explicit exclusions

- **Out of scope: time-based decisions.** No current-time/expiry/not-yet-valid
  decisions, injected clock, or validity-period ordering work is planned here.
  DER syntax and mandatory-field presence remain structural certificate tests;
  disabling time decisions does not waive those checks.
- **Out of scope: WebPKI identity matching.** No TLS DNS/IP hostname matching,
  browser policy, or browser trust-store behavior. Name Constraints remain
  in scope because they constrain certification paths independently of a TLS
  reference hostname.
- **Out of scope: general path discovery.** No AIA fetching or unordered
  alternate-path search. An omitted root in an ordered SPDM chain remains in
  scope and needs an explicit trust-anchor input.
- **Not claimed by this increment:** complete certificate-policy processing or
  CRL/OCSP validation. This is a scope boundary, not a claim that SPDM waives
  every applicable RFC 5280 rule.

### Execution order and completion criteria

1. The linear-path expansion for C02 and C07-C09 now contains 69 signed
   cases with explicit exclusions, complemented by signed SPDM chains through
   both production acceptance paths.
2. The first native increment enforces C01 and C04-C06 fields for 1.4 in both
   production directions, with field-category matrices and signed acceptance
   regressions. Peer-role EKU and SPDM 1.2+ negotiated endpoint-key validation
   are covered across both directions and shared backend matrices. Extend signed
   field/EKU vectors, then address single-certificate chains (C03) and remaining
   S01-S05 cases using normative model/capability inputs rather than permissive
   compatibility expectations.
3. Exercise S06-S08 through both production acceptance flows with real crypto
   callbacks, then run S09 against each supported backend.
4. Produce a per-requirement result with accepting/rejecting case IDs, revision,
   role/model/capability inputs, expected rejection category, and explicit skip
   reasons. Collect all mismatches rather than stopping after the first one.

A row is complete only when the implementation and its actual callers satisfy
the stated rule and the applicable positive/negative cases run in CI. Merely
adding an ID to the capability manifest, passing a helper test, or rejecting
a testcase for an unrelated reason does not close a gap.

[certificate]: ../spdmlib/src/crypto/spdm_x509/src/certificate/mod.rs
[chain]: ../spdmlib/src/crypto/spdm_x509/src/x509/chain.rs
[validator]: ../spdmlib/src/crypto/spdm_x509/src/x509/validator.rs
[spdm-validator]: ../spdmlib/src/crypto/spdm_x509/src/x509/spdm_validator.rs
[extensions]: ../spdmlib/src/crypto/spdm_x509/src/x509/extensions.rs
[signature]: ../spdmlib/src/crypto/spdm_x509/src/x509/signature.rs
[crypto]: ../spdmlib/src/crypto/mod.rs
[ring-cert]: ../spdmlib/src/crypto/spdm_ring/cert_operation_impl.rs
[peer-chain]: ../spdmlib/src/common/mod.rs
[retrieval-tests]: ../test/spdmlib-test/src/requester_tests/get_certificate_req.rs
[encap-tests]: ../test/spdmlib-test/src/responder_tests/encap_get_certificate.rs
[limbo]: ../spdmlib/src/crypto/spdm_x509/src/x509/limbo.rs
[native-tests]: ../test/spdmlib-test/tests/spdm14_certificate_fields.rs
[signed-path]: ../test/spdmlib-test/tests/signed_cert_path.rs
[signed-leaf]: ../test/spdmlib-test/tests/signed_cert_leaf.rs
[signed-extensions]: ../test/spdmlib-test/tests/signed_cert_extensions.rs
[omitted-root]: ../test/spdmlib-test/tests/cert_chain_omitted_root.rs
[framing-tests]: ../test/spdmlib-test/tests/cert_chain_framing.rs
[hwid-tests]: ../test/spdmlib-test/tests/spdm_cert_model_hwid.rs
[role-backend-tests]: ../test/crypto_role_eku.inc.rs
