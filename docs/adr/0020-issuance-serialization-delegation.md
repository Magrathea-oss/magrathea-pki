# ADR 0020 — Delegate issuance DER serialization to infrastructure adapters

## Status

Accepted.

Decision lifecycle status: `Accepted`. Historical evidence snapshot (commit `b82d6733`) reported the issuance serialization refactor as wired and semantically validated; current source still has an incomplete domain boundary, as reconciled below. Historical snapshot: the domain `TbsDerEncoder` port (`trust-engine-x509-domain`, `com.magrathea.trustengine.x509.certificate.issuance`) declares `encodeTbsDer(TbsCertificateStruct)`, `encodeBasicConstraints(boolean,int)`, `encodeKeyUsage(List<KeyUsage>)`, and `encodeExtendedKeyUsage(List<ExtendedKeyUsage>)`; `IssuanceService` injects a `TbsDerEncoder`, builds a pure `TbsCertificateStruct` via `buildTbsStruct`, calls `tbsDerEncoder.encodeTbsDer(tbsStruct)`, and returns `IssuedCertificate` carrying `TbsCertificateStruct` (not `byte[] tbsCertDer`). `TbsCertificateDerBuilder` is fully removed (no references). The application `TbsDerEncoderPort` (`trust-engine-x509-application`) declares `Mono<byte[]> encodeTbsDer(TbsCertificateStruct)` plus the three extension-value methods; infrastructure `BouncyCastleTbsDerEncoder` (`trust-engine-x509-infrastructure`) implements the port using BC ASN.1 primitives (`DERSequence`, `X500Name`, `Extension`, `ASN1OutputStream`, `ASN1ObjectIdentifier`, `DLTaggedObject`, `ASN1Integer`, `ASN1EncodableVector`); `SynchronousTbsDerEncoderAdapter` bridges the domain `TbsDerEncoder` to the reactive port. `BouncyCastleCertificateDerEncoder` consumes `certificate.tbsStruct()` and builds TBS DER via `BouncyCastleTbsDerEncoder.buildTbsDer(tbsStruct)`. Semantic validation: 4 issuance scenarios `@implemented-and-validated` pass (REQ-X509-CERT-ISSUANCE-001/002/003/011, 39 steps); REQ-006..010 remain `@partial` (glue-side fabrication — the typed rejection paths and the KMS-signing scenario exercise glue-constructed IssuanceError/hand-written DER, not the production path); REQ-004/005 remain `@partial`. Full reactor BUILD SUCCESS (140 tests, 0 failures). No deployed-e2e/production/certification/compliance claim is made.

**Current reconciliation (2026-10-24):** The implementation description below is a historical snapshot at commit `b82d6733`; it does not establish current domain purity. D-M2-02 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001` keeps BouncyCastle DER encoding in infrastructure but moves issuance orchestration, signing contracts, and protocol-byte documents out of the domain. The latest slices removed domain `TbsDerEncoder` and `SigningService`, removed `IssuanceService` methods that encoded, signed, and returned issued certificates, and deleted `SynchronousTbsDerEncoderAdapter`. `IssuanceService` now applies self-issued, CA-authority, and path-length decisions; application `CertificateSigningCoordinator` forms structured TBS documents and delegates DER encoding and signing through `TbsDerEncoderPort` and `CertificateSigningPort`. A follow-up removed domain `ExtensionSpec`'s X.509 OID and criticality fields: `TbsCertificateStruct` carries `List<ExtensionValue>`, while infrastructure maps semantic extension types to BouncyCastle OIDs and criticality. The issuance scenario now checks the encoded extension criticality (receipt `BL-PKI-M2-X509-ISSUANCE-SEMANTIC-EXTENSIONS-20261024-001`). Root/intermediate CA creation, cross-certification, renewal, and direct issuance use the application coordinator (receipts `BL-PKI-M2-X509-CA-ROOT-PUBLIC-KEY-BINDING-APPLICATION-BOUNDARY-20261024-001`, `BL-PKI-M2-X509-CA-INTERMEDIATE-KEY-BINDING-APPLICATION-BOUNDARY-20261024-001`, `BL-PKI-M2-X509-CROSS-CERTIFICATION-APP-SIGNING-COORDINATOR-20261024-001`, `BL-PKI-M2-X509-CA-RENEWAL-APP-SIGNING-COORDINATOR-20261024-001`, `BL-PKI-M2-X509-ISSUANCE-APPLICATION-PORTS-20261024-001`, and `BL-PKI-M2-X509-ISSUANCE-SEMANTIC-EXTENSIONS-20261024-001`). The follow-on command-ownership slice replaced the domain SPKI-bearing `IssuanceRequest` with application `CertificateIssuanceCommand` and migrated direct issuance plus CA hierarchy call sites (receipt `BL-PKI-M2-X509-ISSUANCE-COMMAND-APPLICATION-OWNERSHIP-20261024-001`). Focused domain JavaSpec passes 12/12; the issuance Gherkin runner passes 5 scenarios/49 steps, its partial runner passes 7/43, and the CA hierarchy runner passes 4/46. Architecture tests pass 112/112; the full reactor passes all 23 projects (latest receipt `BL-PKI-M2-X509-ISSUANCE-COMMAND-APPLICATION-OWNERSHIP-20261024-001`). This is not full domain purity: domain `IssuanceRequest` has been removed and its SPKI bytes are now in the application command, but `TbsCertificateStruct.subjectPublicKeyInfo` and `IssuedCertificate.signature` remain byte arrays; `TbsCertificateStruct` still carries protocol-shaped fields and its TODO remains. Application `CertificateSigningCoordinator` still inserts `BigInteger.ONE`; D-M2-02's durable, atomic, monotonic per-issuer serial allocator remains unimplemented. The production PKI-to-KMS ACL/key binding, runtime authorization, persistence, and the broader protocol-document redesign also remain unresolved. Acceptance signing uses test-local JCA keys, not a production KMS adapter. Keep all feature status declarations unchanged; do not claim issuance domain purity or production boundary completion.

## Context

The pure domain `IssuanceService` in `trust-engine-x509-domain` previously produced DER bytes in the domain layer. Each of its three static methods (`selfIssueRoot`, `issueIntermediate`, `issueEndEntity`) called `TbsCertificateDerBuilder.buildTbsCertificateDer(...)` to hand-encode the TBSCertificate — writing DER tags, lengths, OIDs, and extension structures byte by byte with `ByteArrayOutputStream` — then signed via `SigningService.sign(..., "SHA-256-with-ECDSA")` and returned an `IssuedCertificate` carrying `byte[] tbsCertDer`.

`TbsCertificateDerBuilder` lived in the same domain package and was flagged `// @TODO: replace with proper DER parser/encoder` as a temporary stand-in. This hand-coded DER path violated the AGENTS.md serialization-delegation rule: any production of serialized wire output (DER, BER, JSON, XML, etc.) must be delegated to a specialized infrastructure adapter, and hand-coded tag/length/byte manipulation is forbidden in domain and application layers. The violation blocked promotion of REQ-X509-CERT-ISSUANCE-001..011 to `@implemented-and-validated`.

The accepted design and its historical wiring at commit `b82d6733` were:

- `TbsCertificateStruct` — a pure domain record carrying `CaId issuer`, `CertificateId serial`, `subject`, `notBefore`/`notAfter`, `byte[] subjectPublicKeyInfo`, and `List<ExtensionSpec> extensions`.
- The domain `TbsDerEncoder` port (`trust-engine-x509-domain`) declares `encodeTbsDer(TbsCertificateStruct)` plus `encodeBasicConstraints`, `encodeKeyUsage`, and `encodeExtendedKeyUsage` extension-value methods.
- `IssuanceService` injects a `TbsDerEncoder`, builds a pure `TbsCertificateStruct` via `buildTbsStruct`, calls `tbsDerEncoder.encodeTbsDer(tbsStruct)`, and returns `IssuedCertificate` carrying `TbsCertificateStruct` (not `byte[] tbsCertDer`).
- `TbsDerEncoderPort` (`trust-engine-x509-application`) declares `Mono<byte[]> encodeTbsDer(TbsCertificateStruct)` plus the three extension-value methods.
- `BouncyCastleTbsDerEncoder` (`trust-engine-x509-infrastructure`) implements the port using BouncyCastle ASN.1 primitives (`DERSequence`, `X500Name`, `Extension`, `ASN1OutputStream`, `ASN1ObjectIdentifier`, `DLTaggedObject`, `ASN1Integer`, `ASN1EncodableVector`) per ADR 0016 §5; `SynchronousTbsDerEncoderAdapter` bridges the domain `TbsDerEncoder` to the reactive port.
- `CertificateDerEncoder` (application) and `BouncyCastleCertificateDerEncoder` (infrastructure) exist for final certificate DER encoding; the latter consumes `certificate.tbsStruct()` and builds TBS DER via `BouncyCastleTbsDerEncoder.buildTbsDer(tbsStruct)`.

`IssuanceServiceSpec` (javaspec) exists in `trust-engine-x509-domain` and asserts domain behavior against the wired path.

## Decision

Refactor the issuance path so the pure domain produces structured data, not wire bytes, and all DER serialization is delegated to infrastructure adapters behind application ports. The following four points record the historical implementation at commit `b82d6733`; current source status is described in the reconciliation above:

1. **Domain `IssuanceService` produces `TbsCertificateStruct` instead of `byte[] tbsCertDer`.** (Implemented) The three static issuance methods construct the pure `TbsCertificateStruct` (issuer, serial, subject, validity, SPKI, extensions) via `buildTbsStruct` and pass it to `SigningService`; they no longer call `TbsCertificateDerBuilder.buildTbsCertificateDer(...)`. The `IssuedCertificate` carrier now carries the pure `TbsCertificateStruct` rather than the hand-encoded `byte[] tbsCertDer`.

2. **Application layer encodes via the existing ports.** (Implemented) The application use case delegates TBS DER encoding to `TbsDerEncoderPort` / `BouncyCastleTbsDerEncoder`, signs via the `SigningService` port, and encodes the final certificate via `CertificateDerEncoder` / `BouncyCastleCertificateDerEncoder`. This wires the existing ADR 0016 §5 design into the issuance path.

3. **The inbound adapter/glue observes the production path.** (Implemented) Adapter behavior is exercised through Gherkin scenarios against the wired path; no glue-side fabrication of DER or signature output is permitted. **Reconciliation note:** the production path is validated for REQ-001/002/003/011, while REQ-006..010 still exercise glue-side fabrication and remain `@partial`; the fabrication is not claimed absent.

4. **Remove the hand-coded path.** (Implemented) `TbsCertificateDerBuilder` is fully removed from the domain (no references); no `byte[] tbsCertDer` hand-encoding remains in domain source.

## Consequences

Positive:

- Historical claim: `trust-engine-x509-domain` had no BouncyCastle imports, no hand-coded DER, and no `byte[] tbsCertDer` hand-encoding; `TbsCertificateDerBuilder` was fully removed. This did not establish complete domain purity.
- Historical claim: the `TbsDerEncoderPort` / `BouncyCastleTbsDerEncoder` and `CertificateDerEncoder` / `BouncyCastleCertificateDerEncoder` adapters formed the issuance serialization boundary; `SynchronousTbsDerEncoderAdapter` then bridged the domain `TbsDerEncoder` to the reactive port. The synchronous bridge and domain ports have since been removed; see current reconciliation.
- Issuance requirements REQ-X509-CERT-ISSUANCE-001/002/003/011 are now `@implemented-and-validated` (4 issuance scenarios pass at 39 steps); REQ-004/005 and 006..010 remain `@partial` (006..010: glue-side fabrication — typed rejection paths and the KMS-signing scenario exercise glue-constructed IssuanceError/hand-written DER, not the production path).

Negative and trade-offs:

- Historical consequence at commit `b82d6733`: the refactor changed the `IssuedCertificate` carrier shape, so `IssuanceServiceSpec` and the final `CertificateDerEncoder`/`BouncyCastleCertificateDerEncoder` wiring were updated in the same slice; the final certificate encoder consumed `certificate.tbsStruct()` and built TBS DER via `BouncyCastleTbsDerEncoder.buildTbsDer(tbsStruct)`. Current issuance boundary evidence and remaining byte-bearing domain models are recorded in the current reconciliation above.
- The reactive application chain must preserve natural cardinality (`Mono`/`Flux`) and must not call `.block()`/`.subscribe()`; the inbound runtime boundary subscribes. Historical note: the synchronous bridge and its `.block()` calls have since been deleted. Cucumber glue may block at the test boundary; production application chains remain reactive.
- The typed-error contract (`IssuanceError` result-union) is a separate follow-up and is not part of this ADR.

## Alternatives Considered

**Leaving the hand-coded DER in the domain** was not selected. It violates the AGENTS.md serialization-delegation rule and keeps issuance blocked at `@partial`; hand-coded tag/length construction is error-prone and unreviewable as a production wire-format path.

**Implementing a second hand-coded encoder** was not selected. The maintained BouncyCastle-backed ports already exist per ADR 0016 §5; building another manual DER path would duplicate the flagged violation instead of resolving it.

## Related ADRs

* [ADR 0016](0016-refine-certification-authority-lifecycle-and-identity.md) — mandates serialization delegation for TBS DER building (ADR 0016 §5). This ADR wires that direction into the issuance path.
* [ADR 0014](0014-domain-purity-and-infrastructure-restructuring.md) — domain purity intent; moving hand-coded DER out of `trust-engine-x509-domain` follows it.
* [ADR 0018](0018-consolidate-csr-parsing-behind-wired-port.md) — precedent for consolidating wire-format behavior behind a wired infrastructure port.

## Related Requirements

Historical requirement status snapshot: REQ-X509-CERT-ISSUANCE-001/002/003/011 were recorded as `@implemented-and-validated`; REQ-004/005 and 006..010 were `@partial`. Current feature declarations remain unchanged by this ADR update; consult the current reconciliation and feature file for fresh evidence. The executable requirement is:

* [Certificate issuance](../../features/x509/certificate-issuance.feature)

## Evidence

### Historical snapshot

Verified at commit `b82d6733`; this is not a description of current source:

* Domain `TbsDerEncoder` port (`trust-engine-x509-domain`, `com.magrathea.trustengine.x509.certificate.issuance`) declares `encodeTbsDer(TbsCertificateStruct)`, `encodeBasicConstraints(boolean,int)`, `encodeKeyUsage(List<KeyUsage>)`, and `encodeExtendedKeyUsage(List<ExtendedKeyUsage>)`.
* Domain `IssuanceService` injects a `TbsDerEncoder`, builds a pure `TbsCertificateStruct` via `buildTbsStruct`, calls `tbsDerEncoder.encodeTbsDer(tbsStruct)`, and returns `IssuedCertificate` carrying `TbsCertificateStruct` (not `byte[] tbsCertDer`).
* `TbsCertificateDerBuilder` is fully removed (no references).
* Application `TbsDerEncoderPort` (`trust-engine-x509-application`) declares `Mono<byte[]> encodeTbsDer(TbsCertificateStruct)` plus the three extension-value methods.
* Infrastructure `BouncyCastleTbsDerEncoder` (`trust-engine-x509-infrastructure`) implements `TbsDerEncoderPort` using BC ASN.1 primitives (`DERSequence`, `X500Name`, `Extension`, `ASN1OutputStream`, `ASN1ObjectIdentifier`, `DLTaggedObject`, `ASN1Integer`, `ASN1EncodableVector`); `SynchronousTbsDerEncoderAdapter` bridges the domain `TbsDerEncoder` to the reactive port.
* `BouncyCastleCertificateDerEncoder` consumes `certificate.tbsStruct()` and builds TBS DER via `BouncyCastleTbsDerEncoder.buildTbsDer(tbsStruct)`.

Semantic validation: 4 issuance scenarios `@implemented-and-validated` pass (REQ-X509-CERT-ISSUANCE-001/002/003/011, 39 steps); REQ-006..010 remain `@partial` (glue-side fabrication — the typed rejection paths and the KMS-signing scenario exercise glue-constructed IssuanceError/hand-written DER, not the production path); REQ-004/005 remain `@partial`. Full reactor BUILD SUCCESS (140 tests, 0 failures).
