# ADR 0020 — Delegate issuance DER serialization to infrastructure adapters

## Status

Proposed.

Decision lifecycle status: `Proposed` — implementation pending; issuance requirements remain `@partial` until the domain refactor is wired and semantically validated.

## Context

The pure domain `IssuanceService` in `trust-engine-x509-domain` produces DER bytes in the domain layer. Each of its three static methods (`selfIssueRoot`, `issueIntermediate`, `issueEndEntity`) calls `TbsCertificateDerBuilder.buildTbsCertificateDer(...)` to hand-encode the TBSCertificate — writing DER tags, lengths, OIDs, and extension structures byte by byte with `ByteArrayOutputStream` — then signs via `SigningService.sign(..., "SHA-256-with-ECDSA")` and returns an `IssuedCertificate` carrying `byte[] tbsCertDer`.

`TbsCertificateDerBuilder` lives in the same domain package and is flagged `// @TODO: replace with proper DER parser/encoder` as a temporary stand-in. This hand-coded DER path violates the AGENTS.md serialization-delegation rule: any production of serialized wire output (DER, BER, JSON, XML, etc.) must be delegated to a specialized infrastructure adapter, and hand-coded tag/length/byte manipulation is forbidden in domain and application layers. The violation blocks promotion of REQ-X509-CERT-ISSUANCE-001..011 to `@implemented-and-validated`.

The proper design already exists but is unwired:

- `TbsCertificateStruct` — a pure domain record carrying `CaId issuer`, `CertificateId serial`, `subject`, `notBefore`/`notAfter`, `byte[] subjectPublicKeyInfo`, and `List<ExtensionSpec> extensions`.
- `TbsDerEncoderPort` — an application port with `Mono<byte[]> encodeTbsDer(TbsCertificateStruct)`.
- `BouncyCastleTbsDerEncoder` — an infrastructure adapter implementing the port using BouncyCastle ASN.1 primitives (`DERSequence`, `X500Name`, `Extension`, `ASN1OutputStream`) per ADR 0016 §5; currently unwired.
- `CertificateDerEncoder` (application) and `BouncyCastleCertificateDerEncoder` (infrastructure) already exist for final certificate DER encoding.

`IssuanceServiceSpec` (javaspec) exists in `trust-engine-x509-domain` and currently asserts domain behavior while the domain carries DER via the flagged builder.

## Decision

Refactor the issuance path so the pure domain produces structured data, not wire bytes, and all DER serialization is delegated to infrastructure adapters behind application ports:

1. **Domain `IssuanceService` produces `TbsCertificateStruct` instead of `byte[] tbsCertDer`.** The three static issuance methods construct the pure `TbsCertificateStruct` (issuer, serial, subject, validity, SPKI, extensions) and pass it to `SigningService`; they no longer call `TbsCertificateDerBuilder.buildTbsCertificateDer(...)`. The `IssuedCertificate` carrier is adjusted to carry the pure `TbsCertificateStruct` rather than the hand-encoded `byte[] tbsCertDer`.

2. **Application layer encodes via the existing ports.** The application use case delegates TBS DER encoding to `TbsDerEncoderPort` / `BouncyCastleTbsDerEncoder`, signs via the `SigningService` port, and encodes the final certificate via `CertificateDerEncoder` / `BouncyCastleCertificateDerEncoder`. This wires the existing ADR 0016 §5 design into the issuance path.

3. **The inbound adapter/glue observes the production path.** Adapter behavior is exercised through Gherkin scenarios against the wired path; no glue-side fabrication of DER or signature output is permitted.

4. **Remove the hand-coded path.** `TbsCertificateDerBuilder` is removed from the domain once the wired path is validated; no `byte[] tbsCertDer` hand-encoding remains in domain source.

## Consequences

Positive:

- `trust-engine-x509-domain` regains domain purity: no BouncyCastle imports, no `byte[]` DER buffers beyond the existing pure `TbsCertificateStruct` carrier, no hand-coded wire-format logic. This satisfies the AGENTS.md serialization-delegation rule and the `SERIALIZATION_DELEGATION_VIOLATION` gate.
- The existing `TbsDerEncoderPort` / `BouncyCastleTbsDerEncoder` and `CertificateDerEncoder` / `BouncyCastleCertificateDerEncoder` adapters, previously unwired, become the active issuance serialization boundary.
- Issuance requirements REQ-X509-CERT-ISSUANCE-001..011 become eligible for `@implemented-and-validated` after the refactor is wired and semantic validation passes.

Negative and trade-offs:

- The refactor changes the `IssuedCertificate` carrier shape, so `IssuanceServiceSpec` and the final `CertificateDerEncoder`/`BouncyCastleCertificateDerEncoder` wiring must be updated in the same slice; the final certificate encoder currently consumes `certificate.tbsCertDer()` bytes from `IssuedCertificate`.
- The reactive application chain must preserve natural cardinality (`Mono`/`Flux`) and must not call `.block()`/`.subscribe()`; the inbound runtime boundary subscribes.
- The typed-error contract (`IssuanceError` result-union) is a separate follow-up and is not part of this ADR.

## Alternatives Considered

**Leaving the hand-coded DER in the domain** was not selected. It violates the AGENTS.md serialization-delegation rule and keeps issuance blocked at `@partial`; hand-coded tag/length construction is error-prone and unreviewable as a production wire-format path.

**Implementing a second hand-coded encoder** was not selected. The maintained BouncyCastle-backed ports already exist per ADR 0016 §5; building another manual DER path would duplicate the flagged violation instead of resolving it.

## Related ADRs

* [ADR 0016](0016-refine-certification-authority-lifecycle-and-identity.md) — mandates serialization delegation for TBS DER building (ADR 0016 §5). This ADR wires that direction into the issuance path.
* [ADR 0014](0014-domain-purity-and-infrastructure-restructuring.md) — domain purity intent; moving hand-coded DER out of `trust-engine-x509-domain` follows it.
* [ADR 0018](0018-consolidate-csr-parsing-behind-wired-port.md) — precedent for consolidating wire-format behavior behind a wired infrastructure port.

## Related Requirements

This ADR marks no requirement complete. REQ-X509-CERT-ISSUANCE-001..011 remain `@partial` until the domain refactor is wired and semantically validated. The executable requirement is:

* [Certificate issuance](../../features/x509/certificate-issuance.feature)

## Evidence

### Snapshot

Verified at the current snapshot:

* `IssuanceService` (`trust-engine-x509-domain`, package `com.magrathea.trustengine.x509.certificate.issuance`) has three static methods `selfIssueRoot`, `issueIntermediate`, `issueEndEntity`; each calls `TbsCertificateDerBuilder.buildTbsCertificateDer(...)` then `signingService.sign(..., "SHA-256-with-ECDSA")` and returns `new IssuedCertificate(..., tbsCertDer, sig, ...)`.
* `TbsCertificateDerBuilder` lives in the same domain package, hand-codes DER tags/lengths, and is flagged `// @TODO: replace with proper DER parser/encoder`.
* `TbsCertificateStruct` (pure domain record) exists carrying `CaId issuer`, `CertificateId serial`, `subject`, `notBefore`/`notAfter`, `byte[] subjectPublicKeyInfo`, `List<ExtensionSpec> extensions`.
* `TbsDerEncoderPort` (`trust-engine-x509-application`) exists: `Mono<byte[]> encodeTbsDer(TbsCertificateStruct)`.
* `BouncyCastleTbsDerEncoder` (`trust-engine-x509-infrastructure`) implements the port using BC ASN.1 primitives per ADR 0016 §5 — currently unwired.
* `CertificateDerEncoder` (application) and `BouncyCastleCertificateDerEncoder` (infrastructure) exist for final certificate encoding.
* `IssuanceServiceSpec` (javaspec) exists in `trust-engine-x509-domain`.

This evidence reflects the current unrefactored state; no implementation of this ADR's decision exists yet, so the issuance requirements remain `@partial`.
