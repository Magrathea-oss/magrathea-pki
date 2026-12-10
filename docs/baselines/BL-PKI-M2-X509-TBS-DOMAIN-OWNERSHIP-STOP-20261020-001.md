# PKI M2 X.509 TBS-Domain Ownership Stop

## Typed outcome

**`DOMAIN_MODEL_INCONSISTENCY` — the current issuance design contradicts the repository's domain-purity contract.** No issuance code, feature text, or requirement status is changed by this stop.

## User-approved design resolution (2026-10-21)

The user approved the semantic CA/certificate model, application issuance orchestration, PKI-owned Key Management ACL with opaque key reference and SPKI binding, infrastructure DER/signing adapters, and durable per-CA serial allocator recorded as D-M2-02 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001`. This resolves the human-decision gate. A later slice moved direct `CertificateIssuanceUseCase` coordination behind application ports (receipt `BL-PKI-M2-X509-ISSUANCE-APPLICATION-PORTS-20261024-001`), but the redesign and ADR 0020 reconciliation remain incomplete. The source findings below are dated evidence of remaining gaps, not a claim that the accepted design is fully wired.

## Requirement and decision trace

The findings concern the X.509 issuance workflow in `features/x509/certificate-issuance.feature`, including `REQ-X509-CERT-ISSUANCE-001/002/003/011`, and the accepted DER boundary in ADR 0020. They also apply the explicit `AGENTS.md` rules: a domain module contains no `byte[]`, serialization concerns, cryptographic-provider integration, persistence, or application orchestration; PKI obtains key operations only through a PKI-owned Key Management ACL.

ADR 0020 correctly delegates DER construction to BouncyCastle infrastructure, but its claim that the current issuance domain is pure is not supported by the current source shape. The `TbsCertificateStruct` document itself contains an SPKI `byte[]`, and related request, result, ports, and service leave protocol bytes and signing in the domain. This conflict must be reconciled before moving only one carrier or declaring the issuance boundary complete.

## Concrete source evidence

The reproducible scan is `/tmp/pki-domain-boundary-source-scan-20261020.txt`, SHA-256 `9d313e3e239659e1e780584d697ec5a108ed43d25dbb0cac290103aafbe1a2b2`. In `trust-engine-x509-domain` it reports:

- `TbsCertificateStruct` carries `byte[] subjectPublicKeyInfo` and retains a `// @TODO: replace with proper FORMAT parser/encoder` comment.
- `IssuanceRequest` carries `byte[] subjectPublicKey`; `IssuedCertificate` carries `byte[] signature` and a `TbsCertificateStruct`.
- Domain `TbsDerEncoder` returns `byte[]`; domain `SigningService` accepts TBS DER bytes and returns signature bytes.
- At this 2026-10-20 source snapshot, domain `IssuanceService` built the TBS structure, called those encoding/signing ports, and constructed `IssuedCertificate`; application `CertificateIssuanceUseCase` resolved a profile and delegated that orchestration to the domain service. The direct use case was later moved to application coordination, but domain orchestration remains in other CA paths.
- Domain `CaEntry` retains `IssuedCertificate`, so moving only the TBS record would either make domain depend on application or leave protocol bytes in another domain result.
- `CaHierarchyService` still creates fabricated all-zero EC public-key byte arrays; this is separately covered by `BL-PKI-M2-X509-CA-HIERARCHY-FAKE-BEHAVIOR-STOP-20261020-001.md`.

The same scan is a 2026-10-20 snapshot of non-issuance work: `CrlService` and `OcspService` manually build textual response payloads and sign byte arrays; `CrlService` then read the wall clock; KMS domain values included prehashed digest, signing fingerprint, DER signature bytes, and UTF-8 byte-limit checks; `SubjectTemplate` computed UTF-8 bytes for ADR 0001. The CRL wall-clock read and X.509 subject-template byte check have since moved to their approved boundaries. D-M2-03 resolves CRL/OCSP design, while standards-based implementation remains pending; the KMS UTF-8 and wire-format items remain open. These scan findings are not claims that the components are complete or compliant.

## Why a boundary redesign is still required

A mechanical relocation of `TbsCertificateStruct` cannot preserve the current domain aggregate shape because `CaEntry` and `IssuedCertificate` are coupled to the protocol document and signature bytes. The user-approved semantic CA/certificate model and application issuance path are recorded as D-M2-02; they must now be implemented while preserving the distinction between domain policy (such as approved CA constraints) and application orchestration (profile lookup, ACL key resolution, encoding, signing, and artifact persistence).

Implement the approved redesign by establishing:

1. Semantic CA state and issued-certificate metadata independently of DER, SPKI, and signature byte arrays.
2. Application command/result and adapter contracts for SPKI bound to the opaque key reference, TBS/certificate DER encoding, and signing through the PKI-owned Key Management ACL.
3. The accepted durable, atomic, monotonic per-CA serial allocator without value reuse; preserve RFC 5280 positivity, issuer-scoped uniqueness, and the 20-octet maximum.
4. Production-path Gherkin evidence for real key/public-key binding, signature verification, typed failures, and preserved observable behavior.
5. ADR 0020 reconciliation so immutable protocol documents and cryptographic operations leave the domain while its accepted DER adapter direction is retained.

These decisions must not weaken the existing proof matrix or promote placeholder/test-double behavior. Keep the current CA requirements `001`, `002`, `007`, and `008` partial until real key binding, verified signatures, and persistent renewal are evidenced. Keep CRL/OCSP statuses partial pending their separate semantics decision.

## Follow-up implementation slice (2026-10-21)

`CertificateId` now rejects positive serial values requiring more than RFC 5280's 20 content octets. The spec-first boundary and verification are recorded in `BL-PKI-M2-X509-CERTIFICATE-ID-SERIAL-LIMIT-20261021-001`. This implements only the numeric range invariant; issuer-scoped allocation, uniqueness, durability, monotonicity, and non-reuse remain pending, as do the issuance application/ACL/DER/signing boundaries. No issuance requirement status is promoted.

## Historical verification context (2026-10-20)

- `mvn -B test -DskipITs=false` passed all 23 reactor projects after the CA explicit-time slice; log `/tmp/pki-full-maven-20261020-final-domain-time.log`, SHA-256 `278e9d8681d524d3a40204e7b42abd3cad676a772b5c7b88cb47ab749e6f46af`.
- At that snapshot, architecture verification passed **23 tests**; the rules covered framework/library and selected type boundaries but did not enforce absence of `byte[]` or cryptographic ports across every domain type.
- The final source inventory and requirement matrix are separate evidence. The successful build is not evidence of full domain purity.
- `git diff --check` passed after the full-reactor verification. No requirement tag or source behavior was changed by this stop.

## Source inventory and subsequent verification (2026-10-24)

Reproducible inventory: `/tmp/pki-x509-domain-boundary-inventory-20261024.txt`, SHA-256 `682c6d942d543db5c712d0e6891d3992b471357aed3b87d711c63493c5003415`.

- No `*Repository.java`, `*Store.java`, or `*Port.java` production files remain in either domain module. This filename scan does **not** establish that the domains contain no port contracts: X.509 domain interfaces `TbsDerEncoder` and `SigningService` remain protocol/cryptographic ports.
- A source scan of interface declarations found only those two X.509 domain ports; the other interface declarations are semantic unions/events/errors/decision types, including KMS `SigningSuccessPayload` as a terminal-result variant. This distinguishes the stale suffix-based repository inventory from actual domain contracts.
- Current X.509 issuance domain still carries `byte[]` in `TbsCertificateStruct.subjectPublicKeyInfo`, `IssuanceRequest.subjectPublicKey`, and `IssuedCertificate.signature`; `TbsDerEncoder.encodeTbsDer` returns DER bytes and `SigningService.sign` accepts/returns bytes. Domain `IssuanceService` still performs TBS encoding/signing for CA-hierarchy paths.
- A later direct-issuance slice moved `CertificateIssuanceUseCase` coordination to application `CertificateSigningCoordinator`, `TbsDerEncoderPort`, and `CertificateSigningPort` (receipt `BL-PKI-M2-X509-ISSUANCE-APPLICATION-PORTS-20261024-001`); the use case invokes `IssuanceService` only for pure structure-building/path-length helpers, and the returned `TbsCertificateStruct` remains byte-bearing. This does not remove domain orchestration from the remaining CA paths or the byte-bearing contracts. The synchronous bridge remains used by those other paths. `CaHierarchyService` also still constructs fabricated public-key arrays, as separately recorded in `BL-PKI-M2-X509-CA-HIERARCHY-FAKE-BEHAVIOR-STOP-20261020-001`.
- A source import scan found no Reactor/Spring, serialization-library, filesystem, database, JCA-crypto, or `MessageDigest` imports in the domain source; this narrower result does not override the byte-bearing and orchestration defects above.
- After the direct-issuance application-port slice, `mvn -B test -DskipITs=false` passed all 23 reactor projects; the X.509 domain passed 293/293 specifications and `ArchitectureRulesTest` passed 95/95 (`/tmp/pki-full-maven-20261024-issuance-app-ports.log`, SHA-256 `949bfd6da7cabfa3f968fec2319b1f7c0c9012362961c3495259f4134f43f625`). This verifies the slice and current build, not the approved D-M2-02 issuance redesign or X.509 domain purity. No feature tag or requirement status changed.

## Fresh source inventory after direct-issuance application-port slice (2026-10-24)

Reproducible scan: `/tmp/pki-domain-purity-inventory-20261024-post-issuance-ports.txt`, SHA-256 `4958523d8f08279379d765df0cc61af485c227845b620298ddb51add04487dae`.

- The two domain modules contain 78 KMS and 82 X.509 production Java files. The focused import scan found no Spring/Reactor, filesystem/NIO, JCA/crypto-provider, BouncyCastle, Jackson, or YAML imports in either domain. KMS domain has no raw byte/buffer fields or signatures.
- X.509 domain still exposes protocol bytes through `TbsCertificateStruct.subjectPublicKeyInfo`, `IssuanceRequest.subjectPublicKey`, `IssuedCertificate.signature`, `TbsDerEncoder`, and `SigningService`. `CaHierarchyService` still creates two fabricated public-key arrays. Domain `IssuanceService` still calls the encoding/signing interfaces for root/intermediate issuance.
- Direct `CertificateIssuanceUseCase` now uses `CertificateSigningCoordinator` and application-owned signing/encoding ports, while `CreateRootCaUseCase`, `CreateIntermediateCaUseCase`, `CrossCertifyUseCase`, and `RenewCaCertificateUseCase` still depend on domain issuance contracts and/or `IssuanceService`; cross-certification and renewal also retain fabricated byte inputs. Thus this is a partial path-specific migration, not complete application orchestration, real key/SPKI binding, or domain purity.
- The full-reactor result above and focused acceptance observations in `BL-PKI-M2-X509-ISSUANCE-APPLICATION-PORTS-20261024-001` do not promote any partial X.509 requirement. CA `001`, `002`, `007`, and `008` remain partial pending real key binding, verified signatures, and persistent renewal.
