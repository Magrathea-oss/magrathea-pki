# ADR 0018 — Consolidate CSR parsing behind the wired port

## Status

Accepted.

Decision lifecycle status: `Accepted`.

Implementation status: @implemented-and-validated — parsing-path consolidation complete; feature requirement statuses remain independent.

## Context

At the start of this decision, the codebase contained three CSR parsing paths that duplicated the same boundary intent:

1. **WIRED path (authoritative).** `CsrParsingPort -> JcaCsrParserAdapter` is an infrastructure synchronous adapter using BouncyCastle `PKCS10CertificationRequest`; it produces an application-owned `CertificateSigningRequest` protocol document. It is wired in `CsrCucumberConfiguration` and consumed by `CertificateCsrSteps`. This is the only path wired to the acceptance boundary.

2. **LEGACY path.** `CsrParser` is a DER parser living in `trust-engine-x509-domain`. It is no longer wired as a bean nor used by `BouncyCastleCsrParser`; after slice 2 it has zero uses in code — the only remaining reference is the legacy-ignore for `CsrParser` in `ArchitectureRulesTest`. It is dead code pending removal in step 4.

3. **REACTIVE PARALLEL path.** `CsrParserPort` (application port returning `Mono<CsrParseResult>`), `BouncyCastleCsrParser` (infrastructure adapter), and the reduced `CsrParseRequest`/`CsrParseResult` records in the domain. `BouncyCastleCsrParser` implements `CsrParserPort` using only the reactive types and is independent of the legacy `CsrParser`. This path is not wired to acceptance and is dead code pending removal in step 3.

`JcaCsrParserAdapter` and `JcaCsrValidatorAdapter` have no dependencies on the legacy domain classes. The former domain-only `CsrValidator` and its duplicate request/specification were subsequently removed under the CSR signature-validation boundary receipt.

## Decision

The wired path is the single authoritative CSR-parsing boundary. `ParseCsrUseCase` — the redundant delegation from `CsrParsingPort` toward the legacy `CsrParser` — is removed (slice 1).

Slice 1 verification:

```text
mvn -pl trust-engine-x509-application -am test-compile
```

BUILD SUCCESS. The earlier failure was a dependency-resolution issue caused by running without `-am`.

```text
mvn -pl trust-engine-x509-acceptance-tests -am test
```

139 tests, 0 failures, 0 errors.

Slice 2: `CsrCucumberConfiguration` now exposes only `csrParsingPort()` (`JcaCsrParserAdapter`). The legacy import `x509.certificate.csr.CsrParser` and the `@Bean CsrParser csrParser()` were removed from the configuration, and `CsrParserSpec` was deleted.

Slice 2 verification:

```text
mvn -q -pl trust-engine-x509-domain test
```

EXIT 0.

```text
mvn -q -pl trust-engine-x509-acceptance-tests -am test
```

EXIT 0 — 139 tests.

## Consequences

Implementation follow-up (completed):

1. (Step 2, DONE — see Decision) Step definitions and `CsrCucumberConfiguration` use `CsrParsingPort -> JcaCsrParserAdapter` exclusively. The legacy import `x509.certificate.csr.CsrParser` and the `@Bean CsrParser csrParser()` were removed from the configuration, and `CsrParserSpec` was deleted.

2. Step 3 (slice 3, done): reactive-parallel path removed — `CsrParserPort` (application), `BouncyCastleCsrParser` (infrastructure), `CsrParseRequest`/`CsrParseResult` (domain) deleted. Verified dead: `CsrParserPort` only implemented by `BouncyCastleCsrParser`, never wired (no `@Bean`); reactive types used only by those two. Reactor test-compile EXIT 0; acceptance `-am test` EXIT 0; domain test EXIT 0.

3. Step 4 (slice 4, done): `CsrParser` removed from `ArchitectureRulesTest` legacy-ignore (JAVA_IO_LEGACY and STRING_BUILDER_LEGACY patterns + because messages); `CsrParser.java` (domain) deleted (zero usages after slices 2/3). Architecture module `-am test` EXIT 0; full `mvn clean test` EXIT 0 (clean build required: a stale javaspec-generated `CsrParserSpecSupport` in target/generated-sources/javaspec still referenced `CsrParser`).

`trust-engine-x509-domain` is free of the legacy CSR wire-format parser; parsing is exclusively `CsrParsingPort -> JcaCsrParserAdapter`. CSR parse-result records now belong to the application boundary, infrastructure projects DNS SAN values with BouncyCastle, and the domain template service consumes semantic values only (receipt `BL-PKI-M2-X509-CSR-PROTOCOL-DOCUMENT-AND-SAN-BOUNDARY-20261020-001`). CSR signature validation is delegated through its application use case to JCA infrastructure; the misleading domain validator is removed (receipt `BL-PKI-M2-X509-CSR-SIGNATURE-VALIDATION-BOUNDARY-20261020-001`).

## Related ADRs

* [ADR 0016](0016-refine-certification-authority-lifecycle-and-identity.md) — mandates serialization delegation for TBS DER and CSR parsing; this ADR implements that direction for the CSR boundary.
* [ADR 0014](0014-domain-purity-and-infrastructure-restructuring.md) — domain purity intent; removing wire-format code from `trust-engine-x509-domain` follows it.

## Related Requirements

This ADR marks the CSR-parsing consolidation complete. The wired `CsrParsingPort -> JcaCsrParserAdapter` boundary is `@implemented-and-validated`; this architectural status does not promote feature requirements `REQ-X509-CSR-HANDLING-001` or `-007`, which remain `@partial`. The legacy `CsrParser` and reactive-parallel path (`CsrParserPort`/`BouncyCastleCsrParser`/`CsrParseRequest`/`CsrParseResult`) were removed in slices 3–4. CSR signature validation and protocol-document placement are recorded in the linked M2 boundary receipts.
