# ADR 0018 — Consolidate CSR parsing behind the wired port

## Status

Accepted.

Decision lifecycle status: `Accepted`.

Implementation status: `@partial` — slice 1 and slice 2 are complete; step 3 (removal of the reactive-parallel path) and step 4 (removal of the legacy `CsrParser`) remain pending.

## Context

The codebase currently contains three CSR parsing paths that duplicate the same boundary intent:

1. **WIRED path (authoritative).** `CsrParsingPort -> JcaCsrParserAdapter` is an infrastructure synchronous adapter using BouncyCastle `PKCS10CertificationRequest`; it produces a complete `CertificateSigningRequest` domain intent. It is wired in `CsrCucumberConfiguration` and consumed by `CertificateCsrSteps`. This is the only path wired to the acceptance boundary.

2. **LEGACY path.** `CsrParser` is a DER parser living in `trust-engine-x509-domain`. It is no longer wired as a bean nor used by `BouncyCastleCsrParser`; after slice 2 it has zero uses in code — the only remaining reference is the legacy-ignore for `CsrParser` in `ArchitectureRulesTest`. It is dead code pending removal in step 4.

3. **REACTIVE PARALLEL path.** `CsrParserPort` (application port returning `Mono<CsrParseResult>`), `BouncyCastleCsrParser` (infrastructure adapter), and the reduced `CsrParseRequest`/`CsrParseResult` records in the domain. `BouncyCastleCsrParser` implements `CsrParserPort` using only the reactive types and is independent of the legacy `CsrParser`. This path is not wired to acceptance and is dead code pending removal in step 3.

`JcaCsrParserAdapter` and `JcaCsrValidatorAdapter` have no dependencies on the legacy domain classes. The legacy `CsrValidator` remains in the domain with its specification.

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

Follow-up work (planned):

1. (Step 2, DONE — see Decision) Step definitions and `CsrCucumberConfiguration` use `CsrParsingPort -> JcaCsrParserAdapter` exclusively. The legacy import `x509.certificate.csr.CsrParser` and the `@Bean CsrParser csrParser()` were removed from the configuration, and `CsrParserSpec` was deleted.

2. (Step 3, pending) Remove the reactive-parallel path (`CsrParserPort`, `BouncyCastleCsrParser`, `CsrParseRequest`/`CsrParseResult`). `BouncyCastleCsrParser` is already self-contained, so its removal is independent of step 4.

3. (Step 4, pending) Update `ArchitectureRulesTest` to remove the legacy-ignore for `CsrParser`, then delete `CsrParser.java` in `trust-engine-x509-domain`. FACT CORRECTION: an earlier version of this ADR claimed `BouncyCastleCsrParser` depends on the legacy `CsrParser` and must be refactored to be self-contained before the legacy parser is deleted. That is wrong. `BouncyCastleCsrParser` implements `CsrParserPort` using only the reactive types (`CsrParseRequest`/`CsrParseResult`) and has no import of `x509.certificate.csr.CsrParser` (grep-verified). The reactive path is fully independent of the legacy parser, so no refactor of `BouncyCastleCsrParser` is required.

## Related ADRs

* [ADR 0016](0016-refine-certification-authority-lifecycle-and-identity.md) — mandates serialization delegation for TBS DER and CSR parsing; this ADR implements that direction for the CSR boundary.
* [ADR 0014](0014-domain-purity-and-infrastructure-restructuring.md) — domain purity intent; removing wire-format code from `trust-engine-x509-domain` follows it.

## Related Requirements

This ADR marks no requirement complete. The consolidated wired CSR-parsing path is implemented `@partial` (slice 1 and slice 2 complete; step 3 and step 4 pending); the legacy and reactive-parallel CSR paths remain `@planned-removal`.
