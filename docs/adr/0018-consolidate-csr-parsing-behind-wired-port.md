# ADR 0018 — Consolidate CSR parsing behind the wired port

## Status

Accepted.

Decision lifecycle status: `Accepted`.

Implementation status: `@partial` — slice 1 is done (the redundant `ParseCsrUseCase` delegation is removed and the wired path is verified); step 2 (exclusive wiring of `CsrParsingPort -> JcaCsrParserAdapter` in step definitions and configuration) is in progress.

## Context

The codebase currently contains three CSR parsing paths that duplicate the same boundary intent:

1. **WIRED path (authoritative).** `CsrParsingPort -> JcaCsrParserAdapter` is an infrastructure synchronous adapter using BouncyCastle `PKCS10CertificationRequest`; it produces a complete `CertificateSigningRequest` domain intent. It is wired in `CsrCucumberConfiguration` and consumed by `CertificateCsrSteps`. This is the only path wired to the acceptance boundary.

2. **LEGACY path.** `CsrParser` is a DER parser living in `trust-engine-x509-domain`. It is still wired as `@Bean CsrParser csrParser()` in `CsrCucumberConfiguration` and is used by `BouncyCastleCsrParser` (a reactive adapter). It is not dead code: its removal requires refactoring the reactive adapter to be self-contained.

3. **REACTIVE PARALLEL path.** `CsrParserPort` (application port returning `Mono<CsrParseResult>`), `BouncyCastleCsrParser` (self-contained infrastructure adapter), and the reduced `CsrParseRequest`/`CsrParseResult` records in the domain. This path is not wired to acceptance and is dead code.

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

## Consequences

Follow-up work (in progress and planned):

1. (Step 2, in progress) Step definitions and `CsrCucumberConfiguration` use `CsrParsingPort -> JcaCsrParserAdapter` exclusively. Remove the legacy import `x509.certificate.csr.CsrParser` from the configuration (the `@Bean csrParser()` exists), and remove `CsrParserSpec`.

2. (Step 3) Remove the reactive-parallel path (`CsrParserPort`, `BouncyCastleCsrParser`, `CsrParseRequest`/`CsrParseResult`).

3. (Step 4) Update `ArchitectureRulesTest` to remove the legacy-ignore for `CsrParser`, leaving `trust-engine-x509-domain` free of wire-format/serialization code. Because `BouncyCastleCsrParser` still depends on the legacy `CsrParser`, it must be refactored to be self-contained before the legacy parser is deleted.

## Related ADRs

* [ADR 0016](0016-refine-certification-authority-lifecycle-and-identity.md) — mandates serialization delegation for TBS DER and CSR parsing; this ADR implements that direction for the CSR boundary.
* [ADR 0014](0014-domain-purity-and-infrastructure-restructuring.md) — domain purity intent; removing wire-format code from `trust-engine-x509-domain` follows it.

## Related Requirements

This ADR marks no requirement complete. The consolidated wired CSR-parsing path is implemented `@partial` (slice 1 done, step 2 in progress); the legacy and reactive-parallel CSR paths remain `@planned-removal`.
