# Baseline BL-PKI-X509-CSR-ISSUANCE-HONESTY-20260815-001

Initial intent: remediate the independent requirements-quality-review findings on the PKCS#10 CSR-handling feature — lower two overclaiming scenario statuses to `@partial` and fix one dishonest test fixture — so declared status never overclaims the semantic evidence actually verified.

## Acceptance criteria

- AC-1: scenario `REQ-X509-CSR-HANDLING-001` tag line becomes `@functional-requirement @partial @req-x509-csr-handling-001` (was `@implemented-and-validated`); the `@functional-requirement` and `@req-x509-csr-handling-001` tags are unchanged.
- AC-2: scenario `REQ-X509-CSR-HANDLING-007` tag line becomes `@functional-requirement @partial @req-x509-csr-handling-007` (was `@implemented-and-validated`); the `@functional-requirement` and `@req-x509-csr-handling-007` tags are unchanged.
- AC-3: all other scenario tags in the file are untouched: 002, 003, 005, 006, 008 remain `@implemented-and-validated`; scenario 004 stays `@implemented-and-validated` after the fixture correction below.
- AC-4: no other feature file changes; issuance and other features unchanged.
- AC-5: the feature diff contains exactly the two tag-line changes above and nothing else.
- AC-6 (CSR-004 fixture fix): in `trust-engine-x509-acceptance-tests/.../certificate/csr/CertificateCsrSteps.java`, `replaceSignatureAlgorithmInDer` now uses the real RSA-SHA256 (sha256WithRSAEncryption) OID `1.2.840.113549.1.1.11` instead of the bogus `1.2.840.113549.1.1.999`; the parser maps it to UNKNOWN and rejects with `UNSUPPORTED_ALGORITHM`. Scenario REQ-X509-CSR-HANDLING-004 stays `@implemented-and-validated` with a fresh green run (5/5 steps, typed reason `UNSUPPORTED_ALGORITHM`).

## Quality constraints

Status tags must be honest. `@implemented-and-validated` requires current pinned semantic evidence for every named behavior. A scenario that names an outcome but does not actually assert or execute it must be lowered to `@partial`; it must not remain `@implemented-and-validated`.

## Exclusions

No production code, javaspec, or runner changes. No scenario text changes. The only glue change is the bounded CSR-004 fixture OID correction above. No status changes outside scenarios 001 and 007.

## Approved scope

Two scenario status-tag corrections in `features/x509/csr-handling.feature` plus this baseline rationale document only.

## Review findings addressed

- `CSR-004-FIXTURE-MISMATCH`: scenario `REQ-X509-CSR-HANDLING-004` previously built the unsupported-algorithm fixture with a nonexistent OID `1.2.840.113549.1.1.999`. The glue now claims the real RSA-SHA256 identifier `1.2.840.113549.1.1.11`, so the rejection test exercises the stated requirement honestly.

- `CSR-001-ASSERTION-GAP`: scenario `REQ-X509-CSR-HANDLING-001` asserts that the parsed CSR attributes *include* the `CertificationRequestPractices` extension, but does not verify the named extension's value/content. The declared `@implemented-and-validated` status therefore overclaims the verified behavior; honest status is `@partial`.
- `CSR-007-INTEGRITY-GATE-NOT-EXECUTED`: scenario `REQ-X509-CSR-HANDLING-007` declares that the certificate profile *passes the integrity gate*, but the profile integrity gate is not actually executed or verified by the scenario. The declared `@implemented-and-validated` status therefore overclaims the verified behavior; honest status is `@partial`.

## Result

Both scenarios are lowered to `@partial` and retain their `@functional-requirement` classification and stable `@req-x509-csr-handling-N` IDs. They are honest partials: the named behavior exists but the full semantic outcome is not yet validated.
