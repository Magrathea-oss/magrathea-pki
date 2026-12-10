# M2 X.509 CA-Hierarchy Fake-Behavior Stop

## Typed outcome

**`DOMAIN_MODEL_INCONSISTENCY` — production behavior is incomplete and the current acceptance assertions overstate it.** No production implementation is changed in this stop. Four declarations are reclassified from `@implemented-and-validated` to `@partial`: `REQ-X509-CA-HIERARCHY-001`, `-002`, `-007`, and `-008`. Requirement text is unchanged. Scenarios `-003` through `-006` retain their current status pending a separate validation audit.

## Concrete evidence

- `CaHierarchyService.createRootCa` and `createIntermediateCa` fabricate an all-zero EC point, call `Instant.now()` directly, coordinate signing/encoding, and store through a repository interface in the domain. Intermediate success is represented by `null` error.
- `CreateRootCaUseCase`/`CreateIntermediateCaUseCase` pass repository, signing, and TBS-encoding responsibilities into that domain service.
- The CA-hierarchy Cucumber configuration supplies a `SigningService` that returns a fixed DER-shaped byte array; it performs no cryptographic signing.
- Acceptance glue does not establish the stated guarantees: the root “self-signed” step checks `subject == issuer`; the root signing step compares key-handle strings; the intermediate signing step checks only non-null; the cross-certificate “verification” step checks only non-null signatures; and the renewal “same public key” step compares key handles rather than public-key bytes.
- `CrossCertifyUseCase` extracts public keys from `new byte[0]` by returning a hardcoded placeholder EC SubjectPublicKeyInfo. `RenewCaCertificateUseCase` does the same, returns a newly constructed result without updating the repository, and relies on the same stubbed signer.

The pre-correction feature SHA-256 was `bfe48e1038b84e12c8eb820a12bd341b1b739ceb75290d422aa3e83a52cafe41`. The existing runner's **8 scenarios / 78 steps passed** in the full reactor, but those outcomes are not evidence of actual key-pair binding, signature verification, public-key continuity, or persisted renewal.

## Ownership and dependencies

`CaHierarchyService` is application orchestration, not a domain service: it accesses a repository, reads wall-clock time, composes issuance, and invokes signing. The CA repository and cryptographic/encoding ports need application-layer ownership and infrastructure implementations. PKI must obtain/use CA key material only through a PKI-owned Key Management ACL. The current command carries a `KeyHandle` but no public key; no production ACL operation in this path supplies the matching public key. The current repository has no validated renewal/update contract.

Before implementing real root/intermediate issuance, cross-certification, and renewal, decide and record:

1. the PKI-owned contract for obtaining the public SubjectPublicKeyInfo bound to a KMS `KeyHandle` and for signing through Key Management, including trusted actor identity;
2. the CA hierarchy's identity, consistency boundary, and repository/update semantics for cross-certification and renewal; and
3. the infrastructure certificate-document encoding/verification boundary and its semantic crash/consistency tests.

These dependencies prevent a safe production replacement without guessing. Do not delete the behavior-backed query and parent-rejection behavior while replacing the current service; the replacement must pass the same scenarios with real key/public-key binding, signature verification, stored hierarchy relationships, and renewal persistence.

## Status correction

The four changed scenarios remain in the same Gherkin feature and keep their original requirement wording. Their `@partial` tags record that current placeholder/hardcoded/test-double evidence is not complete support. The default Cucumber runner now selects `@implemented-and-validated`; generated ADR 0022 partial runner `X509CertificateCaHierarchyPartialScenario` selects the four partial scenarios from the same feature/glue. A green partial-profile observation does not promote these declarations. No API/runtime endpoint is wired as part of this stop.

## Fresh post-correction verification

- Corrected feature SHA-256: `c77ca9ca28fa964460e275aad1e97e1faa09165a1e0bb9217cc3f555fb7b6fef`.
- Focused default CA runner: **4 scenarios / 35 steps passed**; the four `@partial` scenarios are excluded by the default tag filter. Log `/tmp/pki-ca-hierarchy-default-after-status.log`.
- Focused `@partial` runner: **4 scenarios / 43 steps passed**. This is a test-double-backed observation only, not evidence of the promised cryptographic or persistence semantics. Log `/tmp/pki-ca-hierarchy-partial-after-status.log`.
- Full partial-acceptance profile command `mvn -B -P partial-acceptance -pl trust-engine-kms-acceptance-tests,trust-engine-x509-acceptance-tests -am test` exited 0. Report totals: **109 passed, 0 failed, 364 undefined, 11 errors, 528 filtered**. The new CA partial runner observed **4/4 scenarios and 43/43 steps**; the existing KMS nonce-allocation runner still has 11 errors from a null scenario driver. Undefined steps remain an observability gap. Log `/tmp/pki-partial-acceptance-20261020-ca-hierarchy.log` SHA-256 `0c47ecbac09ee123a57f96cdec4f603aedca85c77727d06422391e2175ce3090`; report `/tmp/pki-partial-acceptance-report-20261020-ca-hierarchy.txt` SHA-256 `0f6c584288c168ab2462012a09941d1bbddca2a62d18781dfd0745683e7cd340`.
- Full root `mvn -B test -DskipITs=false` passed all 23 reactor projects. Evidence `/tmp/pki-full-maven-20261020-ca-hierarchy.log`, SHA-256 `c7489ce7107f2947a1faa63798e804c4c50f83ceeed32ee9fd78861e05dde173`; it reports 63 KMS-domain and 309 X.509-domain JavaSpec tests, 18 architecture rules, and the default CA runner at 4/4 scenarios / 35/35 steps.
- The fresh requirement matrix still has 193 unique IDs / 203 definitions / 454 cases. Default-reactor evidence covers 123 definitions; 54 are tag-excluded and 26 have no runner. Six `@implemented-and-validated` IDs still lack execution evidence. There are 44 declared suites (21 generated partial-mode suites); none are dormant. The unique-ID status totals are 98 implemented, 69 partial, 8 not implemented, 14 placeholders, and 4 absent; scenario-definition totals differ because some IDs have multiple definitions.
- `scripts/generate-partial-runners.py --verify` passed with 21 current runners and no stale/missing files. `git diff --check` passed.
