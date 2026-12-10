# BL-PKI-M2-KMS-NONCE-DIRECTORY-DOMAIN-CLEANUP-20261020-001

## Outcome

Removed an obsolete, unused KMS-domain representation of a nonce-authority directory basename. Filesystem namespace construction is an infrastructure responsibility. This is a code-ownership cleanup only: no Gherkin, requirement tags, runtime behavior, or requirement status changed.

## Requirement trace and classification

- **Requirement:** `REQ-KMS-ENCRYPTION-005`, `features/kms/key-encryption.feature`, Nonce Authority v1 namespace and recovery scenario outline.
- **Relevant contract:** the active directory name is `nonce-authority-<digest>.v1`, with the `NONCE-AUTHORITY-DIR-V1` domain separator; former branded `MAGNONCE` names are rejected as unsupported input.
- **Removed types:** domain record `NonceDirectoryBasename` and its JavaSpec. The record implemented path naming and SHA-256/hex formatting, had no production Java callers, and represented the obsolete `MAGNONCE-DIR-V1` namespace. The spec's claimed case-21 trace therefore did not match the current Gherkin contract.
- **Current owner:** `NonceAuthoritySerializer` in KMS infrastructure constructs and validates the active and former-branded names for `RestrictedLocalNonceAuthorityAdapter`. The active KMS scenario outline exercises that adapter. Historical dataset/incident artifacts were left untouched.

## RED / GREEN evidence

- **RED:** a new ArchUnit rule failed on `NonceDirectoryBasename` in `com.magrathea.trustengine.kms.encryption`, identifying filesystem directory naming in the domain.
- **GREEN:** removed the unreferenced domain record and stale JavaSpec. Added an empty-safe architecture guard prohibiting that legacy type from returning to the KMS domain.

## Verification

- `mvn -B -pl trust-engine-kms-domain clean test`: **BUILD SUCCESS**, 97 JavaSpec examples, 0 failures/errors.
- `mvn -B -pl trust-engine-architecture-tests -am test -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false`: **BUILD SUCCESS**, 11 architecture rules, 0 failures.
- `mvn -B -Ppartial-acceptance -pl trust-engine-kms-acceptance-tests -am test`: **BUILD SUCCESS**. The partial report records `KmsNonceAllocationPartialScenario`: 37 passed, 0 failed, 0 undefined, 11 errors, 21 filtered. The current scenario-outline case 21 is not among the reported errors; the existing errors include a null scenario-driver state in early examples and the exhaustion scenario. Those results remain partial observations, not promotion evidence.
- No feature text or tag changed. The broader acceptance profile still reports the pre-existing D-019 glue/undefined observations; no requirement is promoted.

## Remaining work

This does not resolve D-008. X.509 CRL/OCSP output construction and other domain-boundary findings remain open. The full-domain inventory and final full-reactor audit are still outstanding.
