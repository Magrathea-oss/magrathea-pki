# M2 X.509 Certificate-Profile Identity Digest Boundary

## Outcome

**`@implemented-and-validated` — architectural boundary only; no requirement status changed.** The v1 content-addressed profile ID remains byte-for-byte compatible. `CertificateProfileId` remains the domain identity value. The canonical-JSON/digest/ID tuple is now an application projection (`CertificateProfileIdentity`); `CertificateProfileIdentityPort` is the application boundary, and infrastructure `Sha256CertificateProfileIdentityAdapter` derives SHA-256 over the canonical JSON's UTF-8 bytes and constructs the existing `x509-profile-v1-sha256-<lowercase-hex>` identifier. `SnakeYamlCertificateProfileAdmissionAdapter` and `ListCertificateProfilesUseCase` delegate derivation through that port.

This is a boundary cleanup, not a claim that profile serialization or domain purity is complete. Canonical JSON is still produced through `CertificateProfileEncoderPort` / `JacksonCertificateProfileEncoder`. No Gherkin text or requirement tags/statuses were changed.

## Requirement and decision trace

- `docs/adr/0014-domain-purity-and-infrastructure-restructuring.md` normatively prohibits cryptographic digest computation in domain code.
- `docs/adr/0017-certificate-profile-lifecycle-aggregate.md` keeps `CertificateProfileId` as the content-addressed revision identity and documents canonical JSON and identity derivation as delegated concerns.
- Existing executable behavior is traced to `features/x509/certificate-profile-integrity.feature` (notably `REQ-X509-PROFILE-INTEGRITY-001` and `-015`) and `features/x509/subject-public-key-profile-taxonomy.feature`.
- SHA-256 of the unchanged feature files: `certificate-profile-integrity.feature` `98963006f24ef71f9ba96667a4f9b660541d7c3e1c1567507c9926fd603690ba`; `subject-public-key-profile-taxonomy.feature` `01959b6e627a56c097b0106cf6ae9cc033ae6049b4de212c3c1a9d525dc40ae6`.

## RED evidence

Added `domain_no_cryptographic_digest` to `ArchitectureRulesTest` before moving production code. The scoped run failed as expected: **16 rules, 1 failure**, with two reported calls from domain `CertificateProfileIdentity.sha256Hex` to `MessageDigest.getInstance` and `MessageDigest.digest`.

- Log: `/tmp/pki-profile-digest-architecture-red.log`
- SHA-256: `a125a5dbbebac05eb78e3a4459c8f40bb5a9f83ad257cf27f67c908f655ed641`

The first focused compile after deleting the domain JavaSpec encountered stale generated JavaSpec support in `trust-engine-x509-domain/target`; cleaning that module removed the obsolete generated support. This was a build-output artifact, not a production/test behavior failure.

## GREEN evidence

After `mvn -B -pl trust-engine-x509-domain clean`, the focused reactor command passed:

```text
mvn -B -pl trust-engine-x509-acceptance-tests,trust-engine-architecture-tests -am test \
  -Dtest=X509CertificateProfileIntegrityCucumberTest,X509SubjectPublicKeyProfileTaxonomyCucumberTest,ArchitectureRulesTest \
  -Dsurefire.failIfNoSpecifiedTests=false
```

- Profile-integrity: **26 scenarios / 131 steps passed**.
- Subject-public-key taxonomy: **9 scenarios / 47 steps passed**.
- Architecture: **17 tests/rules, 0 failures/errors/skips**.
- Log: `/tmp/pki-profile-digest-boundary-green.log`
- SHA-256: `c4804d3b79912541dd4d646a1dd0e14198c75822ff407be3c74dbfd274c77360`

The KMS acceptance profile also passed after the slice: **891 Surefire executions, 0 failures/errors, 612 skipped**. Log `/tmp/pki-kms-acceptance-20261020-profile-digest.log`, SHA-256 `dc31cf6879b5019da155331055c81090b14b19f17c9b1745013174b5ccb99569`.

Full repository validation after the production changes:

```text
mvn -B test -DskipITs=false
```

All **23 reactor projects** succeeded. Log `/tmp/pki-full-maven-20261020-profile-digest.log`, SHA-256 `90f1ca25457f51ad9eeb5740e0af4c3f36e8ee6e62bf73ac49457d6e72c68f19`. The full reactor included the **17 passing architecture rules** and the affected X.509 acceptance runners.

## Component disposition

| Component | Classification / owner | Disposition |
|---|---|---|
| `CertificateProfileId` | X.509 domain value object | Retained; complete v1 ID grammar unchanged. |
| `CertificateProfileIdentity` | Application projection / immutable protocol document | Moved from X.509 domain; it no longer computes or validates a digest by re-hashing canonical JSON. |
| `CertificateProfileIdentityPort` | Application port | Added for content identity derivation. |
| `Sha256CertificateProfileIdentityAdapter` | X.509 infrastructure adapter | Added; owns UTF-8 conversion, SHA-256, lowercase hex formatting, and v1 ID construction. |
| `SnakeYamlCertificateProfileAdmissionAdapter`, `ListCertificateProfilesUseCase` | Infrastructure adapter / application use case | Delegate identity derivation through the port. |

The architecture suite now prevents cryptographic digest calls from domain packages and prevents the X.509 `CertificateProfileIdentity` protocol projection from returning to the domain. Remaining domain byte/wire-format concerns, manual infrastructure codecs, and the broader component/requirement audit remain open; this receipt does not close them.
