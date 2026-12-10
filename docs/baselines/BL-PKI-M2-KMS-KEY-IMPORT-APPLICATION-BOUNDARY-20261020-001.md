# M2 KMS Key-Import Application Boundary

## Outcome

**Boundary relocation validated; feature declarations and statuses are unchanged.** Key-import commands, parse outcomes/errors, and parser/repository ports now belong to `trust-engine-kms-application`; `ImportKeyUseCase` coordinates parsing, custody storage, and audit. `JcaKeyImportAdapter` owns PKCS#8 PEM/DER inspection, and `InMemoryKeyImportRepository` remains an infrastructure adapter. The former key-import orchestration/contract types and their JavaSpecs were removed from `trust-engine-kms-domain`.

## Requirement trace and behavior review

The unchanged executable source is `features/kms/key-import.feature` (SHA-256 `675add2031b5083d459bf4ebbf04ce3154df487f82c6ff938f8f65b1a31f4455`). Matrix evidence retains the existing statuses: `REQ-KMS-KEY-IMPORT-003`, `-004`, and `-005` are executed; `-001`, `-002`, and `-006` remain placeholders/tag-excluded. The executed runner covers PEM success metadata and audit, unsupported-algorithm failure without storage/audit, and malformed PEM/DER failures without storage.

Compared with the removed `KeyImportService`, the relocated use case preserves the minimum eight-byte structure gate and typed `MalformedKeyStructure("Invalid PKCS#8 structure")`; parser failure mapping; nonblank caller identity validation; metadata algorithm/usages/label/ENABLED/IMPORTED/createdAt; repository storage of the original key material; and success-only `KEY_IMPORTED` audit after storage. No audit is emitted on typed parser failures. The existing Cucumber checks also verify the returned handle, timestamp presence, caller/handle audit binding, and no imported key on errors. No new behavior or requirement promotion is claimed.

A dedicated pre-production RED capture was not preserved for this architecture-only relocation. Existing story scenarios were already requirements for the same externally visible behavior; the architecture guard and fresh post-relocation executions are evidence of the new ownership boundary and preserved behavior, not a newly introduced behavior trajectory.

## Validation evidence

- Focused clean-domain key-import Cucumber command passed after clearing stale `trust-engine-kms-domain/target` output:
  `mvn -B -pl trust-engine-kms-acceptance-tests -am test -Dtest=KmsKeyImportCucumberTest -Dsurefire.failIfNoSpecifiedTests=false`.
- Fresh full KMS acceptance: **891 Surefire executions, 0 failures/errors, 612 skipped**; the key-import runner executed **3 scenarios / 23 steps**. Log `/tmp/pki-kms-acceptance-20261020-profile-digest.log`, SHA-256 `dc31cf6879b5019da155331055c81090b14b19f17c9b1745013174b5ccb99569`.
- Architecture guard `key_import_application_contracts_are_not_domain_types` passes in the **17-rule** `ArchitectureRulesTest` run.
- Full `mvn -B test -DskipITs=false` passed all **23 reactor projects** after relocation and subsequent boundary changes. Log `/tmp/pki-full-maven-20261020-profile-digest.log`, SHA-256 `90f1ca25457f51ad9eeb5740e0af4c3f36e8ee6e62bf73ac49457d6e72c68f19`.

## Remaining scope

This receipt does not validate placeholder RSA-2048/RSA-4096 import requirements, persistent production key-import storage, or deployment/runtime assembly. The JavaSpec removal reflects that parsing, persistence, and orchestration were not pure domain behavior; the existing Gherkin remains the acceptance source.
