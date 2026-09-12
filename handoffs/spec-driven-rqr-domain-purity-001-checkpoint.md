# spec-driven checkpoint — RQR-DOMAIN-PURITY-001 (Stage 1)

Status: REVIEW_REQUIRED — blocker DELEGATION_BUDGET_REACHED (requests=24, toolCalls=22).

## This delegation (resume) completed
- `IssuanceServiceSpec.java` updated:
  - Added imports for nested semantic value types:
    `ExtensionValue.BasicConstraintsValue`, `ExtensionValue.KeyUsageValue`,
    `ExtensionValue.ExtendedKeyUsageValue`.
  - `MarkerTbsDerEncoder` double trimmed to only `encodeTbsDer`.
  - `it_builds_tbs_struct_from_request_profile_and_issuer`: 3-arg `buildTbsStruct(request, profile, ROOT_CA_SUBJECT)`.
  - `it_builds_semantic_extension_specs`: 3-arg `buildTbsStruct`; asserts semantic
    `BasicConstraintsValue(true,0)`, `KeyUsageValue(...)`, `ExtendedKeyUsageValue(...)`.
  - `it_delegates_basic_constraints_der_to_the_injected_encoder` renamed to
    `it_builds_semantic_basic_constraints_extension`; asserts `new BasicConstraintsValue(true, 2)`; encoder arg dropped.
  - `it_always_emits_basic_constraints_for_ca_false`: asserts `new BasicConstraintsValue(false, 0)`;
    encoder arg and `called/recordedCa/recordedPathLength` capture removed.
  - `it_delegates_tbs_der_encoding_to_the_injected_tbs_der_encoder` and
    `it_carries_the_pure_tbs_struct_rather_than_der_bytes`: anonymous encoder doubles trimmed to `encodeTbsDer` only.
- `CaHierarchyServiceSpec.java` updated: `TBS_DER_ENCODER` double trimmed to `encodeTbsDer` only;
  unused `ExtendedKeyUsage` import removed.
- `git diff --check` passed (DIFF_CHECK_OK); no whitespace errors.
- No remaining `encodeBasicConstraints`/`encodeKeyUsage`/`encodeExtendedKeyUsage` references in either spec.
- Production (already applied by prior delegation, unchanged here): `ExtensionValue.java`,
  `ExtensionSpec.java`, `TbsDerEncoder.java` (single `encodeTbsDer`), `IssuanceService.java`
  (3-arg `buildTbsStruct`, semantic extension specs).

## Remaining (must complete before GREEN handoff)
1. Run focused JavaSpec GREEN:
   `../bin/javaspec run --class com.magrathea.trustengine.x509.certificate.issuance.IssuanceService
   --example it_builds_semantic_extension_specs --fail-if-no-specs --compile --formatter pretty
   --report target/javaspec/green.json` (from `trust-engine-x509-domain`).
   Note: launcher wraps in Docker image `localhost/magrathea-build:fedora42`; the earlier help
   output suggests the container/args path must be rechecked before running.
2. Run full `IssuanceServiceSpec` GREEN (drop `--example`).
3. `mvn -q -pl trust-engine-x509-domain -am clean test-compile` exit 0.
4. `git diff --check` (already OK; re-run after any further edit).
5. Return `bdd-jvm-handoff-v1` with `pendingWiring` (story-driven):
   - BouncyCastleTbsDerEncoder encodes semantic extensions from TbsCertificateStruct.
   - SynchronousTbsDerEncoderAdapter drops the 3 removed methods.
   - TbsDerEncoderPort trim.

## Notes
- Launcher fingerprint: javaspec 1.0.0-RC4, JAR
  /home/paperboy/.m2/repository/io/github/jvmspec/javaspec/1.0.0-RC4/javaspec-1.0.0-RC4.jar,
  SHA-256 75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f.
- Baseline was GREEN 19/19 before the RED edit.
- datasetMode NONE.
