# PKI M2 X.509 Deployment-Policy Diff Dead-Code Removal

**Baseline ID:** `BL-PKI-M2-X509-DEPLOYMENT-POLICY-DIFF-DEAD-CODE-20261021-001`

**Status:** Implemented and validated for repository-internal dead-code removal and domain `StringBuilder` rule coverage. No Gherkin requirement or requirement status changed.
**Date:** 2026-10-21

## Scope and classification

The bounded cleanup concerned `DeploymentPolicySnapshotDiff` and its `DiffResult` projection in the X.509 domain. `DeploymentPolicySnapshotDiff.diff()` computed a structural diff but also formatted a human-readable `summary` using `StringBuilder`; `DiffResult` carried that presentation text. These were public Java types, but the fresh authored-source search found no production caller, feature scenario, or application/infrastructure integration. Their only repository references were their own JavaSpec specifications and an architecture-rule exception. The feature set defines no policy-snapshot diff behavior. The helper was therefore unreferenced domain code, not a supported use case to preserve or move into another production layer.

**Authority:** ADR 0014 and the repository serialization-delegation rule prohibit domain production of formatted output. The broader goal explicitly requires removal of verified dead code. This cleanup did not add behavior, alter an approved domain invariant, or promote a requirement. It removes an unreferenced library surface; consumers outside this repository were not represented in the source graph, and no external API compatibility claim is made.

## Baseline and RED evidence

- JavaSpec launcher fingerprint: `1.0.0-RC4`, JAR `/home/paperboy/.m2/repository/io/github/jvmspec/javaspec/1.0.0-RC4/javaspec-1.0.0-RC4.jar`, SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`.
- Before the cleanup, the two helper specifications passed **6/6** examples. Log: `/tmp/pki-deployment-policy-diff-baseline-javaspec-rerun.log`, SHA-256 `190f7233cab821a891249cfd51ba8d0de6835f696b2d69b419d5988112a9b845`.
- The X.509 domain baseline passed **307/307** JavaSpec-backed Maven tests. Log: `/tmp/pki-deployment-policy-diff-baseline-domain.log`, SHA-256 `caf376c6b7dd08afc9d570d3823ca6f795efdfb79f1bca6e371b9322b579021c`.
- The baseline architecture reactor passed, with `ArchitectureRulesTest` **51/51**. Log: `/tmp/pki-deployment-policy-diff-baseline-architecture-reactor.log`, SHA-256 `63f198d50dcd8493333da94d0a804207473132ea88c0561b44cc763e6b48c1f4`.
- RED: the architecture rule was tightened to exempt only the separately tracked CRL/OCSP output writers from the domain `StringBuilder` prohibition. Before removing the dead helper, it failed exactly one rule (`domain_no_string_builder_legacy`), identifying 12 bytecode calls to `StringBuilder` in `DeploymentPolicySnapshotDiff.diff()`. Log: `/tmp/pki-deployment-policy-diff-architecture-red.log`, SHA-256 `8df2269a9e6a7d64499bea1115607717cb2bfb6ffcaf07bd216db58d1974c9eb`.

## Changes

- Removed `trust-engine-x509-domain/.../DeploymentPolicySnapshotDiff.java` and `DiffResult.java`.
- Removed their two untraced JavaSpec specifications; no feature text was removed or duplicated.
- Removed `DeploymentPolicySnapshotDiff` from `STRING_BUILDER_LEGACY` and updated the architecture rule explanation. Only `CrlService` and `OcspService` remain exempt pending the approved D-M2-03 protocol-boundary implementation.
- No production replacement was added: there was no production caller or approved requirement for the diff summary.

## GREEN evidence

- Full X.509 domain JavaSpec run passed **301/301** examples, with zero failed, broken, skipped, or pending. Log: `/tmp/pki-x509-domain-after-deployment-policy-diff-removal-javaspec.log`, SHA-256 `cd0ea445403e4e3f64770ef2a29bec24677deb49ad9c5a90b0957216df911e01`.
- Clean X.509 domain module build passed **301/301** tests: `mvn -B -pl trust-engine-x509-domain clean test`. Log: `/tmp/pki-x509-domain-deployment-policy-diff-removal-green.log`, SHA-256 `8dd6c075a660123ed9bc3a03c06d4d2f709ee22f44306597a4d5091ff6f52088`.
- Architecture reactor passed **51/51** architecture rules: `mvn -B -pl trust-engine-architecture-tests -am test`. Log: `/tmp/pki-deployment-policy-diff-architecture-green.log`, SHA-256 `1db56cc7884a82675f7d4b70dcc04ff87268e4071bef54e59af7a1017d368800`.
- Full required Maven validation, `mvn -B test -DskipITs=false`, passed all **23 reactor projects**. Log: `/tmp/pki-full-maven-20261021-deployment-policy-diff-removal.log`, SHA-256 `f5217a2e2b282aa5e7e9e207c290ac4a1c9bee5d089f526bc82c498d81cea662`.
- The applicable project partial-acceptance profile completed successfully. ADR 0022 report: **142 passed, 0 failed, 473 undefined, 16 errors, 544 filtered**. The undefined glue and tolerated errors make this profile observational only; it is not requirement-promotion evidence. Log: `/tmp/pki-partial-acceptance-20261021-deployment-policy-diff-removal.log`, SHA-256 `068c877c19e84dad2b8b6e11df1667fd8fd88f93541dfd755c6673758974f473`; report `/tmp/pki-partial-acceptance-report-20261021-deployment-policy-diff-removal.log`, SHA-256 `d84a498dba94078772dcb52f4800957f1f5f8ab6995d0c7ff0df52b9cb307b6b`.
- Authored Java/feature reference audit: `/tmp/pki-deployment-policy-diff-reference-scan-20261021.txt`, SHA-256 `d741fa7f509593cb39c2c17a5204c99ddf9adb068ed9c7f3d82f3e0786549a1f`; no authored source references remain, and the only X.509 domain `StringBuilder` callers are the known CRL/OCSP writers.
- Refreshed requirement matrix: `/tmp/pki-requirement-matrix-20261021-deployment-policy-diff-removal.txt`, SHA-256 `77223bb23d0c56c1dde73b0e4b76fa369eaa8c725362814650e73207065af5ed`; **233** scenario definitions, **495** expanded cases, **22** profile-only partial runners, and **0** dormant runner classes. No requirement status changed.
- `git diff --check` and `git diff --cached --check` passed.

## Remaining work

This cleanup resolves only the unreferenced formatted-diff helper and removes its architecture exception. CRL/OCSP pseudo-protocol output remains tracked under D-M2-03; issuance/SPKI byte ownership remains under D-M2-02. Neither area is claimed complete by this receipt.
