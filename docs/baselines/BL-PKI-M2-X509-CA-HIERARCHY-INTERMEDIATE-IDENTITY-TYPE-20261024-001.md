# Intermediate CA identity type invariant — 2026-10-24

**Status:** Implemented and domain-validated as a narrow sub-slice; CA issuance and `REQ-X509-CA-HIERARCHY-002` remain partial.

## Requirement and behavior

- **Trace:** `features/x509/ca-hierarchy.feature`, scenario “Create an intermediate CA under a root CA” (`REQ-X509-CA-HIERARCHY-002`).
- **Subject classification:** `CaHierarchyService` is a PKI domain service; `CaHierarchyError.IdentityMustBeIntermediate` is a typed semantic decision outcome. This slice adds no persistence, serialization, provider calls, or application orchestration.
- **Behavior:** `createIntermediateCa` rejects an input `CaIdentity` whose `CaType` is not `INTERMEDIATE`, before evaluating parent facts or issuing a certificate. Valid intermediate identities retain the existing decision path.

## RED / GREEN evidence

- JavaSpec launcher: `1.0.0-RC4`, JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`.
- Pre-change focused `CaHierarchyServiceSpec`: **6/6 passed**; report `trust-engine-x509-domain/target/javaspec/ca-hierarchy-service-identity-type-baseline.json`, SHA-256 `0572030bd097242c7d7e853107f46baf3969d39367cec0032d777f0e2a7cc5be`.
- Meaningful RED: the new example `it_rejects_a_root_identity_when_creating_an_intermediate_ca` failed because the current service returned `Created`; report `trust-engine-x509-domain/target/javaspec/ca-hierarchy-service-identity-type-red.json`, SHA-256 `7484acd784b4310536047def4e31e8618efd38dd3b4d4a16ccfa5f7ee0975576`.
- Focused GREEN: **1/1 passed**, including the typed `IdentityMustBeIntermediate` error and rejected identity; report `trust-engine-x509-domain/target/javaspec/ca-hierarchy-service-identity-type-green.json`, SHA-256 `0f6e7cacb24e9e28f9ba30effebc94a1ba131254bf80c0de7feb6e44d5a44a42`.
- Complete `CaHierarchyServiceSpec`: **7/7 passed**; report `trust-engine-x509-domain/target/javaspec/ca-hierarchy-service-identity-type-specifications-green.json`, SHA-256 `dfe1e12d0dc4727037286bde3083680a2e1d6ef9614cf6d0d6cf57f121732c1f`.
- X.509 domain module `mvn -B -pl trust-engine-x509-domain -am test`: **290/290 passed**, 0 failures/errors/skips; `/tmp/pki-ca-hierarchy-identity-type-domain-green-20261024.log`, SHA-256 `db3aa7d66caffe2f924685e65c16ab04fc18db4a84590ddf28436c4a0f8497a2`.
- Focused CA hierarchy partial runner: **4 scenarios / 43 steps passed**; `/tmp/pki-ca-hierarchy-identity-type-partial-green-20261024.log`, SHA-256 `51cdff22ffea8046460a92a31ce8944d6377bbc8fe7d00c5c4d57b0f884d715d`. This remains observational and does not promote requirements; other scenarios in this runner still include fake cross-certification/renewal behavior.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**; X.509 domain **290/290**, architecture rules **96/96**; `/tmp/pki-full-maven-ca-hierarchy-identity-type-20261024.log`, SHA-256 `b29bb5ba85995c520f77bf1a626f20a9fa0056bc0430b0605e918084dee7213a`.
- Refreshed static dependency scan: both domain modules have no imports from the scanned framework/provider/serialization/I/O/persistence/application namespaces and no direct KMS↔X.509 domain imports. KMS has no scanned raw-byte/buffer/reactive/file contracts; X.509 still has fabricated CA key bytes and byte-bearing issuance/signing contracts. Scan: `/tmp/pki-domain-source-dependency-scan-20261024-ca-identity-type.txt`, SHA-256 `515d165fc626c3d764ee68d03c84aca610156d78113be58358ee92df8b699990`.

## Limits

The feature text and tags are unchanged; `REQ-X509-CA-HIERARCHY-002` remains `@partial`. This does not validate the new rejection through application persistence or a runtime endpoint. Placeholder public-key material, domain issuance/signing byte contracts, real PKI–KMS ACL binding, durable CA persistence, and cross-certification/renewal redesign remain unresolved under D-M2-02. No requirement was promoted. `git diff --check` and `git diff --cached --check` passed; no additional changes were staged, and pre-existing staged work was preserved.
