# PKI M2 ADR 0015 Context-Dependency Reconciliation

## Outcome

**The former PKI-domain-to-Key-Management-domain dependency violation is no longer present in the current production source or the X.509 domain POM.** This closes only the source-dependency portion of ADR 0015 phase 2. It does not establish a wired PKI-to-Key-Management ACL, provider integration, or completed aggregate migration. No Gherkin status or requirement is changed by this reconciliation.

## Reproducible inventory

Source/POM scan: `/tmp/pki-context-map-source-scan-20261024.txt`, SHA-256 `692cfcfa56c1afc369aaf94f8d352d30a779e8829275dac254d2fe929e78b81e`.

- `trust-engine-x509-domain/pom.xml` has no Key Management module dependency.
- No production Java source under X.509 domain, application, or infrastructure imports or references `com.magrathea.trustengine.kms` domain types. Conversely, no production Java source under Key Management domain, application, infrastructure, or journal modules imports or references PKI/X.509 types.
- `trust-engine-x509-application/pom.xml` still declares `trust-engine-kms-application`, but no X.509 application production source imports its types. This is a declared dependency whose intended ACL role or removability still needs owner review; it is not evidence that key operations are wired.
- `ArchitectureRulesTest` contains `pki_domain_acl` and `kms_domain_acl`, prohibiting direct domain dependencies in either direction, plus four CA-command rules prohibiting KMS-domain types in PKI-owned commands. The Java 21 root run retained for this inventory passed all 23 reactor projects and `ArchitectureRulesTest` 93/93 (before the later issuance-port rules were added): `/tmp/pi-bash-bb4dcbfaa18901b6.log`, SHA-256 `0627abe87fa173a1c74dca7b9b7c8583276a40942a227e1b6c7641f6a870ab26`.
- ADR 0015 phase 2 requires the two contexts and their dependency direction, not Maven artifact renaming. Current `trust-engine-kms-*` and `trust-engine-x509-*` artifact names remain; no module rename is proposed by this inventory.

## Remaining boundary work

The X.509 production modules have no current source-level KMS call path. A PKI-owned opaque `SigningKeyReference` exists, but no evidence here demonstrates that a PKI application ACL resolves it through a Key Management application port or that issuance signs with the corresponding key. Implement and validate that operational ACL under D-M2-02 before claiming context integration. Keep Key Management provider and custody details out of PKI domain.

The `trust-engine-x509-application/pom.xml` dependency is scaffold-owned. Resolve its intent with the POM owner before removing or retaining it; do not edit it merely to make this inventory appear clean. This receipt records an observed source/POM state, not phase 2 completion or production readiness.
