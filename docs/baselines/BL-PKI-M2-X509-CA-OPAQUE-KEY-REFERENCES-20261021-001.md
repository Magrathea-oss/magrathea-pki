# PKI M2 X.509 CA Opaque Key-Reference Boundaries

**Baseline ID:** `BL-PKI-M2-X509-CA-OPAQUE-KEY-REFERENCES-20261021-001`  
**Status:** Four application-command boundary sub-slices validated; the PKI-owned Key Management ACL and CA lifecycle behavior remain incomplete.  
**Date:** 2026-10-21

## Requirement and ownership trace

The approved D-M2-02 decision requires PKI-owned opaque key references rather than Key Management domain types in PKI application commands. The following command contracts now use PKI-owned `SigningKeyReference` values:

| Command | Requirement trace | Guard |
|---|---|---|
| `CreateRootCaCommand` | `REQ-X509-CA-HIERARCHY-001` | `x509_root_ca_command_uses_pki_owned_key_reference` |
| `CreateIntermediateCaCommand` | `REQ-X509-CA-HIERARCHY-002` | `x509_intermediate_ca_command_uses_pki_owned_key_reference` |
| `CrossCertifyCommand` | `REQ-X509-CA-HIERARCHY-007` | `x509_cross_certify_command_uses_pki_owned_key_references` |
| `RenewCaCertificateCommand` | `REQ-X509-CA-HIERARCHY-008` | `x509_ca_renewal_command_uses_pki_owned_key_reference` |

Each command is an application input contract. In its use case, the existing opaque PKI reference is passed through to the PKI service; it is no longer converted from a KMS `KeyHandle` there. Acceptance fixtures map their test tokens into the PKI reference type.

## RED/GREEN evidence

Each architecture rule was run RED before its corresponding command change and reported the direct `KeyHandle` dependency; focused acceptance then exercised the unchanged CA-hierarchy feature. The detailed logs are:

| Slice | Architecture RED SHA-256 | Architecture GREEN / focused acceptance |
|---|---|---|
| Root CA | `704370600b9c0b758b1c96e01e3f55f74b4cdca040672f64b7f192ab461653b4` | See `BL-PKI-M2-X509-ROOT-CA-OPAQUE-KEY-REFERENCE-20261021-001` |
| Intermediate CA | `c53361c56ef8cf253dc56333b7ff1a2e1c203d03d13f7d1be1e012489a411f98` | Architecture log `/tmp/pki-intermediate-ca-key-reference-architecture-green.log`, SHA-256 `03f223c5c1a0e25cebbad8239c168c2f15070cfe2469eda794d08fae8f50e1be`; Gherkin log `/tmp/pki-intermediate-ca-key-reference-ca-hierarchy-acceptance-green.log`, SHA-256 `aa7475b8211ea79f0292c63d766088dedfcbe2ec94a9479b9221b3b0121039ac` |
| Cross-certification | `e2c35e1895c830f34ccab90f3d78915061ac3fe07ed3b5d1325e763542b32674` | Architecture log `/tmp/pki-cross-certify-key-reference-architecture-green.log`, SHA-256 `b91b970e7a237eb4899854fbe41154760a38683afe72272a33f8978352307064`; Gherkin log `/tmp/pki-cross-certify-key-reference-ca-hierarchy-acceptance-green.log`, SHA-256 `614d522eb057f861bd4d863105760bd478ee3b16e40052c948cacfadc2e013c0` |
| CA renewal | `6c22e2a874c500ecef76441d7dc23205fbe714bda5e062eeba39d37db66dd153` | Architecture log `/tmp/pki-ca-renewal-key-reference-architecture-green.log`, SHA-256 `d2b05a4bd0823240f01cba595fc9dbf44590e4e7356e571cbf44ade0d42f5cd4`; Gherkin log `/tmp/pki-ca-renewal-key-reference-ca-hierarchy-acceptance-green.log`, SHA-256 `2fa9fdf7a764697243a4ef7c5789e2c662402f57f617bd0c1c2096be63045051` |

Each focused CA-hierarchy run passed 4 scenarios / 43 steps. The final `ArchitectureRulesTest` passed 30/30, and `mvn -B test -DskipITs=false` passed all 23 reactor projects. Full-root log `/tmp/pki-full-maven-20261021-pki-ca-opaque-key-references.log`, SHA-256 `f1bf0a7185a74f707d207ab80720a74941574faf7a4ba37051fa272ec504f03f`.

The current full partial-acceptance profile reports 114 passed, 389 undefined, 16 errors, no failed examples, and 536 filtered. Its CA hierarchy runner reports 4 passed / 0 undefined / 0 errors. The profile is not a green acceptance gate, and the `@partial` requirement statuses remain authoritative. Log `/tmp/pki-partial-acceptance-20261021-pki-ca-opaque-key-references.log`, SHA-256 `aca8093e2e2d1b9f46a142fe8075718aca1d075d96fefbfa913a580f11a20abb`; report `/tmp/pki-partial-acceptance-report-20261021-pki-ca-opaque-key-references.log`, SHA-256 `e7ef60a7c024691eabd4aab248877aa19c0c6f2a85bfc983e4c8c7cb9d34b5`.

## What is not established

This boundary refactor does not implement or validate a real PKI-owned anti-corruption adapter to Key Management, KMS authorization/custody integration, certificate DER encoding, verified CA signatures, durable CA state, or renewal semantics. The acceptance configuration still uses test fixtures and fake signing behavior; all four requirements remain `@partial`. A repository source scan found no direct KMS type imports in X.509 production Java. `mvn -B -pl trust-engine-x509-application -am dependency:analyze -DskipTests` succeeds and flags `trust-engine-kms-application` as an unused declared compile dependency; log `/tmp/pki-x509-application-dependency-analysis-reactor.log`, SHA-256 `2ce0cc5c77bbbcebd88c82597424583fe2bb62d0f903bfbbde52a857ba3e5788`. That dependency remains in the scaffolder-owned, locally modified POM and is not edited here. No requirement was promoted.