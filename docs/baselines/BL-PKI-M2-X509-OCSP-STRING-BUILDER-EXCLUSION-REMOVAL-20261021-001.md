# BL-PKI-M2-X509-OCSP-STRING-BUILDER-EXCLUSION-REMOVAL-20261021-001

## Scope and ownership

- Trace: D-M2-03 and ADR 0015; OCSP status scenarios in `features/x509/certificate-revocation.feature`. OCSP requirements remain `@partial`.
- `OcspService` is now a semantic status-decision service: current source validates the issuer-scoped identity and chooses status/reason/time, with no wire-format construction or `StringBuilder` dependency. The previous `domain_no_string_builder_legacy` ArchUnit exclusion still named `OcspService`, weakening the general domain-purity guard after response encoding had moved to infrastructure.
- Removed only `OcspService` from the exception regex and updated the rule documentation. `CrlService` remains the sole explicit exclusion pending its RFC 5280 infrastructure migration. No production code or externally observable behavior changed.
- This is architecture-guard maintenance after the OCSP boundary migration, not a new domain-behavior slice; a production RED was not applicable.

## Evidence

- Fresh pre-change architecture baseline: 60/60 `ArchitectureRulesTest` tests passed. Command: `mvn -B -pl trust-engine-architecture-tests -am -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false test`. Log SHA-256: `576fd9de77a6db8f1bd8124057e913f7d36ab4ae39390d0b1d19ab1c0eee496a`.
- After removing the OCSP exclusion, the expanded general rule passed: 60/60 architecture tests. Log SHA-256: `594a99d6b9396bd223954667e9515568cad9174b2fe34cf663f633f73fc7c221`.
- Focused X.509 revocation partial runner: 11 scenarios / 70 steps passed. This remains observational evidence only. Log SHA-256: `bad3747a64d6f2a77f2084ca13fe16f41f748d2d251d7cc395f2144f50050386`.
- Full validation `mvn -B test -DskipITs=false`: all 23 reactor projects passed; the architecture suite passed 60/60. Log SHA-256: `467177025fb7e7dc601afcbb38d1aca071b95b6cd86cac179e07af33324b7139`.
- No requirement status was promoted. Production OCSP request parsing, lookup/persistence, responder configuration, authenticated runtime exposure, and RFC 5280 CRL DER/numbering remain incomplete.
