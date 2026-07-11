# Resume capsule — 0008-extended-key-usage-vocabulary

- Current commit: `b279c0ca029544627d25a4bfd4a1d3958733d466`
- Current tree: `7eb39aa563067c07b91cb72139926bbedaf5a17e`
- Behavior: ExtendedKeyUsage exposes exactly seven governed case-sensitive wire identities and exact Optional lookup.
- Owner: `spec-driven`
- Requirements: ADR-0001, ADR-0003, REQ-X509-PROFILE-INTEGRITY-001-PARTIAL, REQ-X509-PROFILE-INTEGRITY-010-PARTIAL, REQ-X509-PROFILE-INTEGRITY-011-PARTIAL
- Last verified: selected 1/1, full 6/6, no pending work, OpenJDK 21 Maven and independent replay passed.
- Last stop: none for this episode.
- Allowed files: `trust-engine-domain/src/main/java/com/magrathea/trustengine/x509/profile/ExtendedKeyUsage.java`, `trust-engine-domain/src/test/java/spec/com/magrathea/trustengine/x509/profile/ExtendedKeyUsageSpec.java`.
- JavaSpec: RC3 `c98549ce88c4db28848425e0f5756b63af2af283cb80cf80c3ccccbd95055101`.
- Next permitted action: start a separately authorized one-behavior JavaSpec slice from commit `b279c0ca029544627d25a4bfd4a1d3958733d466`.
