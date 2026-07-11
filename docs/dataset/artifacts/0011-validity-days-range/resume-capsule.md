# Resume capsule — 0011-validity-days-range

- Current commit: `9c5626ce961191669410a31d57d4bf180184d554`
- Current tree: `38eb3ebbd7fbf4a6d7a80374900e2d463dcc985f`
- Behavior: ValidityDays preserves values in the closed range 1 through 36500 and rejects values outside it.
- Owner: `spec-driven`
- Requirements: ADR-0001, REQ-X509-PROFILE-INTEGRITY-001-PARTIAL
- Last verified: selected 1/1, full 9/9, no pending work, OpenJDK 21 Maven and independent replay passed.
- Last stop: none for this episode.
- Allowed files: `trust-engine-domain/src/main/java/com/magrathea/trustengine/x509/profile/ValidityDays.java`, `trust-engine-domain/src/test/java/spec/com/magrathea/trustengine/x509/profile/ValidityDaysSpec.java`.
- JavaSpec: RC3 `c98549ce88c4db28848425e0f5756b63af2af283cb80cf80c3ccccbd95055101`.
- Next permitted action: start a separately authorized one-behavior JavaSpec slice from commit `9c5626ce961191669410a31d57d4bf180184d554`.
