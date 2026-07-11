# Resume capsule — 0010-subject-template-safe-unicode-range-invariant

- Current commit: `d7fef78b646384dffc5f59a8749a04e7cd58642b`
- Current tree: `62752afb316825714b883be5f69056359a41b034`
- Behavior: SubjectTemplate admits only well-formed, control-free Unicode whose NFC UTF-8 representation contains 1 through 1024 bytes.
- Owner: `spec-driven`
- Requirements: ADR-0001, REQ-X509-PROFILE-INTEGRITY-008-PARTIAL, REQ-X509-PROFILE-INTEGRITY-012-PARTIAL
- Last verified: selected 1/1, full 8/8, no pending work, OpenJDK 21 Maven and independent replay passed.
- Last stop: none for this episode.
- Allowed files: `trust-engine-domain/src/main/java/com/magrathea/trustengine/x509/profile/SubjectTemplate.java`, `trust-engine-domain/src/test/java/spec/com/magrathea/trustengine/x509/profile/SubjectTemplateSpec.java`.
- JavaSpec: RC3 `c98549ce88c4db28848425e0f5756b63af2af283cb80cf80c3ccccbd95055101`.
- Next permitted action: start a separately authorized one-behavior JavaSpec slice from commit `d7fef78b646384dffc5f59a8749a04e7cd58642b`.
