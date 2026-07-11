# Resume capsule — 0009-subject-template-nfc-normalization

- Current commit: `88b1738a2719b81ad1149aa03cc82fe6be2d64b2`
- Current tree: `9f35de46ebeed4f460328ecc6fcfddf7dacd86f7`
- Behavior: SubjectTemplate construction normalizes canonically equivalent text to Unicode NFC without changing accepted spelling, punctuation, whitespace, or case.
- Owner: `spec-driven`
- Requirements: ADR-0001, REQ-X509-PROFILE-INTEGRITY-012-PARTIAL, REQ-X509-PROFILE-INTEGRITY-013-PARTIAL
- Last verified: selected 1/1, full 7/7, no pending work, OpenJDK 21 Maven and independent replay passed.
- Last stop: none for this episode.
- Allowed files: `trust-engine-domain/src/main/java/com/magrathea/trustengine/x509/profile/SubjectTemplate.java`, `trust-engine-domain/src/test/java/spec/com/magrathea/trustengine/x509/profile/SubjectTemplateSpec.java`.
- JavaSpec: RC3 `c98549ce88c4db28848425e0f5756b63af2af283cb80cf80c3ccccbd95055101`.
- Next permitted action: start a separately authorized one-behavior JavaSpec slice from commit `88b1738a2719b81ad1149aa03cc82fe6be2d64b2`.
