# Resume capsule — 0013-certificate-profile-canonical-json

- Commit/tree: `c5248d4b3b2ed2b023381eaa548dadc00d81b9dc` / `f9ab91e355818b584914b2f755073d3caa76c809`
- Requirements: ADR-0001, REQ-X509-PROFILE-INTEGRITY-001-PARTIAL, REQ-X509-PROFILE-INTEGRITY-003-PARTIAL, REQ-X509-PROFILE-INTEGRITY-006-PARTIAL, REQ-X509-PROFILE-INTEGRITY-007-PARTIAL, REQ-X509-PROFILE-INTEGRITY-012-PARTIAL, REQ-X509-PROFILE-INTEGRITY-013-PARTIAL
- Behavior: CertificateProfile serializes its fixed six-field model as exact deterministic RFC 8785 JCS UTF-8 bytes.
- Owner: `spec-driven`
- Last verified: selected 1/1, full 12/12, zero pending/stubs, Java 21 Maven and detached replay pass.
- Stop: none.
- Unresolved: final SFT approval; any new behavior needs a new slice.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` / `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Next action: parent reviews dataset-only artifacts.
