# Resume capsule — 0014-certificate-profile-identity

- Commit/tree: `6aae8b1671b2fb7c4cf10d0bac79cbfd5cbcbf99` / `61e84f6b9773f1ab765d7a53ad47b25512419eec`
- Requirements: ADR-0001, REQ-X509-PROFILE-INTEGRITY-001-PARTIAL
- Behavior: CertificateProfile derives an immutable SHA-256 identity from its canonical JSON bytes with the exact lowercase digest and profile ID.
- Owner: `spec-driven`
- Last verified: selected 1/1, full 13/13, zero pending/stubs, Java 21 Maven and detached replay pass.
- Stop: none.
- Unresolved: final SFT approval; any new behavior needs a new slice.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` / `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Next action: parent reviews dataset-only artifacts.
