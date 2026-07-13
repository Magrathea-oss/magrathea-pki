# Resume capsule — 0021 key-lifecycle cryptographic usability

- Current implementation commit/tree: `a72f4c65b8a63a94308bec5181f788fa57e17b70` / `51de3ab73d4a3dfbc256d6d33a6e2084606b4bb4`
- Requirements: `REQ-KMS-PLAINTEXT-CUSTODY-011`, `REQ-KMS-PLAINTEXT-CUSTODY-012`; ADR 0008/0009
- Behavior: `permitsCryptographicUse()` is true only for `ENABLED`, false for `PENDING_AUDIT`
- Owner: `spec-driven`
- Source hashes: `KeyLifecycleState.java` `7de270ad…f3f76`; spec `eb455aa7…db33`
- Last verified: selected 1/1, subject 3/3, domain 8/8, Maven module exit 0, zero pending; replay passed
- Meaningful RED: missing method compilation; command incidents are resolved/disclosed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Unresolved: independent curator review; no RL/preference/evaluation artifact
- Next: parent delegates read-only review to `dataset-curator`; broader behavior requires a separate slice.
