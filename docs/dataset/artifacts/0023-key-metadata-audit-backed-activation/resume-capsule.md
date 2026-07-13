# Resume capsule — 0023 KeyMetadata audit-backed activation

- Current implementation commit/tree: `17aec88b2587881c3a23550ae02199e76203d40a` / `444ff32607af9fe70c5a863222906d41b4cdf2b5`
- Requirements: `REQ-KMS-PLAINTEXT-CUSTODY-010`, `REQ-KMS-PLAINTEXT-CUSTODY-011`, `REQ-KMS-PLAINTEXT-CUSTODY-012`; ADR 0008/0009
- Behavior: `PENDING_AUDIT` metadata activation returns a distinct `ENABLED` snapshot preserving algorithm, usages, label, origin, and exact `createdAt`; invalid-source legality delegates to `KeyLifecycleState`
- Owner: `spec-driven`
- Source hashes: metadata `1322e9a6…249c`; specification `4efb6d2e…0c18`
- Last verified: selected 1/1, subject 2/2, domain 10/10, Maven module verify, and RefactorKit diagnostics pass; exact-final-commit replay passed
- Last failure: meaningful compile RED lacked the metadata operation at both invocation sites; earlier wrong-directory/profile incidents and missing RED report are disclosed
- JavaSpec: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Allowed files: `KeyMetadata.java`, `KeyMetadataSpec.java`, and `docs/dataset/**`
- Unresolved: independent curator review; pre-existing installed contract-validator policy-text failures; no RL/preference/evaluation artifact; durable custody orchestration remains outside this domain slice
- Next: parent delegates read-only review of episode 0023 to `dataset-curator`; any broader behavior requires a separate slice.
