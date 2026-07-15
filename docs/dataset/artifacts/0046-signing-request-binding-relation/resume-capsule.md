# Resume capsule — 0046 signing request binding relation

- Current implementation commit/tree: `83733153c7716944d0889b21835942c9475e1562` / `746a76bb5e71514be8f44c3e0690f4a04bac3889`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-008`, `REQ-KMS-KEY-AUDIT-009`
- Behavior: pure symmetric exact three-way request-binding relation; null fails closed with fixed non-echoing `INVALID_SIGNING_REQUEST_BINDING_COMPARISON`
- Owner: `spec-driven`
- Source hashes: failure `0af651f315cf45e845596509a7d037f752d37c0a01955e8a9b312f59c90ff644`; binding `0d8523c2332de71bed53cb17eb0e70c649d703006d906710560fde46e42203da`; relation `c2fb514a9eba32e2fb4137895317289e5381f40bef053dfce4addc79a8dda09a`; spec `813b018bc69de7f8d67c5ee27d0fe11281c59f9a4c29d119d99348ba64cea5ad`
- Last verified: sealed corrected baseline 1/32; final selected 1/1, subject 2/2, full/module 33, zero pending; independent static checks passed
- Last failure: authoritative JavaSpec compile RED on missing relation enum, typed failure, and `relationTo`; no RED JSON report emitted
- Authoring correction: initial `KeyHandle.value()` typo corrected to `token()` before authoritative RED
- Production creation: existing-subject continuation; `NOT_APPLICABLE_EXISTING_SUBJECT`; no-op JavaSpec generation dry-run wrote nothing
- Replay: first `mvn -pl trust-engine-kms-domain verify` to regenerate ignored support, then direct JavaSpec; dataset-writer replay not claimed
- JavaSpec JAR SHA-256: `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Partition: `kms-signing-operation-identity`, co-partition episodes 0035–0045
- Unresolved: independent curator review, runtime replay, pristine support generation; application conflict translation/state/reservation/persistence/provider/replay-admission and RL/preference/evaluation remain separate
- Next: parent delegates read-only episode 0046 review to `dataset-curator`.
