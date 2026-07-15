# Resume capsule — 0047 signing audit event ID

- Current implementation commit/tree: `08271eaf473c37283916324709c70b618c3aeb8d` / `fbfa0e40d62ca1b344f36570d9628ca97705e6d9`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-002`, `REQ-KMS-KEY-AUDIT-006`, `REQ-KMS-KEY-AUDIT-007`, `REQ-KMS-KEY-AUDIT-008`
- Behavior: exact non-null `SigningOperationId` plus `SigningAuditEventPhase` composite identity; exact `INTENT`/`TERMINAL` tokens and lookup; replay equality and phase separation; fixed non-echoing `INVALID_SIGNING_AUDIT_EVENT_ID`
- Owner: `spec-driven`
- Source hashes: failure `a336eb9617d88d4bb18bdaabc8a873ce6218b8dee90ca5663513f57e21f83973`; ID `b2949f51bdd7640d75ec186dd9b7ad2abb9bbe367bf40a663bb15043f2631200`; phase `050103304b8269a7da46b429dd2ba7897b00105cc6907c9a8b4bade6f1a1311c`; spec `b0ff497c94dd00e6c1bf9aeb0b30d5f7a0b55c39f71a9a2cc77e4e365849ac0c`
- Last verified: sealed baseline 33/33; selected 1/1, full/module 34, zero pending; independent static checks passed
- Last failure: generated JavaSpec compilation RED on missing `SigningAuditEventPhase` and `InvalidSigningAuditEventIdException`; requested RED JSON reports absent
- Production creation: `JAVASPEC_RUN_GENERATE`; tool call `call_YdY8OiuUrMXRTINeEQMJtJlE|fc_0c5f7f2b2c34ae82016a5733e88fd4819190c6c15e44b8e197`; exact generated skeleton line preserved
- Replay: first `mvn -pl trust-engine-kms-domain verify` to regenerate ignored support, then direct JavaSpec; dataset-writer replay not claimed
- JavaSpec JAR SHA-256: `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Partition: `kms-signing-operation-identity`, co-partition episodes 0035–0046
- Unresolved: independent curator review, runtime replay, pristine support generation; event payload/type mapping, commitments, persistence, transitions, ports, application/infrastructure, RL/preference/evaluation remain separate
- Next: parent delegates read-only episode 0047 review to `dataset-curator`.
