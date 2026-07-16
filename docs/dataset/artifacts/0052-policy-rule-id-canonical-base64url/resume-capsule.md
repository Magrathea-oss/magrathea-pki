# Resume capsule — 0052-policy-rule-id-canonical-base64url

- Commit: `52bf9bfddfd72c54d5a67a975e17be8fc101d85d`; tree: `d953851c06e81953a94e2ebdd95a2544d45d27de`.
- Requirements: ADR-0012, REQ-KMS-KEY-POLICY-001, REQ-KMS-KEY-POLICY-002, REQ-KMS-KEY-POLICY-005.
- Behavior: distinct immutable `PolicyRuleId` with exact canonical 16-byte/22-character unpadded base64url identity and stable non-echoing `INVALID_POLICY_RULE_ID`.
- Generation: `call_Hxp1e2EWhYTsz31aUnT91P2E|fc_05fddf7c6fa9c7e4016a588a55cbb0819189cba764230f30d9` → `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyRuleId.java`.
- Files/hashes: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/InvalidPolicyRuleIdException.java` `08a34e9cb2070e97014381a5a9afc2b1e4801b28fdd1aa771e3e861da10eadcd`; `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicyRuleId.java` `0e05ca1d2861cd2f0b56f15f03e6f7f366cf3dc532a2d2e412ed268d407737d8`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/policy/PolicyRuleIdSpec.java` `dc3520c20e847085073857eb8d7b67c79e9ba4ba6b59d6bcfad827f509a3d50a`.
- Last verified: baseline 37/37; structural/generated RED; selected/full 1/1; domain/Maven 38/38; zero pending; static chain/scope/generation checks pass.
- Last failures: no-profile baseline exit 64, missing-record structural RED, generated typed-error compilation RED, and absent `./mvnw` exit 127 before installed Maven GREEN.
- Provenance warning: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; `valuesAgree=false`.
- Unresolved: independent curator review; no dataset-writer runtime replay; no PolicyEvaluationId/rules/snapshot/application/infrastructure/RL/preference/evaluation behavior.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Partition: `kms-key-policy-identity`, co-partition episodes 0050 and 0051.
- Next: read-only curator review of exact source/candidate/seal hashes, chronology, warning, privacy, and partition; never silently rewrite immutable bytes.
