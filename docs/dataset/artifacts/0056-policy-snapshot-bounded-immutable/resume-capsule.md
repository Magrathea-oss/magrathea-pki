# Resume capsule — 0056-policy-snapshot-bounded-immutable

- Commit: `718ae4198ac1004e268378dbe5dcafef50e35e1b`; tree: `4f53dadf4423eea7f3a0a12669cfcdb066e1055d`.
- Requirements: ADR-0012, REQ-KMS-KEY-POLICY-001, REQ-KMS-KEY-POLICY-002.
- Behavior: immutable bounded `PolicySnapshot` record with exact `PolicyId policyId`, `PolicyVersion version`, and `List<PolicyRule> rules`; 1..64 unique non-null rules; explicit canonical rule-ID-token ordering; defensive copy and unmodifiable exposure; stable non-echoing `KEY_POLICY_SNAPSHOT_INVALID`.
- Generation: `call_s4CUdPGhxWa7aX43WC1p3L7V|fc_0c6a84b7d2beb6f3016a58be1e4c388191a49db2d9eaa20e8f` → exact `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicySnapshot.java`.
- Files/hashes: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/InvalidPolicySnapshotException.java` `6f1eabaeedc0486f2fd951a3cc1fb50280078dc259fccc38b7168242ae13ac84`; `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicySnapshot.java` `815303d30c3aed33adc03d18b0e10ef5a1b27aa2a9ffe386e084364ddd2d37ba`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/policy/PolicySnapshotSpec.java` `bc6932a942f80f42f5419f54fa77a21e1e9c32827dea430fd0d34509a6556c18`.
- Last verified: baseline 41/41; missing-subject structural RED; generated compilation RED; selected 1/1; full domain 42/42; Maven module/reactor pass; zero pending; static chain/scope/generation/Git chronology checks pass.
- Last failures: no-profile baseline exit 64, structural dry-run exit 1, absent RED report read, generated compilation RED exit 1.
- Provenance warning: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; `valuesAgree=false`.
- Unresolved: independent curator review; no dataset-writer runtime replay; no evaluator, rule composition, decision, admission ordering, denial audit, port, application, adapter, provider, persistence, RL, preference, evaluation, or acceptance-completion claim.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Partition: `kms-key-policy-identity`, co-partition episodes 0050 through 0055.
- Next: read-only curator review of exact source/candidate/seal hashes, generation/RED→GREEN chronology, atomicity, privacy, warning, and partition; never silently rewrite immutable bytes.
