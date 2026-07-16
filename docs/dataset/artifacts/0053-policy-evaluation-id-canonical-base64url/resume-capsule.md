# Resume capsule — 0053-policy-evaluation-id-canonical-base64url

- Commit: `5e94417b1ce43ac57b1c8de0f0ee8416b55400d2`; tree: `5f38e04c5e06b13ca11a782ef30cc6ee03f30cd5`.
- Requirements: ADR-0012, REQ-KMS-KEY-POLICY-001, REQ-KMS-KEY-POLICY-002, REQ-KMS-KEY-POLICY-005.
- Behavior: distinct immutable caller-supplied `PolicyEvaluationId` with exact canonical 16-byte/22-character unpadded base64url identity and stable non-echoing `INVALID_POLICY_EVALUATION_ID`; no derivation or issuance semantics.
- Generation: `call_djjq4ads7PzaeIPFmF8z3HRn|fc_030a5306cf7ee601016a58a2cd2638819a804775e9017a52da` → `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyEvaluationId.java`.
- Files/hashes: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/InvalidPolicyEvaluationIdException.java` `bddf409fde9e4ce8c11cf4da15d93b1d4b3be450e36cb96c5f747cf5638207ec`; `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicyEvaluationId.java` `cb73ec64fed2f97b46d650f70a7d4d5dcba47d1578881dc41af919c40609eb32`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/policy/PolicyEvaluationIdSpec.java` `b150ea19325177eb60be3c9c72b95a2b0a0065f25f3e22ab6e1d04fa230abe71`.
- Last verified: baseline 38/38; structural/generated RED; selected 1/1; full domain 39/39; Maven verify exit 0; zero pending; static chain/scope/generation/Git chronology checks pass.
- Last failures: no-profile baseline exit 64, missing-record structural dry-run RED, and generated typed-error compilation RED.
- Provenance warning: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; `valuesAgree=false`.
- Unresolved: independent curator review; no dataset-writer runtime replay; no identity issuance/derivation, rules, snapshot, evaluation, application, infrastructure, RL, preference, evaluation, or acceptance-completion claim.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Partition: `kms-key-policy-identity`, co-partition episodes 0050, 0051, and 0052.
- Next: read-only curator review of exact source/candidate/seal hashes, chronology, warning, privacy, and partition; never silently rewrite immutable bytes.
