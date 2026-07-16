# Resume capsule — 0055-policy-rule-typed-immutable

- Commit: `f8a34393b3cf42b16fc0e8baa611385dcfbd4b70`; tree: `f1556cc9724a983bd5af5b67041c3bacad47bc09`.
- Requirements: ADR-0012, REQ-KMS-KEY-POLICY-001, REQ-KMS-KEY-POLICY-002, REQ-KMS-KEY-POLICY-005.
- Behavior: immutable typed `PolicyRule` record with exactly `PolicyRuleId id`, `PolicyEffect effect`, and `PolicyOperation operation`; exact accessors/equality/hash; every null position rejected by stable non-echoing `INVALID_POLICY_RULE`.
- Generation: `call_SoToS05BAsL2zwKbBYjyxVU5|fc_0f123a1e12cae4a8016a58b399d030819183b944042f0a3296` → exact `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyRule.java`.
- Files/hashes: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/InvalidPolicyRuleException.java` `418926b893787101f43e02c08b5b8815938b84a7f50d63a66840abf0d0293921`; `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicyRule.java` `b397c9242f0980917fc0f1b4eb42cbb5a11b2e744696604f992206d50730f7ef`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/policy/PolicyRuleSpec.java` `61d2341b75c04797412bbe94a1ba93c60d1716a5b3a8513fad4f307ae9e10873`.
- Last verified: baseline 40/40; missing-subject/dry-run/generated expectation RED; selected 1/1; full domain 41/41; Maven reactor 41/41; zero pending; typed-spec refactor followed by selected/full/Maven reruns; static chain/scope/generation/Git chronology checks pass.
- Last failures: wrong-directory baseline exit 127, no-profile baseline exit 64, missing-subject no-write RED, generation dry-run RED, generated expectation RED `Expected an incomplete policy rule to be rejected`, absent Maven wrapper exit 127, and report-hash command exit 1 for the intentionally absent missing-subject report.
- Provenance warning: runtime registry `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; `valuesAgree=false`.
- Unresolved: independent curator review; no dataset-writer runtime replay; no snapshot, evaluator, decision, ordering, audit, expression/text, condition, provider/backend, approval, mutable state, application, infrastructure, RL, preference, evaluation, or acceptance-completion claim.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Partition: `kms-key-policy-identity`, co-partition episodes 0050, 0051, 0052, 0053, and 0054.
- Next: read-only curator review of exact source/candidate/seal hashes, expectation RED, chronology, privacy, warning, and partition; never silently rewrite immutable bytes.
