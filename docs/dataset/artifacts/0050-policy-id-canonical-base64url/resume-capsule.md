# Resume capsule — 0050-policy-id-canonical-base64url

- Commit: `814b1f2c1dab656b8ad60609a792970c8752ddb4`; tree: `919f412fb0883a06d26b9c13ceb548ba19bd8c38`.
- Requirements: ADR-0012, REQ-KMS-KEY-POLICY-001, REQ-KMS-KEY-POLICY-002, REQ-KMS-KEY-POLICY-005.
- Behavior: canonical exact `PolicyId` with stable non-echoing `INVALID_POLICY_ID`.
- Generation: `call_cnIxcZCCEeyTiw3NPghSS4g8|fc_0f20494ece630ee0016a581ada8ee4819186f291ebdf6b3e00` → `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyId.java`.
- Files/hashes: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicyId.java` `b8026f2a3a43068904e44427ea9747d2337fe89dfad1e4086e74202893bc7540`; `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/InvalidPolicyIdException.java` `6faa0dae28721664652e83f4064d6e025857ade87c850d4d056f28b445c5fca2`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/policy/PolicyIdSpec.java` `79cfe0b21a81f8c472012acdac2419562c44737549e5ffd5940eee3614494d6e`.
- Last verified: baseline 35/35; structural/generated RED; selected 1/1; full/Maven 36/36; zero pending.
- Last failure: structural missing-record RED then generated compilation RED; setup exits 127/64 disclosed.
- Unresolved: independent curator review; no dataset-writer runtime replay; pre-existing contract findings; no policy rules/application/infrastructure.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Next: read-only curator review, then separately authorize the next ADR0012 behavior; never silently rewrite raw/candidate bytes.
