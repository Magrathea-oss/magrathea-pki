# Resume capsule — 0069-aes-operation-failure-code-vocabulary

- Commit `7b3e8058a3dcb08d66d02e8180d6c903456fdfee`; tree `bd3079c2f4afda37fac2d0df968783ce2aac2743`; requirements ADR-0013 and REQ-KMS-ENCRYPTION-004/005/006/007.
- Behavior: exactly five provider-neutral AES operation failure codes, same-spelling wire tokens, strict exact no-normalization lookup, fixed non-echoing typed rejection, and unchanged nonce-exhaustion string code/message derived through the enum.
- Generation: successful `describe`; production absent through specification authoring, structural RED and dry-run; `call_z0X93nPMpTtHOuKgIwZIyWvh|fc_0f688ddebcd57ba2016a59f6a4f4f0819190f443f289e6ae51` first created the enum with the exact Generated line.
- Files: exactly four paths and committed hashes in `verification-evidence.json`.
- Verified: baseline 54/54; structural/dry-run/generated compilation RED; selected 1/1; domain 55/55; Maven 55/BUILD SUCCESS; zero pending; seal/chain/privacy/scope PASS.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with episodes 0063–0068 and future continuations.
- Next: independent read-only curator review. Do not claim crypto execution, broader failure mapping/exceptions, audit commit, application, adapter, provider, persistence, RL, preference, evaluation, or scenario completion.
