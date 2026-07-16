# Resume capsule — 0063-closed-adr0013-aes-vocabulary

- Commit `9408084d20a1eabab3d48ad4653451325f6f3a65`; tree `d358d2dd59bbc4ebe2fcc4d364ffe264fadeb2d3`; requirements ADR-0013, REQ-KMS-ENCRYPTION-001, REQ-KMS-ENCRYPTION-003.
- Behavior: exact closed AES vocabulary across `KmsKeyAlgorithm`, `KmsKeyUsage`, `PolicyOperation`, and `KmsEncryptionScheme`; provider aliases and non-exact inputs reject without normalization or echo.
- Files: exactly ten paths listed in `verification-evidence.json`, with committed hashes recorded there and in the raw episode.
- Verified: baseline 48/48; structural/generated RED; first selected 1/1; final selected 1/1; full/module 49/49; zero pending; seal/chain/pairing/privacy/scope PASS.
- Generation: `call_M7T6QqZk9BrLMpeRnUEXCCLa|fc_025b02b90f08a385016a596955839c8191b29ea9ab56ed1fee` first created `KmsEncryptionScheme.java` with the exact `Generated enum skeleton:` result.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Partition: `kms-aes-gcm-vocabulary`; every future AES-GCM continuation must remain co-partitioned.
- Next: independent read-only curator review; no compatibility, nonce, envelope, custody, crypto execution, provider/JCA, application, persistence, RL, preference, evaluation, or completion claim.
