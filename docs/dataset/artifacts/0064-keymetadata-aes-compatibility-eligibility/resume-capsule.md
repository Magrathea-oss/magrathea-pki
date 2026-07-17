# Resume capsule — 0064-keymetadata-aes-compatibility-eligibility

- Commit `ced1c66a73f03ba9f059f18497aa952e8f24e1d4`; tree `c346795e2a39d3efc8844cc78380350b4b910b96`; requirements ADR-0013, REQ-KMS-KEY-LIFECYCLE-002, REQ-KMS-KEY-LIFECYCLE-008, REQ-KMS-ENCRYPTION-003.
- Behavior: algorithm-compatible immutable non-empty `KeyMetadata.usages`; EC_P256 accepts exactly SIGN; AES_256 accepts ENCRYPT, DECRYPT, or both; separate eligibility requires the matching usage and usable lifecycle.
- Signing/lifecycle preservation: `permitsContentSigning` explicitly requires EC_P256/SIGN/usable lifecycle; complete `KeyMetadata` specification passes 7/7, including activation, disable, and destruction copy behaviors.
- Files: exactly three paths listed with committed hashes in `verification-evidence.json` and the raw episode.
- Verified: baseline subject 6/6 and domain 49/49; compilation RED; selected 1/1; subject 7/7; domain 50/50; Maven verify; zero pending; seal/chain/pairing/privacy/scope PASS.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with `0063-closed-adr0013-aes-vocabulary` and all future continuations.
- Next: independent read-only curator review. Do not claim key generation, policy, nonce, envelope, custody, crypto execution, JCA/provider, application, adapter, persistence, RL, preference, evaluation, or scenario completion.
