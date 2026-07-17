# Resume capsule — 0065-nonce-fixed-field-immutable-eight-byte

- Commit `288d7dc8d67bc6b6ca87b5b1a9dc800a1277eeb4`; tree `af84c7ae3d84c192aa67bb25ebf0cfb8a74a9731`; requirements ADR-0013, REQ-KMS-KEY-LIFECYCLE-002, REQ-KMS-PLAINTEXT-CUSTODY-017.
- Behavior: immutable exact-eight-byte `NonceFixedField`, stable non-echoing typed rejection, defensive input/output copies, exact-byte preservation, and byte-content equality/hash.
- Generation: successful `describe`; production absent through spec edit and structural RED; `call_typhbgTVpbvUweYUaTEG208f|fc_06b4229c6e2c9e0c016a5979931eac81919891843ef2cac842` first created the production path with exact `Generated record skeleton:` output.
- Files: exactly three paths listed with committed hashes in `verification-evidence.json` and the raw episode.
- Verified: baseline 50/50; structural/generated RED; selected and subject 1/1; domain/Maven 51/51; zero pending; seal/chain/pairing/privacy/scope PASS.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with `0063-closed-adr0013-aes-vocabulary`, `0064-keymetadata-aes-compatibility-eligibility`, and future continuations.
- Next: independent read-only curator review. Do not claim nonce generation, counter/construction, journal, envelope, custody operation, crypto execution, provider/JCA, encoding aliases, application, adapter, persistence, RL, preference, evaluation, or scenario completion.
