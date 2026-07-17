# Resume capsule — 0070-keymetadata-empty-usages-least-capability

- Commit `35841407c9bf746f66c1de14cd26d0ff8b46f7a4`; tree `91e78cd280bea9aac39601a7cfc8e5cc2590f3a4`; requirement REQ-KMS-SIGNING-003.
- Behavior: `KeyMetadata` accepts an empty immutable intrinsic usage set as a least-capability state. Empty EC_P256/AES_256 metadata permits no signing, encryption, or decryption and survives every lifecycle copy.
- Compatibility: nonempty EC_P256 members remain SIGN-only; nonempty AES_256 members remain ENCRYPT/DECRYPT-only; null and incompatible members remain rejected through stable non-echoing `INVALID_KEY_METADATA`.
- Existing subject: `KeyMetadata` and `KeyMetadataSpec` existed at base; no repeated `describe` or production generation was required.
- Files: exactly three KMS domain production/specification paths with hashes in `verification-evidence.json`.
- Verified: domain baseline 55/55; meaningful construction RED 0 passed/1 broken; selected 1/1; KeyMetadata 8/8; domain 56/56; JDK 21 module and full reactor passed; REQ-KMS-SIGNING-003 returned typed key-usage denial without a provider call; zero pending.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with episodes 0063–0069 as a continuation/regression-repair family.
- Next: independent read-only curator review. Do not claim Gherkin, glue, application, provider, persistence, crypto execution, RL, preference, evaluation, or broader scenario completion.
