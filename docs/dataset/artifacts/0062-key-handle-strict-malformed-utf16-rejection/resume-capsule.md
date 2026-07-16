# Resume capsule — 0062-key-handle-strict-malformed-utf16-rejection

- Commit `62bbd76aa7c2ea79f7dc748adb0d452daf4e36d6`; tree `bb7b112ad36540dc954f6c8aa5ce14314819e8a8`; requirement REQ-KMS-KEY-AUDIT-004.
- Behavior: `KeyHandle` rejects malformed UTF-16 before strict UTF-8 sizing while preserving exact/no-normalization valid Unicode, null NPE, record equality/hash, and the 255-byte boundary.
- Files: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyHandle.java` `3c4490f2255069523a11e7455f58c2e5a859e2669f8dfc9cefc2cfa42e002493`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/key/KeyHandleSpec.java` `6b620ebbdebf3e6660a43fff6f2b3dbe45c42191714482be6d9b064342efb44a`.
- Verified: baseline 2/2; RED 0/1; selected 1/1; subject 3/3; module 48/48; clean Maven-first replay PASS; exact two paths; seal/chain/pairing/privacy PASS.
- Prerequisite: run `mvn -pl trust-engine-kms-domain verify` before direct JavaSpec in a clean archive.
- Limitation: clean base/final reactors each have one unrelated lifecycle failure plus 28 undefined steps; no domain regression.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Partition: `kms-key-policy-identity`, with incident-0006 and episodes 0050–0061.
- Next: independent read-only curator review; no policy-event/storage/serializer/application/adapter/provider/persistence/RL/preference/evaluation/completion claim.
