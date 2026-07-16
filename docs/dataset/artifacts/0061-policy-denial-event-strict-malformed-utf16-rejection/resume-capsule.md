# Resume capsule — 0061-policy-denial-event-strict-malformed-utf16-rejection

- Commit: `fcb27c6437b29aee51131af8840085fd5fa5be96`; tree: `a196165be315cba8b184fc3c9c87866c4019edaf`.
- Requirement: REQ-KMS-KEY-AUDIT-004.
- Behavior: existing `PolicyDenialEvent` rejects malformed UTF-16 caller identities before strict UTF-8 sizing, preserves valid Unicode exactly without normalization, and retains the 512-byte boundary plus stable non-echoing rejection.
- Files/hashes: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicyDenialEvent.java` `bcb53016ac9b3edcfeb1a3b98ded504c51c411c8d4fc6bb082a61c899bdfa198`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/policy/PolicyDenialEventSpec.java` `c96e33262c63b12dfa378a75314dc15a1cd33ceaa9206b9a317f83463c442e1b`.
- Last verified: baseline 1/1; expectation RED 0/1; selected 1/1; subject 2/2; full domain 47/47; module 47/BUILD SUCCESS; zero pending; exact two-path direct-child commit; seal/chain/tool chronology/privacy pass.
- Last failure/limitation: full reactor exits 1 with 28 rewritten REQ-KMS-KEY-AUDIT-004 undefined Story BDD steps. The same 28 errors reproduce at base `dd1056b2409a639079378394c43de71d0d2ba586`; owner `STORY_DRIVEN`; not a behavior regression. Base also has one unrelated lifecycle count assertion.
- Provenance warning: runtime combined tool-registry fingerprint `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve exact `valuesAgree=false` pending independent curator review.
- Unresolved: independent curator review; no dataset-writer runtime replay; no storage/serializer/application/adapter/provider/persistence/RL/preference/evaluation/completion claim.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Partition: `kms-key-policy-identity`, co-partition episodes 0050–0060 and incident-0006.
- Next: read-only curator review of exact raw/candidate/seal hashes, 44-pair chronology, privacy, registry warning, existing-subject RED→GREEN, 47/47 module evidence, exact two-path scope, reactor/base reproduction, and partition. Never silently rewrite immutable bytes.
