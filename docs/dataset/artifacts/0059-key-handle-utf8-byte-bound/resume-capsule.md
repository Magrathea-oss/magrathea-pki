# Resume capsule — 0059-key-handle-utf8-byte-bound

- Commit: `68ee16848a66e990950b9e6993b37b9f6e98b6f3`; tree: `b9be174c364ddaef7871694c49c43738c5b6985c`.
- Requirements: ADR-0012, REQ-KMS-KEY-AUDIT-004; closes the separate finite-bound gap recorded by incident-0006.
- Behavior: `KeyHandle` preserves exact opaque values whose UTF-8 encoding is at most 255 bytes and rejects larger encodings with fixed non-echoing `InvalidKeyHandleException`; the existing null `NullPointerException` contract and record equality/hash remain unchanged.
- Subject boundary: existing subject; no describe/generate action is required (`productionCreationMode=NOT_APPLICABLE_EXISTING_SUBJECT`).
- Files/hashes: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/InvalidKeyHandleException.java` `94f8c4e9da881b963a961543591edd5ace343c6d3eacbb55689df6aa23b320a8`; `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyHandle.java` `39b66474ec1c81a9536109de6b90f3c99023fc7777c17ebb26a0d3d45679b5e2`; `trust-engine-kms-domain/src/test/java/spec/com/magrathea/trustengine/kms/key/KeyHandleSpec.java` `a9aa900839c47d58d4dec883bbb8402efee0141f8957f402479d2d9af83cca68`.
- Last verified: baseline 44/44; compilation RED; selected 1/1; subject 2/2; full domain 45/45; module verify; full reactor verify; zero pending; static chain/scope/Git chronology checks pass.
- Last failures/warnings: unsupported bash workdir baseline exit 127; selected missing-member compilation RED exit 1; absent RED report; non-critical reactor discovery warnings; registry mismatch disclosed.
- Provenance warning: The sealed process runtime reports combined tool-registry fingerprint e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d, while immutable trajectory metadata and the implementation handoff report combined fingerprint e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5; valuesAgree=false. All exact values are preserved without normalization; this is a non-blocking provenance warning pending independent curator review.
- Unresolved: independent curator review; no dataset-writer runtime replay; no `PolicyDenialEvent`, policy, audit persistence, application, adapter, provider, RL, preference, evaluation, or scenario-completion claim.
- JavaSpec: `1.0.0-RC4-dev-4a140c9` JAR `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Partition: `kms-key-policy-identity`, co-partition episodes 0050 through 0058.
- Next: read-only curator review of exact raw/candidate/seal hashes, existing-subject RED→GREEN chronology, UTF-8 multibyte boundary, preserved null/equality contracts, privacy, registry mismatch, exact three-file scope, reactor evidence, and partition; never silently rewrite immutable bytes.
