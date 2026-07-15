# Resume capsule — 0045 signing operation state release gate

- Current implementation commit/tree: `d253131dbeffa8fe418a533e8d75f2bf4e4a2545` / `9926b30db7e112a0fb25e45e06e94412f7d6f322`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-002`, `006`, `007`, `008`
- Behavior: exact binding/result identity survives the strict four-phase protocol; release is eligible only after terminal audit; invalid state/transition fails closed with fixed `INVALID_SIGNING_OPERATION_TRANSITION`
- Owner: `spec-driven`
- Source hashes: failure `94f029db742996152748948471e8bfebc97b114e125a39618cf5edf80f3dc4e5`; phase `e8fae1f82cb913e63215c97014b691e996ebf17c3cda2668e392f5738e937473`; state `1efdbb2e12d9973f3f3c7e76c1c629bea996a17b408762de4d6867e373ee930e`; spec `ffc00e19f91c65b877ce5d5d26883a06c3a4659ea2faa1f1d1715b7659dd559f`
- Last verified: sealed baseline 31/31, selected 1/1, full 32/32, Maven verify, zero pending; independent static checks passed
- Last failure: JavaSpec-generated exact record skeleton remained compilation RED on missing phase/API/failure and generated-support fixture collision
- Production creation: `JAVASPEC_RUN_GENERATE`, call `call_y3wNcwzyiTIdn5krKzLkIgB9|fc_0224651f703a587f016a56dcc602a081919f79d46f58380e58`, exact `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningOperationState.java`
- Replay: first `mvn -pl trust-engine-kms-domain verify` to regenerate ignored support, then direct JavaSpec; dataset-writer replay not claimed
- JavaSpec JAR SHA-256: `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Recording: handoff false flag preserved; explicit planner delegation and repository ownership authorize recording
- Partition: `kms-signing-operation-identity`, co-partition episodes 0035–0044
- Unresolved: independent curator review, runtime replay, pristine support generation; persistence/recovery/replay/audit-event/provider/application/infrastructure and RL/preference/evaluation remain separate
- Next: parent delegates read-only episode 0045 review to `dataset-curator`.
