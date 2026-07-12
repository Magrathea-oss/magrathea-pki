# Episode 0019 evidence summary

## Decision

`ACCEPTED_RAW` / `BEHAVIOR_VERIFIED` from a sealed `RAW_EVENT_STREAM`. Promotion remains blocked pending independent dataset-curator review.

## Proven chronology

- Launcher fingerprint: sequences 25/26, before the successful JavaSpec baseline at 157/158.
- New subject and specification absent: 163/164.
- `javaspec describe`: 169/170 created `KeyMetadataSpec.java` and explicitly generated no production class.
- First specification edit: 199/200; production was still absent.
- Meaningful structural RED: 229/230 identified the missing record and exact target while writing no files.
- First production creation: `javaspec run --generate` at 241/242, tool call `call_aGLUp3gAAAZeojO7HlMv0TsH|fc_045b268c61a6d0fd016a540930c21c8191adb9e654d3d48235`, reporting `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/key/KeyMetadata.java`.
- Minimal production completion: 265/266 renamed the generated component to `usages`, removed the stub, and added only `Set.copyOf(usages)`.
- Lazy-construction correction: the 289/290 failure (`expected [SIGN], got []`) occurred because the caller set was cleared before JavaSpec materialized the subject. The specification-only edit at 301/302 moved an existing accessor assertion before mutation; it did not change the immutable-snapshot expectation.
- GREEN: selected 1/1 at 325/326; full KMS 6/6 at 337/338; Maven/JavaSpec module 6/6, zero pending, at 355/356.

All 71 starts and 71 ends pair exactly by sealed `toolCallId`; the hash chain and seal digests pass. The implementation commit is a direct child of the base and changes only `KeyMetadata.java` and `KeyMetadataSpec.java`. `KeyHandle` remains separate.
