# Episode 0046 evidence summary

## Behavior

`SigningRequestBinding.relationTo` is pure and symmetric. Complete exact binding equality yields `EXACT_MATCH`; equal operation ID with any other bound difference yields `OPERATION_ID_CONFLICT`; a different operation ID yields `DIFFERENT_OPERATION`. Null comparison fails closed with fixed non-echoing `INVALID_SIGNING_REQUEST_BINDING_COMPARISON`. No state, reservation, persistence, provider, replay/admission, or application conflict translation is added.

## Trace and RED/GREEN

- RAW_EVENT_STREAM, spec-driven v9; complete exit-0 seal with 509 events.
- Events / metadata / seal SHA-256: `60688a69e3a2008fd928c48294c98e35a7af7ce682ab6736f8cf6d3fb45f95c8` / `108aee676a07c5747a01f6fe056730289f226245c3b5653d9a2d52e69e61715f` / `bffc48a660a775afe1615f285ae4008fdac94603be6b490bf2c15771f7bebee9`.
- Canonical chain valid through `779a551382a5dae35d46cebb2c299dd9370dfbc08a0ba1a62a47f162996c8c96`; 83 calls/starts/ends pair exactly.
- Derived view: 41 exact pairs / 84 messages; canonical messages SHA-256 `42d46bb5efff4f1a014ba26cc7f8393ea41ec2c7e31ee9ddda92033c9ed69205`.
- Runtime, metadata, and handoff tool-registry fingerprints agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`.
- JavaSpec RC4-dev-4a140c9 JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` was captured before baseline.
- The first baseline omitted Java 21 and exited 64; corrected subject 1/1 and full 32/32 baselines preceded authoring.
- The first RED also contained a `KeyHandle.value()` specification typo. A source read and one-token correction preceded the authoritative missing-production-member compilation RED.
- Existing-subject `run --generate --dry-run` correctly reported no pending generation/update work and wrote nothing; its classpath-less skipped example is retained and is not the RED source.
- The coherent GREEN added the relation enum, typed non-echoing failure, and pure classifier. After first GREEN, the spec separated caller/key/fingerprint conflict examples without production change and all final gates reran.
- Final selected 1/1, subject 2/2, full 33/33, Maven 33, and zero pending passed. The compilation RED report was absent, while complete sealed compiler output remains.
- Pristine replay requires `mvn -pl trust-engine-kms-domain verify` before direct JavaSpec commands. Dataset-writer runtime replay is not claimed.

The privacy-validated view is quarantined for independent curator review and co-partitioned with episodes 0035–0045. No RL, preference, or evaluation artifact exists.
