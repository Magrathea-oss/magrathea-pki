# Episode 0035 evidence summary

## Behavior

`SigningOperationId` is an exact canonical signing-operation identity. It accepts only 22-character ASCII unpadded base64url strings whose canonical decoding is exactly 16 bytes, preserves the exact token with record value semantics, and rejects null, wrong length, padding, invalid alphabet, non-ASCII, and noncanonical aliases through `InvalidSigningOperationIdException`. The failure exposes stable code `INVALID_SIGNING_OPERATION_ID` and a bounded message that never echoes the input.

This is one atomic identity invariant. No request binding, HMAC, coordinator, state machine, journal, event, persistence, use case, replay, adapter, or provider behavior was added.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 344 events
- Events SHA-256: `8feb15b1ef6191d3eb97a892f2b02fec9869a0dfd7e2913499da21d3f254eaaf`
- Metadata SHA-256: `0bf2b30ecc65b0810424e5153a48226b05687a3f5caeb9028817718fbcc7c7e2`
- Seal SHA-256: `d5b534b907ec81d3118066aa80ad746ca4c4e724955f89e4df6888fc07bb7322`
- Hash chain: valid through `4732288ecf7846753c932fa830a499d1aebeef1f6dd8e1216aabcec553471537`
- Tool execution pairs: 61 calls / 61 starts / 61 ends, exact IDs, names, and arguments
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject and specification were absent from the base tree.
- Setup corrections retained: wrong relative JavaSpec help path (127) and Java 8 profile mismatch (64).
- The corrected Java 21 baseline passed 21/21 with zero pending before authoring.
- `javaspec describe` generated the initial specification and explicitly generated no production class.
- The first selected RED reported the missing record, prompted without generation, wrote no production, and emitted no JSON report. The following explicit dry-run retained the same missing-record structural RED.
- `javaspec run --generate` first created `SigningOperationId.java`, emitted the exact `Generated record skeleton:` path, and compilation remained RED because `InvalidSigningOperationIdException` was absent.
- The generated shell was replaced with canonical decode/re-encode validation, and the typed non-echoing failure was added.
- Final sealed verification: selected 1/1, full KMS JavaSpec 22/22, installed Maven success before and after commit, zero pending examples.
- The absent Maven wrapper failure (127) is retained before the successful installed Maven invocation.
- Independent dataset-writer validation passed seal, hash chain, exact tool pairing, ancestry, scope, source hashes, and patch. Active workflow ownership enforcement blocked runtime replay, so no independent runtime replay claim is made.

The installed agent-contract validator reports four pre-existing repository-policy text failures. The structured SFT derivation is quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
