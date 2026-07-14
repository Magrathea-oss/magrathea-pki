# Episode 0041 evidence summary

## Behavior

`SigningSuccessResult` is one atomic pure-domain terminal-success payload behavior. It preserves an exact EC P-256 DER ECDSA-Sig-Value with defensive input/output copies and byte-content equality/hash semantics. It accepts only a DER SEQUENCE containing exactly two minimally encoded positive INTEGERs `r` and `s`, each in `1..n-1` for the P-256 order, with no trailing bytes and total size at most 72 bytes. It always represents `SigningTerminalOutcome.SUCCESS`. Null, malformed, oversized, non-minimal, non-positive, and out-of-range provider values fail with `SIGNING_PROVIDER_INVALID_RESULT`; the exception never echoes signature bytes.

No operation identity, journal commitment, failure/uncertain result type, state transition, release/replay, application, or infrastructure behavior is added.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 315 events
- Events SHA-256: `e8504992e224e30c514b712a04d5e3ad1d14c8c4032d9523a8e2fbb8107d9a75`
- Metadata SHA-256: `53ab127f95db78cdc6b61ccc91246bf723615f1b3ee1af54d37a09ac45cc3215`
- Seal SHA-256: `c01b3e96e0bc671c37732a51cee97d2f0f2788935c7963e1bcaa5e020fea65f3`
- Hash chain: valid through `8835e772d21061a784f8588a0e0a9e757148c8b01910c82ca82085602d6db820`
- Tool execution pairs: 65 calls / 65 starts / 65 ends, exact IDs, names, and arguments
- Derived structured view: 30 exact tool pairs / 62 messages; canonical message SHA-256 `b60614af89f7387148c8ada1a5546f5ee050502b92d052015c88f35bb86d7710`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject and specification were absent from base `c4595bcd8f11e599c993f5e8a056919a281aca97` / `6fdfbbf29f868d4e879029400206845e3cbab0be`.
- Exact launcher fingerprint preceded the authoritative Java 21 baseline, which passed 27/27 with zero pending.
- `javaspec describe` generated the initial specification/support and explicitly no production class. Production remained absent through the first specification edit.
- Structural dry-run reported the missing record and exact target path, exited 1, and wrote no files.
- `javaspec run --generate` first created `SigningSuccessResult.java`, emitted `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningSuccessResult.java`, retained one generated `outcome()` stub, and remained compilation RED because the stable typed exception did not yet exist.
- The bounded record implementation added exact DER/P-256 validation, defensive value semantics, and `SUCCESS`; the behavior-coupled exception added stable code/message without bytes.
- The first selected execution failed only because the generated fluent array assertion used Java reference equality. The specification removed that semantically incorrect duplicate while retaining explicit `Arrays.equals` content and defensive-copy checks; production was not changed after this failure.
- Final sealed verification passed selected 1/1, full KMS JavaSpec 28/28, installed Maven module verify with 28 tests and JavaSpec 28/28, and zero pending.
- Requested JavaSpec JSON reports were not emitted; exact sealed command output is retained and the Maven log SHA-256 is `b07b7b7095149320f6e3251692174a7779d773cb63de5a0b38b2bd712f60b340`.
- A pristine archive omits ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningSuccessResultSpecSupport.java`. Run `mvn -pl trust-engine-kms-domain verify` before direct selected/full JavaSpec replay.
- Dataset-writer independently validated seal, chain, 65/65/65 tool pairing, ancestry, scope, source hashes, patch, and semantics. Runtime domain replay was not performed under workflow ownership, so no independent replay claim is made.

The installed agent-contract validator retains four pre-existing repository-policy text failures; no out-of-scope repair was attempted. The structured SFT derivation is quarantined pending independent curator review and co-partitioned with episodes 0035–0040 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
