# Episode 0042 evidence summary

## Behavior

`SigningFailureResult` is one atomic pure-domain definite-provider-failure behavior. It is an immutable one-component record carrying only `SigningFailureCode.SIGNING_PROVIDER_FAILURE`, reports `SigningTerminalOutcome.FAILURE`, and uses exact record value semantics. The closed initial code has explicit wire token `SIGNING_PROVIDER_FAILURE`; lookup is null-safe and exact, including case and whitespace sensitivity. Null result construction fails with a fixed non-echoing message. Reflection verifies the result shape contains only `code`, excluding signature bytes, provider-native detail, exception text, content, digest, and secrets. Uncertain outcomes remain separate.

No free-form failure parameters, uncertain result, state transition, event, journal, replay, application, or infrastructure behavior is added.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 341 events
- Events SHA-256: `e02d9609dd6de05b5748840fc2862db5fed0f54ce32281a3f26a67ad541b7b88`
- Metadata SHA-256: `ebc87f93f9dca487539adbd27bd1016bd28f8765ec0c50948499eb29d57c360d`
- Seal SHA-256: `a10860729c0a2d5326409e4e4b25c97fe5afd388c1dfb526598e6a560231de46`
- Hash chain: valid through `475c499131ec51587aa47099b9bdad9f0ef741705c1592bbf251eed6391edca2`
- Tool execution pairs: 55 calls / 55 starts / 55 ends, exact IDs, names, and arguments
- Derived structured view: 26 exact tool pairs / 54 messages; canonical message SHA-256 `9fdd933e61c750a5a8fbdfcccca4a51b7d308a5a3e6e2f8ce5bcb64be68485f9`
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject, code, and specification were absent from base `89f668c98def1304a29eae418365e8fa7ab7f86b` / `dcfee1c35a409ac5d38627b2aafb34e159e6ef67`.
- Exact launcher fingerprint preceded both baseline attempts. The first baseline omitted `--profile java21` and failed Java 8 compatibility before authoring; the authoritative Java 21 baseline passed 28/28 with zero pending.
- `javaspec describe` generated the initial specification/support and explicitly no production class. Both production paths remained absent through the first specification edit.
- The first dry-run exposed JavaSpec's `AMBIGUOUS_RECORD_COMPONENT_NAME` for an inline enum constant expression. Rebinding that same value to local variable `code` changed no behavior and enabled deterministic record-component inference.
- The corrected structural dry-run reported the missing record and exact target path, exited 1, and wrote no production.
- `javaspec run --generate` first created `SigningFailureResult.java`, emitted `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningFailureResult.java`, retained one generated `outcome()` stub, and remained compilation RED because `SigningFailureCode` did not yet exist.
- The smallest coherent GREEN added the behavior-coupled closed code vocabulary, exact lookup, result null invariant, and `FAILURE` outcome.
- Final sealed verification passed selected 1/1, full KMS JavaSpec 29/29, installed Maven module verify with 29 tests and JavaSpec 29/29, and zero pending.
- The Maven log SHA-256 is `bba0496f897b2e0ccaa426c241216aec21483ea19da0422e1958c707e5d4256d`.
- A pristine archive omits ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningFailureResultSpecSupport.java`. Run `mvn -pl trust-engine-kms-domain verify` before direct selected/full JavaSpec replay.
- Dataset-writer independently validated seal, chain, 55/55/55 tool pairing, ancestry, scope, source hashes, patch, and semantics. Runtime domain replay was not performed under workflow ownership, so no independent replay claim is made.

The installed agent-contract validator retains four pre-existing repository-policy text failures; no out-of-scope repair was attempted. The structured SFT derivation is quarantined pending independent curator review and co-partitioned with episodes 0035–0041 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
