# Episode 0044 evidence summary

## Behavior

`SigningTerminalResult` is one atomic pure-domain exhaustive terminal-result behavior. It is a sealed interface permitting exactly `SigningSuccessResult`, `SigningFailureResult`, and `SigningUncertainResult`; their polymorphic outcomes are exactly `SUCCESS`, `FAILURE`, and `OUTCOME_UNCERTAIN`. The three `implements` additions are mechanically required by the same union behavior. Existing success DER validation/copying, failure code/null invariants, uncertainty semantics, record components, equality, hashing, and state remain unchanged.

No transition, phase, state machine, release gate, journal, event, replay, application, or infrastructure behavior is added.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 323 events
- Events SHA-256: `9e5763986fd3b4280ec1841c98f8a10bbbb2f9c6317fa53dd6680a5a2bd9d05e`
- Metadata SHA-256: `73bd4d2fde2ad206b789854cdeb375f5fc0d8affcf1ff51571705dfbc22a5506`
- Seal SHA-256: `01bd3a0a4f932e022dc8817dba8549766a656b3ef5c70d483430cce70b60e4fb`
- Hash chain: valid through `ac12325cb7fcc32a51240dde41617edae0aa9eeace4d2ea89ce416648916d0aa`
- Tool execution pairs: 64 calls / 64 starts / 64 ends, exact IDs, names, and arguments
- Derived structured view: 31 exact tool pairs / 63 messages; canonical message SHA-256 `140a85701a09f5673f81b1fba44a8e01b4343e8f724bdd25ffba3d74e8418d7d`
- Tool registry: sealed runtime and metadata agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; final handoff preserves differing `0002f305bc07d285a9e69d3ea67b9980aa8107ff9dc9844c03d4c8fca046a2eb` as a non-blocking provenance warning
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject and specification were absent from base `0f07555d3fb0a2fe35147a816dc17fc24bc4bb7b` / `1c04ff9fbf4b5170eac297e9754099f7475ba9d4`.
- Exact launcher fingerprint preceded both baseline attempts. The first baseline omitted `--profile java21` and exited 64; the authoritative Java 21 baseline passed 30/30 with zero pending, and Maven verify passed.
- `javaspec describe` generated the initial specification/support and explicitly no production class. Production remained absent through the first specification edit.
- The selected structural RED and generation dry-run reported the missing interface and exact target, exited 1, and wrote no production.
- `javaspec run --generate` first created `SigningTerminalResult.java`, emitted `Generated interface skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningTerminalResult.java`, and remained compilation RED with three incompatible assignments and three missing `outcome()` calls.
- The smallest coherent GREEN sealed the interface, permitted exactly the three prior records, declared `outcome()`, and mechanically made those records implement it. No payload or invariant logic changed.
- Final sealed verification passed selected 1/1, full KMS JavaSpec 31/31, Maven module verify, XML-confirmed 18 suites/31 tests, and zero failures/errors/skips/pending.
- A pristine archive omits ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningTerminalResultSpecSupport.java`. Run `mvn -pl trust-engine-kms-domain verify` before direct selected/full JavaSpec replay.
- Dataset-writer independently validated seal, chain, 64/64/64 tool pairing, ancestry, exact five-path scope, source hashes, patch, and static semantics. Runtime domain replay was not performed under workflow ownership, so no independent replay claim is made.

The installed agent-contract validator retains four pre-existing repository-policy text failures; no out-of-scope repair was attempted. The structured SFT derivation is privacy-validated and quarantined pending independent curator review, co-partitioned with episodes 0035–0043 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
