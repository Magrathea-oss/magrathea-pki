# Episode 0038 evidence summary

## Behavior

`SigningScheme` is the pure-domain stable identity for the initial audited signing scheme. Its closed vocabulary contains only `SHA_256_WITH_ECDSA`, whose explicit persisted/wire token is exactly `SHA_256_WITH_ECDSA`. Lookup is exact, case-sensitive, whitespace-sensitive, null-safe, and returns `Optional.empty()` for non-members.

This is one atomic stable-vocabulary behavior. It does not depend on application `ContentSigningAlgorithm` and does not add another algorithm, request binding, HMAC, signing execution, state machine, journal, event, application, or infrastructure behavior.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 323 events
- Events SHA-256: `5be743778ecc56b597e8b6cd617a47daa43826e21c56d022efaa5e67ecebe315`
- Metadata SHA-256: `532eaf17cd3fc00cae3769bccf8f7ce2d8ae00856295a19ac55f349542012ed2`
- Seal SHA-256: `f2edbf49594502c51d474ee26fca9871b4a0404c01770ff7cd75f4d49fffda99`
- Hash chain: valid through `bd5c402fdcad3760b56c92efde1852fe00fc6643f5ad8e70df8335608771225d`
- Tool execution pairs: 52 calls / 52 starts / 52 ends, exact IDs, names, and arguments
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject and specification were absent from the base tree.
- Setup corrections are retained: the repository-root module-relative baseline exited 127, then the no-profile baseline selected Java 8 and exited 64.
- The corrected Java 21 baseline passed 24/24 with zero pending before authoring.
- `javaspec describe` generated the initial specification and explicitly generated no production class.
- Production remained absent through the first specification edit.
- Selected normal run and dry-run established the missing enum and exact target path without writing production.
- `javaspec run --generate` first created `SigningScheme.java`, emitted the exact `Generated enum skeleton:` path, and compilation remained RED with nine diagnostics because the approved constant and lookup API were absent.
- Final sealed verification: selected 1/1, full subject 1/1, full KMS JavaSpec 25/25, installed Maven module 25/25, zero pending.
- Structural and generated compilation RED emitted no requested JSON reports; exact sealed outputs remain causal evidence.
- A pristine archive omits ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningSchemeSpecSupport.java`. Run `mvn -pl trust-engine-kms-domain verify` before direct selected, subject, or domain JavaSpec replay.
- Independent dataset-writer validation passed seal, chain, exact tool pairing, ancestry, scope, source hashes, and patch. Runtime replay was not performed under workflow ownership, so no independent replay claim is made.

The installed agent-contract validator reports four pre-existing repository-policy text failures; no out-of-scope repair was attempted. The structured SFT derivation is quarantined pending independent curator review and is co-partitioned with episodes 0035–0037 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
