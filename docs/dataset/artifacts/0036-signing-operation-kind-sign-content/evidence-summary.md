# Episode 0036 evidence summary

## Behavior

`SigningOperationKind` is the initial provider-neutral audited signing-operation vocabulary. It contains only `SIGN_CONTENT`, exposes the explicit persisted/wire token `SIGN_CONTENT`, and resolves tokens through exact, case-sensitive `Optional` lookup. Lowercase, surrounding whitespace, null, and `SIGN_PREHASHED` are unknown.

This is one atomic stable-vocabulary identity behavior. No request binding, fingerprint/HMAC, scheme, signing execution, signPrehashed support, coordinator, state machine, event, journal, persistence, application, or infrastructure behavior was added.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 317 events
- Events SHA-256: `894ccb1a9f4b0b0b5193ca0f85efc184eb345474c32d84ad4370ea8cfe67b465`
- Metadata SHA-256: `631dee7bcef7b89f82f55eff51483cb033d5692611a352b7c0e3b1562a65c53f`
- Seal SHA-256: `ae97eafb44d72f69a0739522ec056b64701cdc068e684a58e53184b592c89ad9`
- Hash chain: valid through `73a79a4d8e2781a01219e21d905e08de6ffd5bf02f14cd6749edd87a3daf9674`
- Tool execution pairs: 51 calls / 51 starts / 51 ends, exact IDs, names, and arguments
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject and specification were absent from the base tree.
- Setup corrections are retained: wrong relative fingerprint path exited 127; two no-profile JavaSpec baseline invocations selected Java 8 and exited 64.
- The corrected Java 21 baseline passed 22/22 with zero pending before authoring. Its `--generate` flag encountered no missing existing subject and did not create `SigningOperationKind`.
- `javaspec describe` generated the initial specification and explicitly generated no production class.
- Production remained absent through the first specification edit.
- Selected dry-run established the missing enum and exact predicted skeleton path without writing production.
- `javaspec run --generate` first created `SigningOperationKind.java`, emitted the exact `Generated enum skeleton:` path, and compilation remained RED with nine missing `SIGN_CONTENT`/`findByWireToken` diagnostics.
- One bounded edit replaced the empty generated enum with the sole constant, explicit token, and exact lookup.
- Final sealed verification: selected 1/1, full KMS JavaSpec 23/23, Maven module 23 tests/examples, zero failures, errors, skipped, or pending.
- Requested RED JSON reports were absent because JavaSpec stopped during pending generation/compilation; exact outputs and the later ENOENT/report inventory are retained.
- Independent dataset-writer validation passed seal, chain, exact tool pairing, ancestry, scope, source hashes, and patch. Runtime domain replay was not performed under workflow ownership, so no independent replay claim is made.

The installed agent-contract validator reports four pre-existing repository-policy text failures; no out-of-scope repair was attempted. The structured SFT derivation is quarantined pending independent curator review and is co-partitioned with episode 0035 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
