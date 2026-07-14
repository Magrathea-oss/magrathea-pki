# Episode 0037 evidence summary

## Behavior

`SigningRequestFingerprint` is an immutable opaque 32-byte commitment value. It accepts exactly 32 bytes, defensively copies constructor input and accessor output, implements content-based equality and hashing, and rejects null or wrong-length input with stable typed code `INVALID_SIGNING_REQUEST_FINGERPRINT` without echoing bytes.

This is one atomic value behavior. It does not compute HMAC, accept content, expose a digest or correlation identifier, or implement request binding, coordination, journaling, application, or infrastructure behavior.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 263 events
- Events SHA-256: `341341923ddea2231f91112fa41024e31c34bcdfad672b40cbed12b0caa82084`
- Metadata SHA-256: `830fb0b79224817177144802d68a210d7c89a27ef921e0a3dcb83398a69d4bce`
- Seal SHA-256: `a677b39f4e76878b5c14898431cef4456230603a686c765ce7a3e95534e1edfb`
- Hash chain: valid through `591a0a5ac14f17127defd507b9b1d39f96fa4371d97873d04fed278883117f0d`
- Tool execution pairs: 48 calls / 48 starts / 48 ends, exact IDs, names, and arguments
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject and specification were absent from the base tree.
- Setup corrections are retained: the repository-root module-relative baseline exited 127, then the no-profile baseline selected Java 8 and exited 64.
- The corrected Java 21 baseline passed 23/23 with zero pending before authoring.
- `javaspec describe` generated the initial specification and explicitly generated no production class.
- Production remained absent through the first specification edit.
- Selected normal run and dry-run established the missing record and exact target path without writing production.
- `javaspec run --generate` first created `SigningRequestFingerprint.java`, emitted the exact `Generated record skeleton:` path, and compilation remained RED because the typed exception and approved `bytes()` accessor were absent.
- The generated component name `suppliedBytes` was mechanically inferred; the bounded GREEN replaced the shell with the approved `bytes` domain component and behavior.
- Final sealed verification: selected 1/1, full KMS JavaSpec 24/24, installed Maven module 24/24, zero failures, errors, skipped, or pending.
- The missing Maven wrapper exit 127 and installed-Maven correction are retained.
- RED JSON reports were absent because JavaSpec stopped before example execution; exact outputs and final report inventory are retained.
- A post-commit hash action explicitly reconstructed the initial specification hash from an earlier captured read. It is preserved as reconstruction, excluded from the causal candidate, and not used as contemporaneous pre-edit evidence.
- Independent dataset-writer validation passed seal, chain, exact tool pairing, ancestry, scope, source hashes, and patch. Runtime domain replay was not performed under workflow ownership, so no independent replay claim is made.

The installed agent-contract validator reports four pre-existing repository-policy text failures; no out-of-scope repair was attempted. The structured SFT derivation is quarantined pending independent curator review and is co-partitioned with episodes 0035 and 0036 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
