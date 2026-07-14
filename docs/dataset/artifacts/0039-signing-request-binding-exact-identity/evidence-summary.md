# Episode 0039 evidence summary

## Behavior

`SigningRequestBinding` is the pure-domain immutable complete logical audited `signContent` identity. Its six exact record components are `SigningOperationId`, trusted caller identity, `KeyHandle`, `SigningOperationKind`, `SigningScheme`, and `SigningRequestFingerprint`. Record equality and hash semantics use all components without normalization or derived data. Construction rejects null components and caller identities that are blank or exceed 512 UTF-8 bytes through stable non-echoing `INVALID_SIGNING_REQUEST_BINDING`.

This is one atomic identity behavior. It does not compute HMAC, accept content, classify conflicts, or add state, events, journals, application, or infrastructure behavior.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 395 events
- Events SHA-256: `1b2654bd5bba911ce2e60556453a1466b3f08d2eb96599ab73f50b6a5b2a217e`
- Metadata SHA-256: `32fea323f1db3d3b370c7399079352ac3b7af6222d5ce18c78a7f1b8e642e4f8`
- Seal SHA-256: `dacd2e566b25a954892e296f9ef24c0058ebe9dc6b4e3a8c2161407b1e209994`
- Hash chain: valid through `de43a5869bfc0ecf60e7872f3d785d575aa90a95adff5536cfad36d06ef32931`
- Tool execution pairs: 64 calls / 64 starts / 64 ends, exact IDs, names, and arguments
- Tool registry: runtime, metadata, and handoff agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject, typed failure, and specification were absent from the base tree.
- The no-profile baseline selected Java 8 and exited 64; the corrected Java 21 baseline passed 25/25 with zero pending before authoring.
- `javaspec describe` generated the initial specification and explicitly generated no production class.
- Production remained absent through the first specification edit.
- Structural dry-run reported the missing record and exact target path, exited 1, and wrote no files; no structural JSON report was emitted.
- `javaspec run --generate` first created `SigningRequestBinding.java`, emitted the exact `Generated record skeleton:` path, and remained RED because the generated record accepted invalid construction. The assertion RED report is complete and hash-bound.
- A bounded compact constructor and behavior-coupled typed failure established GREEN. A specification-only typed-exception refactor and final 513-ASCII-byte boundary example followed; final gates were rerun.
- Final sealed verification: selected 1/1, full KMS JavaSpec 26/26, installed Maven module 26 tests plus JavaSpec 26/26, zero pending.
- A pristine archive omits ignored `trust-engine-kms-domain/target/generated-sources/javaspec/spec/com/magrathea/trustengine/kms/signing/SigningRequestBindingSpecSupport.java`. Run `mvn -pl trust-engine-kms-domain verify` before direct selected, subject, or domain JavaSpec replay.
- Independent dataset-writer validation passed seal, chain, exact tool pairing, ancestry, scope, source hashes, and patch. Runtime replay was not performed under workflow ownership, so no independent replay claim is made.

The installed agent-contract validator retains four pre-existing repository-policy text failures; no out-of-scope repair was attempted. The structured SFT derivation is quarantined pending independent curator review and is co-partitioned with episodes 0035–0038 in `kms-signing-operation-identity`. No RL, preference, or evaluation artifact exists.
