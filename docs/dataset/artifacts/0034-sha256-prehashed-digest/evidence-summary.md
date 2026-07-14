# Episode 0034 evidence summary

## Behavior

`Sha256PrehashedDigest` is a SHA-256-bound immutable domain value. It accepts exactly 32 bytes, rejects other lengths with `InvalidDigestLengthException`, clones mutable arrays on construction and access, and implements content-based equality and hash codes.

This is one atomic digest-value behavior. The exact-length invariant, typed rejection, defensive copying, and content value semantics are coupled requirements for safely carrying a caller-supplied SHA-256 digest. No signing operation, application use case, adapter, provider mechanism, or additional algorithm was added.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 518 events
- Events SHA-256: `1e5af59c4246c0338282756e003c4323ffe557ddfcb8cf633c0166838519cc9f`
- Metadata SHA-256: `1b536197ef4aa80c392da97d33e0e5e61c433723c3880652a80c1dd783f602fe`
- Seal SHA-256: `5545213d72d13ba8422b462d8ce630c9c67e4f7f401339133bfaf281ae927365`
- Hash chain: valid through `c6385abbc41d521efa102cdd65726c4d107242fad83d10513afc1aec4cb10236`
- Tool execution pairs: 89 calls / 89 starts / 89 ends, exact IDs, names, and arguments
- Tool registry: runtime, metadata, and implementation handoff all record `e18c268c…63d5`
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

## New-subject boundary and RED/GREEN

- Subject and specification were both absent.
- Setup corrections retained: wrong launcher path (127), wrong baseline path (127), Java 8 profile mismatch (64), and missing report directory after an otherwise passing 20/20 Java 21 run.
- The corrected Java 21 baseline passed 20/20 with zero pending before authoring.
- `javaspec describe` generated the initial specification and explicitly generated no production class.
- Production remained absent through the first specification edit and structural dry-run RED.
- `javaspec run --generate` first created `Sha256PrehashedDigest.java` and emitted the exact `Generated record skeleton:` path; compilation remained RED because `InvalidDigestLengthException` was absent.
- The generated skeleton contained one pending accessor stub. The specification was tightened within the same behavior, then the typed exception and immutable value implementation replaced the generated shell.
- The first candidate GREEN exposed JavaSpec generic array-reference matching. A specification-only correction used `Arrays.equals`, preserving the content requirement without weakening it.
- Final sealed verification: selected 1/1, full KMS JavaSpec 21/21, Maven module 21 tests, zero pending stubs.
- Independent exact-commit replay: selected 1/1, full 21/21, and Maven module test passed.

The structural and generation compilation REDs did not emit their requested JSON reports; exact outputs and ENOENT checks are sealed. The installed agent-contract validator reports four pre-existing repository-policy text failures. The structured SFT derivation is quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
