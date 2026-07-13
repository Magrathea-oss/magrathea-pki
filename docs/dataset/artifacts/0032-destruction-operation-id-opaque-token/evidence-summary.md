# Episode 0032 evidence summary

## Behavior

`DestructionOperationId` is a Java 21 record containing one opaque `String token`. It preserves the supplied token exactly and rejects null with `Objects.requireNonNull`. The representative token contains punctuation, a slash, case variation, and an embedded space, while production adds no trimming, normalization, parsing, format validation, generation, retry, idempotency, orchestration, persistence, or audit behavior.

This is one atomic value-object behavior. Immutable record shape, exact value preservation, and null rejection are coupled outcomes of constructing the identity.

## Trace integrity

- Capture: `RAW_EVENT_STREAM`, spec-driven v9
- Seal: complete, exit 0, 335 events
- Events SHA-256: `74494b8b2311a0af01feff40a41d60d85f375bcf07f8044a090423943d97c451`
- Metadata SHA-256: `aa866baeebbb1b7a0737d12af285785539dd40f8e6022ed31c2b398fd8a20639`
- Seal SHA-256: `3c5f2be415c757149ad5fc38895367ab7de1543c4cb7780089536525f59c8fde`
- Hash chain: valid through `20753126250a89b3104adf799f11c772ab71e166100ec01947f9f7ee234b6962`
- Tool execution pairs: 55 calls / 55 starts / 55 ends, exact IDs, names, and arguments
- JavaSpec: RC4-dev-4a140c9, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

The directly captured runtime event records tool-registry fingerprint `e18c268c…63d5`, while delegation metadata and the implementation handoff record `58f9fb4f…776b`. Both sealed values are retained; the raw record uses the direct runtime value, and SFT promotion remains blocked pending independent curator review.

## New-subject boundary and RED/GREEN

- Subject and specification were both absent.
- Corrected Java 21 baseline: domain 18/18, zero pending.
- `javaspec describe` generated the initial specification and explicitly no production class.
- Production remained absent through the first specification edit and structural dry-run RED.
- `javaspec run --generate` first created `DestructionOperationId.java` and reported the exact `Generated record skeleton:` path.
- Assertion RED: expected `NullPointerException` for null construction, but the generated record accepted null.
- Minimal GREEN: compact record constructor with `Objects.requireNonNull`.
- Final sealed verification: selected 1/1, subject 1/1, domain 19/19, Maven module success.
- Independent exact-commit replay: selected 1/1, subject 1/1, domain 19/19, Maven module success.

The first launcher and baseline relative paths were wrong and exited 127; the next baseline selected Java 8 and exited 64. The corrected Java 21 baseline preceded authoring. The structural dry run emitted no JSON report; the generated-skeleton assertion RED report is complete. The installed agent-contract validator reports four pre-existing repository-policy text failures. The structured SFT derivation is quarantined pending independent curator review. No RL, preference, or evaluation artifact exists.
