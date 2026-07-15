# Episode 0047 evidence summary

## Behavior

SigningAuditEventId is the exact non-null record identity of SigningOperationId plus SigningAuditEventPhase. INTENT and TERMINAL expose exact wire tokens and exact lookup; identical operation-plus-phase replays share identity while one operation’s intent and terminal identities differ. Invalid construction fails with fixed non-echoing INVALID_SIGNING_AUDIT_EVENT_ID. No event payload/type mapping, commitment, persistence, transition, port, application, or infrastructure behavior is added.

## Trace and RED/GREEN

- RAW_EVENT_STREAM, spec-driven v9; complete exit-0 seal with 416 events.
- Events / metadata / seal SHA-256: `8f482aae0080c1bae968eb62c6d817c4a8fb2d66ba3321277ee825d2906e3244` / `38b73370bd91f77d77eaee21fb99abdb9cbc429a3693108eb573656e336ff223` / `ad790f46d634aa565f140c6f72f8f5bebbdb1b4876143eecef9e2027fe1e9191`.
- Canonical chain valid through `375a1cfa666c53901f55873f84a8afdedfe3c5927daff22e32b17782e1e3299f`; 78 calls/starts/ends pair exactly.
- Derived view: 45 exact pairs / 82 messages; canonical messages SHA-256 `4fdc6e754135411f058ae86abe765f5002db7c941bd6ef1f7df7c7ea834de455`.
- Runtime, metadata, and handoff tool-registry fingerprints agree on `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`.
- JavaSpec 1.0.0-RC4-dev-4a140c9 JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6` was captured before the authoritative baseline.
- Invalid parent-relative launcher and baseline commands exited 127; corrected commands then fingerprinted the executable and passed baseline 33/33 before authoring.
- JavaSpec `describe` created the initial specification. Production stayed absent through the first spec edit, structural RED, and generation dry-run.
- `javaspec run --generate` first created `SigningAuditEventId.java` and exactly reported `Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/signing/SigningAuditEventId.java`; compilation remained RED on the missing approved phase and typed failure.
- The coherent GREEN added only the two-value exact phase vocabulary, typed non-echoing failure, and generated record null invariant.
- Final selected 1/1, full 34/34, Maven 34, and zero pending passed. RED JSON reports were absent while complete sealed compiler output remains.
- Pristine replay requires `mvn -pl trust-engine-kms-domain verify` before direct JavaSpec commands. Dataset-writer runtime replay is not claimed.

The privacy-validated view is quarantined for independent curator review and co-partitioned with episodes 0035–0046. No RL, preference, or evaluation artifact exists.
