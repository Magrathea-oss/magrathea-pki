# Episode 0048 evidence summary

## Behavior

`SigningAuditEventType` defines exactly four stable audited signing-event tokens:

- `KEY_SIGNING_INTENT` → `INTENT`, no terminal outcome;
- `KEY_USED_FOR_SIGN` → `TERMINAL`, `SUCCESS`;
- `KEY_SIGNING_FAILED` → `TERMINAL`, `FAILURE`;
- `KEY_SIGNING_OUTCOME_UNCERTAIN` → `TERMINAL`, `OUTCOME_UNCERTAIN`.

Lookup is exact and null-safe. Exhaustive enum switches make phase and optional terminal outcome intrinsic to event type, preventing independently configured mismatches.

## Provenance and chronology

- Sealed trace: `f4bd5c64-f824-4008-80df-809d9a1ee0d2`.
- Capture: `RAW_EVENT_STREAM`, 260 events, complete, exit 0.
- Agent/prompt: `spec-driven`, `bdd-java-spec-driven-v9`.
- Exact launcher fingerprint was captured before the 34/34 Java 21 baseline after one invalid parent-relative command exited 127.
- JavaSpec `describe` created the initial specification while production remained absent.
- The first specification edit preceded a missing-enum structural RED.
- Generation dry-run wrote nothing.
- JavaSpec `run --generate` first created `SigningAuditEventType.java` and emitted the exact `Generated enum skeleton:` line; the empty enum remained compilation RED.
- One bounded GREEN edit supplied the four constants, stable tokens, exact lookup, and exhaustive mapping.
- Final gates: selected 1/1, full 35/35, Maven/Surefire 35, zero pending.
- The no-pending dry-run skipped example execution because no explicit compiled classpath was supplied; it is used only as zero-pending evidence, not as behavior GREEN.
- Atomic direct-child commit: `a2be6efe644ac8bcf74d6f65bf047185f32d5d4c`, tree `db7c735c2dcb8712af23d674be519848ebd55a3f`.

## Provenance warning

The sealed runtime event reports tool-registry fingerprint `7396c818…61ff69`; trajectory metadata and the implementation handoff report `e18c268c…063d5`. All values remain preserved. The mismatch is a non-blocking provenance warning for independent curator review. The seal's empty changed-files list reflects a clean worktree after the agent's atomic commit; exact scope is independently reconstructed from the sealed base-to-final direct-child Git range.

## Classification

- Raw status: `BEHAVIOR_VERIFIED`.
- Derived view: privacy-validated, `QUARANTINED`, independent curator review required.
- Partition family: `kms-signing-operation-identity`, co-partitioned with episodes 0035–0047.
- Requirement coverage: partial pure-domain evidence for ADR-0011 and REQ-KMS-KEY-AUDIT-002/006/007/008.
- No event record, payload, commitment, persistence, port, transition, application, infrastructure, RL, preference, or evaluation artifact is claimed.
- Dataset-writer performed static and provenance validation only, not runtime domain replay.
