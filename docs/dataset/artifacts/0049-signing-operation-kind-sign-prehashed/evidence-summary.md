# Episode 0049 evidence summary

## Behavior

`SigningOperationKind` now defines exactly `SIGN_CONTENT` and `SIGN_PREHASHED`, each with the same exact stable wire token as its enum name. Lookup remains exact, case-sensitive, whitespace-sensitive, null-safe, and `Optional`-based.

`SIGN_PREHASHED` is comparison vocabulary for REQ-KMS-KEY-AUDIT-009 operation-ID binding conflict only. This slice does not claim audited signPrehashed orchestration or provider support; ADR 0011 still limits the initial audited protocol to content signing.

## Provenance and chronology

- Sealed trace: `c538f640-0127-44a2-a628-b46afb5a903b`.
- Capture: `RAW_EVENT_STREAM`, 245 events, complete, exit 0.
- Agent/prompt: `spec-driven`, `bdd-java-spec-driven-v9`.
- Exact launcher fingerprint preceded baseline and authoring.
- One root-relative baseline command exited 127; the corrected module-relative Java 21 baseline passed 35/35.
- This is an existing-subject continuation of episode 0036, so `describe` and `run --generate` were not required.
- One specification edit changed the previously explicit `SIGN_PREHASHED`-unknown behavior into the authorized exact two-value comparison vocabulary while retaining exact negative lookup cases.
- JavaSpec RED: compilation failed on exactly three missing `SIGN_PREHASHED` member references; the requested RED JSON report was absent.
- Smallest GREEN: one exact enum constant/token addition; lookup implementation remained unchanged.
- Final gates: selected 1/1, complete specification 1/1, full 35/35, Maven test/verify, zero pending, runtime dependency none.
- Atomic direct-child implementation commit: `30f30b84975ee3e317dd18cc12f605644c67bd79`, tree `816c4f1fdf2627a48e89b070b8a87b5cb0c03060`.

## Provenance warning and replay

The sealed runtime reports tool-registry fingerprint `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` while trajectory metadata and handoff report `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`. Values are preserved as a non-blocking independent-review warning. A pristine archive may omit ignored `SigningOperationKindSpecSupport.java`; run normal `mvn -pl trust-engine-kms-domain verify` before direct JavaSpec replay. Dataset-writer performed static/provenance validation only, not runtime replay.

## Classification

- Raw status: `BEHAVIOR_VERIFIED`.
- Derived view: privacy validation required, `QUARANTINED`, independent curator review required.
- Parent episode: `0036-signing-operation-kind-sign-content`.
- Partition family: `kms-signing-operation-identity`, co-partitioned with episodes 0035–0048.
- Requirement coverage: partial pure-domain evidence for ADR-0011 and REQ-KMS-KEY-AUDIT-009.
- The installed agent-contract validator retains four pre-existing repository-policy text failures; no out-of-scope repair was attempted.
- No audited signPrehashed orchestration/provider support, application, infrastructure, RL, preference, or evaluation artifact is claimed.
