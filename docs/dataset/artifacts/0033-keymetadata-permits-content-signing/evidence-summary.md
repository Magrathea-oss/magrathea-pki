# Episode 0033 evidence summary

## Behavior

`KeyMetadata.permitsContentSigning()` returns true exactly when the existing lifecycle policy permits cryptographic use and the immutable plural usages contain `KmsKeyUsage.SIGN`.

## Provenance

- Trace: `trajectory://019f50dd-38bd-7616-bb56-cd3b05585ba9/191a8f10-ebf3-40c9-a27b-d89de021b5b0`
- Capture: `RAW_EVENT_STREAM`, sealed complete, exit 0, 257 events
- Prompt: `bdd-java-spec-driven-v9`
- Base: `7cceb58f5ec79cb4c8811c7b55af6d44c9d13950` / tree `1e1627fe95780bc442f76ac12eda5fd78bfdb62f`
- Final: `3407371d49530fdb39c2ecf905ca660e49cb9d5e` / tree `bf83bf36ae6d1f194e8da715f755284cf558e045`
- JavaSpec: `1.0.0-RC4-dev-4a140c9`, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`

The directly captured runtime tool-registry fingerprint differs from delegation metadata. Both sealed values are retained; the runtime value is authoritative and the derived SFT view remains quarantined.

## RED/GREEN

1. Corrected Java 21 baseline: KeyMetadata 5/5, zero pending.
2. One specification edit added the complete content-signing eligibility decision table.
3. Selected RED: compilation failed only because `permitsContentSigning()` did not exist. JavaSpec emitted no JSON report because compilation failed.
4. Minimal GREEN: `state.permitsCryptographicUse() && usages.contains(KmsKeyUsage.SIGN)`.
5. Selected GREEN: 1/1, zero pending.
6. Full KeyMetadata specification: 6/6, zero pending.
7. Maven domain module test: exit 0 before and after commit.
8. Independent dataset-writer replay at the exact implementation commit: selected 1/1, subject 6/6, Maven exit 0.

## Scope and limits

The direct-child commit changes only `KeyMetadata.java` and `KeyMetadataSpec.java` with 27 insertions. It adds no new enum, crypto/provider operation, use case, adapter, persistence, authorization, audit, hashing, signature encoding, or typed application denial. It is partial pure-domain evidence for REQ-KMS-SIGNING-001, REQ-KMS-SIGNING-003, and REQ-KMS-SIGNING-005, not completion of those acceptance scenarios.

## Disposition

- Dataset writer: `ACCEPTED_RAW`
- Raw curation: `BEHAVIOR_VERIFIED`
- Derived structured view: `QUARANTINED`
- Independent curator review: required
- RL/preference/evaluation artifacts: not emitted
- Typed stop: none; termination is `VERIFIED_SUCCESS`

The installed agent-contract validator still reports four pre-existing repository-policy text failures. Dataset, RL-dataset, audit-correction, schema, hash, privacy, and scope checks are evaluated independently; no out-of-scope policy file was changed.
