# Resume capsule — 0018 KeyHandle opaque token

- Current commit: `8eb55fdc60629a6c11e50def2c0b3e451feb75e9`
- Current tree: `33080f9dcb6309c1e7304982d666fa2d4283e2e6`
- Requirement: `REQ-KMS-KEY-LIFECYCLE-001`
- Decision: `ADR-0007`
- Owning implementation agent: `spec-driven`
- Behavior: exact non-null opaque token preserved by immutable `KeyHandle`
- Production SHA-256: `949fafd1bb4fe0a8a0ae75e61e1ce4182132be28db4b0936d9bde3a5548c6901`
- Specification SHA-256: `0e7ffc837081e6112d37eb15853653f87a3bc5031868dcba546c22ae511b8c7d`
- Last verified: selected 1/1, full KMS 5/5, zero pending, OpenJDK 21 Maven GREEN, detached replay GREEN
- Corrected chronology: sealed bash start sequence 105 pairs by exact toolCallId with bash end sequence 108; sequence 106 is a concurrent read end
- Correction provenance: curator trace `c858b309-ec1d-4529-a45e-4727b8ca5b84`; correction artifact `chronology-correction.json`
- Last failure: generated skeleton failed the null-invariant expectation after a specification-only construction-fixture correction
- JavaSpec: `1.0.0-RC4-dev-4a140c9`, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Effective curation: `BEHAVIOR_VERIFIED`; compressed SFT view `QUARANTINED` and currently not eligible; no RL or evaluation emitted
- Unresolved: corrected dataset artifacts require independent `dataset-curator` re-review
- Allowed implementation files: the recorded `KeyHandle.java` and `KeyHandleSpec.java` only
- Next permitted action: parent requests read-only independent dataset-curator re-review; further behavior requires a new authorized slice
