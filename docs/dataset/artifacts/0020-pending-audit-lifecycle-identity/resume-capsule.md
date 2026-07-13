# Resume capsule — 0020 pending-audit lifecycle identity

- Current commit: `0c7b17620d26957402375843b626566cc2e0a8d3`
- Current tree: `11a43edc7d09f757e1eb8de818a0de6537ac4bb0`
- Requirements: `REQ-KMS-PLAINTEXT-CUSTODY-010`, `-011`, `-012`; ADR 0008/0009
- Current behavior: stable `PENDING_AUDIT` enum identity, exact token, existing exact lookup
- Owning implementation agent: `spec-driven`
- Source hashes: `KeyLifecycleState.java` `f4296623…8f3ca5`; `KeyLifecycleStateSpec.java` `894009b7…fb1cfd`
- Last verified result: selected 1/1, subject 2/2, KMS domain 7/7, Maven module exit 0, zero pending; independent replay passed
- Last failures: wrong-root command exit 127; unfiltered Java 8 profile exit 64; both corrected. Meaningful RED was missing `PENDING_AUDIT` compile symbol.
- Allowed implementation files for this closed slice: `KeyLifecycleState.java`, `KeyLifecycleStateSpec.java`
- JavaSpec fingerprint: RC4-dev-4a140c9; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`
- Unresolved: independent curator review of episode and quarantined derived SFT candidate. No RL/preference/evaluation artifact.
- Next permitted action: parent delegates read-only review to `dataset-curator`; any transition, usability, recovery, reconciliation, audit, application, persistence, or adapter behavior requires a new authorized slice.
