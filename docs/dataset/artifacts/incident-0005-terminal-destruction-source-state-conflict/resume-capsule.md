# Resume capsule — incident 0005

- Commit/tree: `0d394d3b27930a929f570cc4d1a0f42526b11442` / `ae92a65ed76fb00fab69c54060687e351968c0b7` (unchanged).
- Requirements: `ADR-0010`, `REQ-KMS-KEY-LIFECYCLE-007`.
- Current behavior: none admitted or implemented.
- Owning agent: `bdd-java-planner`; a human domain-design decision is required before another `spec-driven` slice.
- Stop: `DOMAIN_MODEL_INCONSISTENCY` — the delegated prompt rejected `DISABLED`, but ADR 0010 permits destruction to begin from `ENABLED` or `DISABLED`.
- Last verified result: sealed raw trace integrity passed; no baseline, RED, GREEN, code edit, or commit occurred.
- Relevant hashes: ADR `ac861059bbeebc6310a96c7fc557a051e08b857802f1f01343381c89c310579a`; feature `0f257aee0d61f37723b791721acc472c5d606e9e15bc20fd039b1a0db9b378b8`; lifecycle state `7e9a547c7f23fd2aceba87407cf34f7e095680144c2f71328b4a3b1c162f46e4`.
- JavaSpec: `1.0.0-RC4-dev-4a140c9`, JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Unresolved work: decide whether to preserve both ADR source states or explicitly amend the ADR and executable requirement.
- Allowed implementation files: none until that decision is recorded.
- Next permitted action: resolve the source-state contract, then delegate a fresh captured JavaSpec slice with the corrected behavior.
