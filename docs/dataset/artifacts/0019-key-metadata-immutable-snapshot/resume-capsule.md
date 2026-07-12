# Resume capsule — 0019 KeyMetadata immutable snapshot

- Current implementation commit: `cbda4c2b3c317114bf30e4f943ae801c2bfb5d69`
- Current tree: `9983c30464bf5d9a147dae54c4a8654f3733009d`
- Requirement: `REQ-KMS-KEY-LIFECYCLE-001`; design decision: `ADR-0007`
- Owning implementation agent: `spec-driven`
- Behavior: `KeyMetadata` preserves algorithm, plural usages, label, lifecycle state, origin, and creation time, and snapshots caller-owned usages; `KeyHandle` is separate.
- Production SHA-256: `059131dae57604aad64cc63a274ac25513d34ee7d831aca32321b33eda6f3093`
- Specification SHA-256: `ec57332c44e1db25ab4b5c9009c6461056f4b0a80d133650495963a9d6f2152f`
- Last verified result: selected 1/1, full KMS 6/6, module six tests and JavaSpec 6/6, zero pending, BUILD SUCCESS.
- Last failure: after the production patch, JavaSpec returned an empty usage set because construction was lazy and mutation occurred first; a specification-only ordering correction materialized the subject before mutation.
- JavaSpec: `1.0.0-RC4-dev-4a140c9`; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Unresolved: independent dataset-curator review; no final SFT, RL, preference, or evaluation approval exists.
- Allowed dataset-writer paths: `docs/dataset/**` only.
- Next permitted action: request read-only dataset-curator review of episode 0019 and its quarantined structured derived view. Any new behavior requires a new planner-authorized `spec-driven` slice.
