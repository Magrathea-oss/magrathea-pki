# Resume capsule — incident 0007

- Current safe commit/tree: `140ef905fd9bd29d42740e31b96f7da701031e7c` / `378fd12ba3bbd434bde7966b6013ed6ff32c9fe2`; no implementation commit was created.
- Requirement/scenarios: accepted `ADR-0013`; `REQ-KMS-ENCRYPTION-005` cases `01`, `18`, `19`, `22`, `23`, and `34`.
- Behavior: immutable canonical MAGNONCE authority-state basename with strict parsing.
- Owning implementation agent: `spec-driven`.
- Stop: `FRAMEWORK_INCOHERENCE`; suspected owner `JAVASPEC`.
- Last independently admissible verified result: pre-authoring JavaSpec baseline `60/60`, zero pending.
- Invalidated results: cached selected `1/1`, subject `1/1`, and domain `61/61` passes are not GREEN because fresh compilation and Maven fail.
- Last failure: generated `MagnonceAuthorityStateBasenameSpecSupport` constructor casts nested `MagnonceAuthorityStateBasename.State` to nonexistent package-level `com.magrathea.trustengine.kms.encryption.State`; Maven and a fresh JavaSpec compile both fail.
- JavaSpec fingerprint: `1.0.0-RC4-dev-4a140c9`; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Generated-support failure hash: `563e2afb9fd847d3b2b5ec5c33c4df9f5bc14c68a3bb0b0686f13f40c6fc7655`.
- Sealed trace/seal hashes: `aa179ffdef9858f9bee5bef0c978770598a8d2206571252133aacf4219759d62` / `2f59d3bea8eb0f44253ff642a4d9591c9732b12aeb9ebddf49bbea5c54cbfeb2`.
- Post-seal hygiene: the two attempted production paths and attempted specification path are absent; non-`.ide/` status was clean before dataset artifacts were written. The sealed final state still truthfully records those paths as untracked before cleanup.
- Unresolved work: fix JavaSpec nested enum record-component constructor support and add a fresh-output regression test. Project policy compatibility warnings from the installed agent-contract validator remain separate and were not repaired here.
- Current allowed project source/specification changes: none until the JavaSpec correction is available and the planner reauthorizes `spec-driven`.
- Prohibited workaround: no package-level `State`, no generated-support edit, no weakened specification, and no cached pass accepted as GREEN.
- Next permitted action: route `docs/dataset/artifacts/incident-0007-javaspec-nested-enum-record-component-support/framework-correction-request.md` to the JavaSpec owner. After a new fixed launcher fingerprint exists, return through the planner to `spec-driven` for a fresh new-subject `describe` → meaningful RED → `run --generate` first-creation flow and selected/subject/full/module verification.
