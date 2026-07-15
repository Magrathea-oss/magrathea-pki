# Resume capsule — 0049 SigningOperationKind SIGN_PREHASHED

- Current implementation commit: `30f30b84975ee3e317dd18cc12f605644c67bd79`
- Current implementation tree: `816c4f1fdf2627a48e89b070b8a87b5cb0c03060`
- Parent episode: `0036-signing-operation-kind-sign-content`
- Requirements: `ADR-0011`, `REQ-KMS-KEY-AUDIT-009`
- Scenario IDs: none; acceptance completion is not claimed.
- Owning implementation agent: `spec-driven`
- Behavior: exact closed `SIGN_CONTENT`/`SIGN_PREHASHED` comparison vocabulary with exact, null-safe `Optional` lookup.
- Scope boundary: `SIGN_PREHASHED` supports binding-conflict comparison only; audited signPrehashed orchestration/provider support remains unclaimed.
- Production hash: `402f056de4538889d4cc42cefac90a5ee7d8fda80dd63f0d73a794d9d9e43e3f` (`679` bytes)
- Specification hash: `020fb12c27ddfc7169ff98159149f8e34eb0002315e2fdf46b3d3d70ccd35efa` (`1749` bytes)
- Last verified result: sealed corrected baseline 35/35; selected and complete specification 1/1; full 35/35; Maven test/verify; zero pending; runtime dependency none; independent static checks passed.
- Last failure: JavaSpec compilation RED on exactly three missing `SIGN_PREHASHED` member references; requested RED report absent. Earlier wrong-working-directory baseline exited 127.
- Provenance warning: runtime tool-registry fingerprint `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; independent review required.
- Replay prerequisite: run normal `mvn -pl trust-engine-kms-domain verify` before direct JavaSpec replay so ignored generated support exists.
- JavaSpec: launcher `1.0.0-RC4-dev-4a140c9`; JAR SHA-256 `09d4270b13c761d76ac27b876b4d883dace290477b3314ffbded008e97c84ba6`.
- Unresolved: independent curator review; dataset-writer runtime replay not performed; four pre-existing installed agent-contract policy-text failures; audited signPrehashed orchestration/provider support, application/infrastructure, RL, preference, and evaluation remain separate.
- Allowed implementation files for this closed slice: `SigningOperationKind.java`, `SigningOperationKindSpec.java`; dataset-writer owns `docs/dataset/**`.
- Next permitted action: parent may resume Story BDD for REQ-KMS-KEY-AUDIT-009 using the verified comparison vocabulary and request read-only curator review of episode 0049; any audited signPrehashed execution behavior requires a separate authorized slice.
