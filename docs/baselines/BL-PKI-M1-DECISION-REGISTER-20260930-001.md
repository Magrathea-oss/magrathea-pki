# Decision Register BL-PKI-M1-DECISION-REGISTER-20260930-001

## Purpose

Milestone M1 exposed five questions that are product or architecture decisions rather than
implementation choices. They were recorded as open decision gates in
`docs/baselines/BL-PKI-M0-REPRODUCIBLE-BASELINE-20260930-001.md` and resolved by the user on
2026-09-30. This register keeps the resolutions, their consequences, and the still-blocked items in
one place so later slices do not silently re-open them.

## Decision D-1 — runtime API assembly deferred

- **Resolution:** defer D-001 (wire `trust-engine-api-adapter` into `bootstrap-application`) and
  continue with M2 domain work.
- **Evidence behind the option:** `KeyDestructionAuthorizationPort.authorize(String
  authenticatedCallerIdentity, KeyHandle)` has zero implementations anywhere in the repository, and
  `KmsKeyHandler` takes `authenticatedCallerIdentity` from the request body plus `X-Caller-Identity`
  from a header. Assembling the runtime now would publish unauthenticated generate / destroy / sign
  endpoints — a worse state than the measured 404s.
- **State:** D-001 stays open and explicitly deferred; `/api/kms/keys` remains HTTP 404 in the
  packaged boot jar (probe recorded in
  `docs/baselines/evidence/M1-S4-spa-client-base-and-bundle/runtime-probe-final.txt`).
- **Re-open condition:** an authentication / actor-identity decision (credential issuer, bearer
  exchange, principal-derived actor, destruction authorization policy).

## Decision D-2 — HAL becomes the authoritative HTTP representation

- **Resolution:** adopt HAL `_links` (and `_embedded` for collections) as the representation
  contract; recorded as ADR 0021.
- **Consequences:** `trust-engine-api-adapter` must stop emitting the plain-JSON `links` array
  (`KeyResponse`, `KeyCollectionResponse`, `SignatureResponse`, `VerificationResponse`,
  `ProfileResponse`, `PolicyResponse`); `web-ui/src/api/*` adopts the Java entity and request field
  names (`keyId`, `createdAt`, `contentBase64`, `signatureBase64`, `yamlBase64`).
- **State:** ADR accepted, implementation planned. The migration is *not* blocked by D-001 — it can
  be validated at router level (`RouterFunctions.toWebHandler` + `WebTestClient`) — but it must
  start from a Gherkin requirement plus a failing test, because `trust-engine-api-adapter` has no
  test module today.
- **Explicitly excluded:** the migration does not carry actor identity; `authenticatedCallerIdentity`
  removal belongs to D-1's authentication decision.

## Decision D-3 — the six unsupported `@implemented-and-validated` declarations stay declared

- **Resolution:** keep them and build the runners once the authentication and representation items
  land, rather than demoting them now.
- **Affected rows (from `scripts/requirement-execution-matrix.py`):** `req-platform-web-interface-001`
  through `-004` and `req-user-manual-appendices-001` (`NO-RUNNER`), plus
  `req-platform-product-delivery-002` (`TAG-EXCLUDED`).
- **State:** D-002 remains open and is reported in `README.md` and in the matrix defect section
  (`count=6`), so the declaration is visible rather than hidden.
- **Constraint accepted:** no delivery-variant runtime exists for `client-gui` or `desktop-gui`, so
  variant-level assertions ("the SPA never falls back to a local API in this variant") are not
  executable today; any future runner must state what it can actually observe.

## Decision D-4 — `@partial` scenarios observed through a dedicated profile

- **Resolution:** add a `partial-acceptance` Maven profile; recorded as ADR 0022.
- **State:** implemented in this revision — 20 generated `*PartialScenario` validation-mode runners
  (15 KMS, 5 X.509), default reactor unaffected, first measurement `105 PASSED / 0 FAILED / 364
  UNDEFINED / 11 ERROR / 524 FILTERED`.
- **New defect from the measurement:** D-019 — `@partial` pickles mix step definitions across glue
  roots, so most of them cannot be executed by any single existing glue package.

## Decision D-5 — `.ide/` untracked

- **Resolution:** remove the archived agent-run trace archive from repository content.
- **State:** implemented — tracked files 5324 → 1808, `.ide/` gitignored, 3516 files retained on
  disk as local provenance and still reachable through history. Nothing was rewritten.
- **Consequence handed out, not repaired:** 137 records under `docs/dataset/raw/v2` embed 1250
  `.ide/...` provenance paths that are no longer repository content. Dataset records are owned by
  `dataset-writer` and reviewed by `dataset-curator`; implementation agents do not author or repair
  raw dataset records, so the provenance-reconciliation decision belongs to them.
- **Correction recorded:** D-016's scan-noise claim was misattributed. The Cucumber analyzer never
  scans `.ide/`; its duplicate-definition noise comes from `.tmp/` scratch copies (96 of 185
  occurrences in the current run).

## Still blocked after these decisions

| Item | Blocked by |
|---|---|
| D-001 runtime API assembly | authentication / actor-identity decision (D-1) |
| D-007 remainder (paths, payload fields) | ADR 0021 migration plus D-1 for the actor field |
| D-002 six declarations | delivery-variant runtimes plus D-1/D-2 (decision D-3 keeps them declared) |
| D-012 web acceptance content | browser/API behavior execution requires D-001 and D-006-adjacent delivery |
| D-019 glue fragmentation | glue consolidation or per-scenario glue decision (ADR 0022 consequences) |
| Dataset provenance after `.ide` removal | `dataset-writer` / `dataset-curator` decision |

## Next milestone admitted

M2 (domain boundaries and serialization-delegation defects D-008, D-010, plus ADR 0015/0016/0017
aggregate completion) proceeds as `spec-driven` javaspec slices, per decision D-1's "continue with
M2 domain work".
