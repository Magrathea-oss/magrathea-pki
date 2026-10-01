# Slice Receipt BL-PKI-X509-PATHLEN-ZERO-20260930-001

## Slice identity

- **Slice ID:** `M1-S1-x509-pathlen-zero`
- **Receipt date:** 2026-09-30
- **Parent revision (M0 baseline):** `4c4e0b756fcd09519660443ac6a70bb9717e9eb6`
- **Milestone:** M1 (reconcile requirements, correct known defects) — closes baseline defect **D-005**
- **Runtime toolchain:** `JAVA_HOME=/usr/lib/jvm/java-21-openjdk` (OpenJDK 21.0.11+10), Maven 3.9.16
- **Feature under test:** `features/x509/certificate-issuance.feature`
  - SHA-256 `592f7f88084344a4dd78fc799b294ddeb35364321dbd6256c7bcdc37db2c531b` (final promoted state)

## Requirement and scenario admitted

- **Requirement ID:** `REQ-X509-CERT-ISSUANCE-012` (tag `@req-x509-cert-issuance-012`, feature line 146)
- **Scenario:** "A root CA issues a subordinate CA certificate whose path length is zero"
- **Expanded case count:** 1 (no `Examples` table)
- **Status at admission:** `@partial` — declared while the defect was live
- **Status at commit:** `@implemented-and-validated` — promoted only after the V-green evidence below
- **Business rule added to the feature:** a CA certificate whose profile sets `pathLength 0` must encode an explicit `pathLenConstraint` of zero; omitting the constraint means "no path limit" (RFC 5280 6.1.6.2) and must never be produced for `CA:TRUE`
- **Runner reuse:** `X509CertificateIssuanceCucumberTest` (no slice-local runner, no duplicated feature text)

## Defect closed (D-005)

`BouncyCastleTbsDerEncoder.buildBasicConstraintsDer` emitted `pathLenConstraint` only when
`pathLength > 0`. A profile of `CA:TRUE, pathLength = 0` therefore produced
`SEQUENCE { BOOLEAN TRUE }` — RFC 5280 reads that as *no path limit*, so a leaf-only CA profile
silently became an unconstrained issuer. The domain invariant already guarantees `pathLength >= 0`
(`BasicConstraints` rejects negatives and forces `0` when `ca` is false), so the encoder had no
legal reason to drop the constraint.

**Fix:** emit the `INTEGER` whenever `cA` is `TRUE` (`if (ca)`), keep it absent when `cA` is `FALSE`
(RFC 5280 requires absence in that case). Single production site; no other `pathLength > 0`
guard exists in the repository.

## Step inventory (Cucumber analyzer)

- Analyzer: `analyze-bdd-project.py` (`bdd-jvm-project-analysis-v1`), scoped output retained at
  `docs/baselines/evidence/M1-S1-x509-pathlen-zero/analyzer-issuance-012.json`
- Inventory for the admitted scenario: **8 `EXACT_REUSE`**, **1 `NEW_REQUIRED`**, **0 ambiguous**
  inside the effective issuance glue
- New step expression: `the basicConstraints extension carries an explicit pathLenConstraint integer of {int}`
  (added to `CertificateIssuanceSteps.java`, DER-level assertion via BouncyCastle ASN.1)

## RED evidence (meaningful failure before the production change)

```
mvn -B -pl trust-engine-x509-acceptance-tests -am test \
  -Dtest=X509CertificateIssuanceCucumberTest -Dsurefire.failIfNoSpecifiedTests=false
```

- Exit: `1`
- Failure: `AssertionFailedError: pathLenConstraint INTEGER must be explicitly present for CA:TRUE;
  an omitted constraint means 'no path limit' (RFC 5280 6.1.6.2). Encoded extension: [48, 3, 1, 1, -1] ==> expected: <2> but was: <1>`
- Location: `CertificateIssuanceSteps.java:552` ← feature line 153
- RED classification: `ASSERTION_FAILURE` on real production issuance output
  (`issuancePort.issueIntermediate` → `CertificateIssuanceUseCase` → `SynchronousTbsDerEncoderAdapter`
  → `BouncyCastleTbsDerEncoder` → `BouncyCastleCertificateDerEncoder`). Not `UNDEFINED_STEP`, not
  a framework/compile artifact.
- Narrow baseline immediately before: `Tests run: 12, Failures: 0, Errors: 1 (undefined step), Skipped: 7`
  (the four pre-existing issuance scenarios passed throughout)

## GREEN evidence

| Check | Command | Result |
|---|---|---|
| Focused slice | `mvn -B -pl trust-engine-x509-acceptance-tests -am test -Dtest=X509CertificateIssuanceCucumberTest -Dsurefire.failIfNoSpecifiedTests=false` | exit 0; `Tests run: 12, Failures: 0, Errors: 0, Skipped: 7`; new scenario steps all `✔` including `the basicConstraints extension carries an explicit pathLenConstraint integer of 0` |
| Slice module | `mvn -B -pl trust-engine-x509-acceptance-tests -am test` | exit 0; `BUILD SUCCESS`; x509 acceptance `Tests run: 141, Failures: 0, Errors: 0, Skipped: 37` (skips are multi-runner tag filters) |
| Full reactor | `mvn -B test -DskipITs=false` | exit 0; `BUILD SUCCESS`; 23 modules `SUCCESS` |
| Requirement matrix | `python3 scripts/requirement-execution-matrix.py` | `req-x509-cert-issuance-012` → `implemented-and-validated / EXECUTED / cases=1 / X509CertificateIssuanceCucumberTest`; unique `@REQ-*` ids 192 → 193; `implemented-and-validated EXECUTED` rows 105 → 106 |
| Architecture | included in the full reactor run (`trust-engine-architecture-tests`) | 9 rules, no failures |

## Scope boundary

- Revocation (CRL/OCSP), certificate distribution, profile lifecycle, and the deferred issuance
  scenarios `REQ-X509-CERT-ISSUANCE-004..010` are untouched and keep their declared statuses.
- No persistence, authentication, or packaging behavior was changed.
- No domain rule was added or weakened; `BasicConstraints` semantics are unchanged.

## Newly registered defects

- **D-013 — CLI tag override does not reach the Cucumber suite.** Running the existing issuance
  runner with `-Dcucumber.filter.tags=@req-x509-cert-issuance-012` while the scenario was tagged
  `@partial` produced `Tests run: 12, Failures: 0, Errors: 0, Skipped: 8`: the annotation-supplied
  `@ConfigurationParameter(key = FILTER_TAGS_PROPERTY_NAME, ...)` wins, so `@partial` scenarios
  cannot be executed through an existing runner without retagging. Consequence: honest
  admission-time status promotion has to happen inside the same slice, and a `@partial`-selecting
  runner (or a parameterised filter property) is needed to make partial scenarios observable.
- **D-014 — analyzer cannot derive requirement IDs from this feature family.** The analyzer reports
  `requirementId: UNTAGGED` and scenario ids like `UNTAGGED#a-root-ca-issues-...` for
  `features/x509/**` because the tags are lowercase (`@req-x509-...`) while the `gherkin-writer`
  contract mandates repository-unique `@REQ-*`. Requirement identity is therefore not machine
  derivable for the x509 features.
- **D-015 — a catch-all step definition masks undefined steps in project-wide analysis.**
  `trust-engine-kms-acceptance-tests/.../nonceallocation005/KmsNonceAllocationSteps.java:244`
  defines `@Then("^(?!<negated alternation>)(.+)$")`. The analyzer classifies any unmatched `Then`
  text as `EXACT_REUSE` against it, so a genuinely missing step can look "reusable" in
  project-wide output. It is not visible to the issuance runner's glue, but it degrades the
  inventory signal and lets unrelated scenarios silently bind to a generic step.

## Evidence bundle

Directory `docs/baselines/evidence/M1-S1-x509-pathlen-zero/` (SHA-256 in `manifest-sha256.txt`):

| File | Content |
|---|---|
| `gherkin-receipt-012.json` | `gherkin-writer` receipt: requirement id, scenario id, feature SHA-256, expanded case count, admission status, promotion condition |
| `story-slice-manifest-012.json` | planner `StorySliceManifest`: slice id, budgets, step inventory, production location, focused and module verification commands |
| `analyzer-issuance-012.json` | analyzer `selectedScenario` inventory (8 `EXACT_REUSE` / 1 `NEW_REQUIRED` / 0 ambiguous) plus project-wide duplicate and runner-ambiguity counts |
| `narrow-baseline.filtered.log` | pre-change runner state |
| `first-red-run.filtered.log` | `UNDEFINED_STEP` state before the assertion step existed |
| `red-run.filtered.log` | meaningful `ASSERTION_FAILURE` with the defective DER dump |
| `green-run.filtered.log` | focused slice green, new scenario steps `✔` |
| `module-verification.filtered.log` | x509 acceptance module verification |
| `full-reactor-after-fix.log` filtered | 23-module `BUILD SUCCESS` |

## Honesty statement

The scenario's assertion step and its `@implemented-and-validated` promotion are backed by the
executed GREEN run above; the `@partial` state that preceded it is recorded here rather than
retroactively claimed. The issuance runner still exercises `SigningService` and the profile
repository as test fixtures (in-memory `TestProfileRepository`, test EC keys) per the ADR 0020
baseline — that boundary is unchanged and remains `@implemented-not-e2e-validated` territory for
the KMS production signing path.
