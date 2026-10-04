# ADR 0022 — Observe `@partial` scenarios through a dedicated acceptance profile

## Status

Accepted.

Decision lifecycle status: `Accepted` — adopted by the user on 2026-09-30 (decision item "4.
partial-acceptance") as the resolution of baseline defect D-013.

Implementation status: established — the mechanism is wired and measured in this revision. The
observation it produces is a *coverage measurement*, not a completion claim: no requirement status
changes because of it.

## Context

Every Cucumber suite in this repository hard-codes its tag filter as an annotation parameter, for
example `@ConfigurationParameter(key = FILTER_TAGS_PROPERTY_NAME, value =
"@implemented-and-validated")`. Baseline receipt
`docs/baselines/BL-PKI-M0-REPRODUCIBLE-BASELINE-20260930-001.md` recorded 65 `@partial` scenario
definitions (174 expanded cases) that no runner ever selected, and M1 slice 1 proved that a Maven
command-line property cannot override them: running the issuance suite with
`-Dcucumber.filter.tags=@req-x509-cert-issuance-012` while the scenario was `@partial` produced
`Tests run: 12, Failures: 0, Errors: 0, Skipped: 8` — the annotation won (D-013). A later decisive
check with `-Dcucumber.filter.tags=@nothing-matches-this-tag` executed the four normal scenarios
unchanged, confirming the precedence rather than a fluke.

The consequence is that `@partial` support is invisible rather than measured: it neither passes nor
fails, and the only signal available is the declared tag. That is exactly the condition the
anti-fake rule forbids reasoning about.

## Decision

1. **`@partial` becomes an executable validation mode over the existing feature text.** One
   generated suite per *(feature, glue-root)* pair that already has a runner, named
   `<Representative>PartialScenario`, declaring the identical feature path, identical glue root and
   identical runner configuration as its representative, with only the tag filter replaced by
   `@partial`. The Multi-Runner Rule applies: the same feature file, a different validation mode,
   no duplicated Gherkin, no invented glue, no slice-local runner.
2. **Generation is mechanical and checkable.** `scripts/generate-partial-runners.py` derives the
   suite list from the existing runners, copies every `@ConfigurationParameter` verbatim except the
   filter, and supports `--dry-run` / `--verify` so a drift between runners and their partial twins
   fails visibly. Copying the whole parameter set matters: the first generated `key-audit` twin
   omitted `OBJECT_FACTORY_PROPERTY_NAME` and produced 28 `CucumberBackendException` errors that
   were configuration noise, not observations.
3. **The default reactor is untouched.** `**/*PartialScenario.java` matches none of the default
   Surefire include patterns, so the twins compile but never execute in `mvn test`.
   `scripts/requirement-execution-matrix.py` exempts them from the dormant-runner invariant and
   reports them separately, so the D-003 invariant ("no declared runner silently fails to execute")
   stays meaningful instead of being diluted by intentional profile-only classes.
4. **`-P partial-acceptance` runs them and tolerates failure.** The profile overrides Surefire
   `includes` (`combine.self="override"`) to the partial pattern alone and sets
   `testFailureIgnore=true`, because a `@partial` failure is the expected observation of incomplete
   support and must not break the build.
5. **Outcomes are classified, not aggregated into green.** `scripts/partial-acceptance-report.py`
   reports PASSED / FAILED / UNDEFINED / ERROR / FILTERED per runner with distinct causes, and
   states explicitly that a pass is not a promotion signal. Classification reads Surefire rather
   than Cucumber JSON because the JSON formatter in this Cucumber version writes elements without
   any `status` field, and Scenario Outline example rows carry names (`Example #1.1`) with no tag
   or status information.
6. **`trust-engine-web-acceptance-tests` is excluded from the profile by design.** Its steps assert
   repository structure (POM contents, `tauri.conf.json` strings, source substrings,
   `dist/index.html` existence) rather than operating behavior — baseline defect D-012. Observing
   `@partial` scenarios through that glue would manufacture outcomes for behavior that was never
   exercised.

## Consequences

- **The hidden surface is now measured.** The first profile run reports `TOTAL 105 PASSED, 0 FAILED,
  364 UNDEFINED, 11 ERROR, 524 FILTERED` across 20 partial runners.
- **D-019 is registered by that measurement:** 364 of the `@partial` pickles cannot be executed by
  any existing glue root, because those scenarios mix step definitions across packages (for example
  `The step 'a canonical KeyHandle has 1 through 255 strict UTF-8 bytes …' … is undefined` appears
  under six different glue roots of `features/kms/key-encryption.feature`). Closing D-019 needs a
  deliberate decision about glue consolidation or per-scenario glue, not a runner tweak.
- **Zero assertion failures is not reassurance.** `@partial` support is currently either
  unobservable (364 undefined, 11 error) or green-looking (105). Because
  `docs/baselines/BL-PKI-X509-ISSUANCE-ADR0020-20260908-001.md` documents glue-side fabrication in
  the issuance path, the 105 observations need review against the production path before anything
  is inferred from them. They are reported as *false-green candidates*, not as evidence of support.
- **Runner drift becomes visible.** `--verify` failing is a build-time signal that a runner gained
  or changed configuration without its partial twin being regenerated.
- **No promotion authority.** Declared Gherkin statuses remain authoritative; the matrix keeps
  classifying default-reactor evidence exactly as before (`partial TAG-EXCLUDED` stayed 29).

## Alternatives Considered

- **Make the tag filter a command-line property.** Not viable: proven ineffective against
  `@ConfigurationParameter` (D-013), and rewriting all 43 suite filters would silently change
  runner semantics.
- **One suite per module with the union of all glue roots.** Not selected. Cucumber fails with
  ambiguous step definitions when two glue packages define the same expression; the analyzer
  reports 62 duplicated expression groups project-wide, so a union-glue runner is not runnable.
- **Demote `@partial` declarations instead of observing them.** Not selected; the user kept the
  declared statuses (decision item "3b") and the anti-fake rule requires honest measurement, not
  status edits to avoid a gap.
- **Leave `@partial` scenarios unexecuted.** Not selected. It preserves the D-013 blind spot.

## Related ADRs

- ADR 0019 — React SPA web interface stack (the web acceptance module excluded here, D-012).
- ADR 0020 — issuance serialization delegation (the fabrication history that qualifies the 105
  green observations).

## Related Requirements

- All 65 `@partial` scenario definitions in `features/kms/*` and `features/x509/*` (19 feature
  files total; `features/platform/*` has 19 `@partial` definitions with no runner and remains
  unobservable — D-002).
- Baseline defects D-013 (resolved by this ADR), D-012 (reason for the web-module exclusion), and
  D-019 (registered by the first measurement).

## Evidence

- `docs/baselines/evidence/M1-S5-partial-acceptance-profile/partial-acceptance-report.txt` — the
  first full classification, per runner and per cause.
- `docs/baselines/evidence/M1-S5-partial-acceptance-profile/partial-acceptance-final.filtered.log`
  — profile run `BUILD SUCCESS` with `testFailureIgnore` in effect.
- `docs/baselines/evidence/M1-S5-partial-acceptance-profile/full-reactor-after-partial-profile.filtered.log`
  — default reactor after the twins were added: `BUILD SUCCESS`, 23 modules, zero partial reports.
- `docs/baselines/evidence/M1-S5-partial-acceptance-profile/generator-verify.txt` —
  `planned=20 stale_or_missing=0 written=0`.
- `docs/baselines/evidence/M1-S5-partial-acceptance-profile/runner-inventory.txt` — 15 KMS and 5
  X.509 partial runners.
- Requirement matrix after the change: `TOTAL 203 454`, `dormant … count=0`, `profile-only @partial
  validation-mode runners … 20`, status summary unchanged.
