# Slice Receipt BL-PKI-KMS-ACCEPTANCE-RUNNER-EXECUTION-20260930-001

## Slice identity

- **Slice ID:** `M1-S2-kms-runner-execution`
- **Receipt date:** 2026-09-30
- **Parent revision:** `13bbd798e7955398faed7aedae1badd139b566a6` (M1 slice 1)
- **Milestone:** M1 — closes baseline defects **D-003** and **D-004**
- **Runtime toolchain:** `JAVA_HOME=/usr/lib/jvm/java-21-openjdk` (OpenJDK 21.0.11+10), Maven 3.9.16
- **Ownership:** build configuration and acceptance-suite inventory (`bdd-java-scaffolder` territory). No domain, application, adapter, or production behavior changed; no requirement status changed.

## Defects closed

### D-003 — seven `@Suite` runners never executed

`trust-engine-kms-acceptance-tests/pom.xml` restricted Surefire to `**/*CucumberTest.java`. The
module's runners use three naming forms, so seven compiled and never ran:
`KmsAesLifecycleBoundariesSelectedScenario`, `KmsTerminalAesKeyUseAuditSelectedScenario`,
`KmsSigningJournalForceOutcomeSelectedScenario`, `KmsSigningJournalKeyUnavailableSelectedScenario`,
`KmsSigningResultReplayUnavailableSelectedScenario`, `RestrictedPlaintextCustodyCrashCucumber`,
`RestrictedPlaintextDestructionAssuranceCucumber`.

**Fix:** the Surefire include list now covers all three forms (`**/*CucumberTest.java`,
`**/*SelectedScenario.java`, `**/*Cucumber.java`) with a comment stating the invariant, and
`scripts/requirement-execution-matrix.py` reports a *dormant runner* defect for any `@Suite`
class without a Surefire report, so a future naming drift is machine-visible instead of silent.

### D-004 — acceptance sources excluded from compilation; dead patterns

`maven-compiler-plugin` in the same POM carried four `<excludes>` (the module has no `src/main`)
and eight `<testExclude>` entries. Verified state:

| Pattern | Reality |
|---|---|
| `**/lifecycle008/**` | **live** — hides three real files (`KmsAesLifecycleBoundariesCucumberConfiguration`, `KmsAesLifecycleBoundariesSteps`, `AesLifecycleBoundariesScenarioDriver`), which are the glue of `KmsAesLifecycleBoundariesSelectedScenario` |
| `**/infrastructure/kms/encryption/**`, `**/infrastructure/kms/**` | effectively dead — the four tracked files are **0 bytes** |
| `**/canonicaldecryption/**`, `**/canonicalencryption/**` | dead — the real packages are `canonicaldecrypt`, `canonicalencryption001`; only untracked empty directories of those names exist locally |
| `**/decryptionfailure/**`, `**/nonceallocation/**`, `**/nonceexhaustion/**` | dead — real packages are `decryptionfailure004`, `nonceallocation005`, `nonceexhaustion006` |

**Fix:** the whole compiler-exclusion override is removed. The `lifecycle008` glue now compiles
(11 class files including inner classes) and its runner passes. The four 0-byte placeholder files
were deleted: no Java source, feature, document, or POM references them (the only occurrences are
archived agent-run traces under `.ide/agent-runs/**`, see D-016), and a placeholder gap belongs in
requirement status, not in an empty file.

**Corrections to the M0 record of D-004:** only the three `lifecycle008` files were hidden
acceptance *code*; four of the seven were empty tracked placeholders. The three orphan directories
(`nonceallocation`, `canonicalencryption`, `canonicaldecryption`) are untracked local artifacts —
Git cannot store empty directories — so they are not repository content. `apiadapter/kms/key/importing`
is a fourth untracked empty directory observed locally.

## Not a defect (checked while auditing the include pattern)

`trust-engine-web-acceptance-tests/pom.xml` also declares `**/*CucumberTest.java`, but on
`maven-failsafe-plugin` (integration phase), while Surefire keeps its default
`**/*Test.java` and runs `WebAcceptanceTest`. It produces a report and is counted as executed;
no change made. Its *content* problem is D-012, which is open.

## Verification

| Check | Command | Result |
|---|---|---|
| Dormant runners execute on their own tags | `mvn -B -pl trust-engine-kms-acceptance-tests -am test -Dtest=<7 runners> -Dsurefire.failIfNoSpecifiedTests=false` | exit 0; `Tests run: 212, Failures: 0, Errors: 0, Skipped: 194` → **18 pickles executed**, each runner's real scenario or Examples rows (`Apply lifecycle and exhaustion boundaries to AES keys`, `Missing independent journal key material blocks new audited signing admission`, `Missing historical decryption key fails exact success replay closed without re-signing`, `Make no physical sanitization claim for restricted plaintext destruction`, plus Example rows) |
| KMS acceptance module in the default reactor | `mvn -B -pl trust-engine-kms-acceptance-tests -am test` | exit 0; `BUILD SUCCESS`; `Tests run: 891, Failures: 0, Errors: 0, Skipped: 612` → 279 executed (261 before + 18); **33 Surefire reports for 33 `@Suite` runners** |
| Full reactor | `mvn -B test -DskipITs=false` | exit 0; `BUILD SUCCESS`; 23 modules `SUCCESS` |
| Runner/report inventory | `docs/baselines/evidence/M1-S2-kms-runner-execution/runner-report-inventory.txt` | KMS 33/33, x509 9/9, web 1/1 — **43 runners, 43 reports, 0 dormant** (M0 measured 36 of 43) |
| Requirement matrix | `python3 scripts/requirement-execution-matrix.py` | `req-kms-key-lifecycle-008` → `partial / EXECUTED / cases=1 / KmsAesLifecycleBoundariesSelectedScenario`; `req-kms-encryption-007` → `partial / EXECUTED / cases=7 / KmsTerminalAesKeyUseAuditSelectedScenario`; `req-kms-key-audit-013/015/016` gain their dedicated runner alongside `KmsKeyAuditCucumberTest`; `partial EXECUTED` 19 → **21**; new section `dormant runner classes … count=0` |

## Newly registered defect

- **D-016 — the repository tracks a large archived agent-run trace store.** `.ide/` contributes
  **3516 of the 5295 tracked files (66%)** at baseline revision `76009204` and **1.7 GB** of the
  2.3 GB working tree; `.ide/agent-runs` alone holds **1078 run directories** (`trace.jsonl`,
  `seal.json`, RefactorKit diagnostic logs, `*.patch` files). Consequences: clone and scan cost,
  tooling noise (the Cucumber analyzer's project-wide duplicate scan and RefactorKit scans walk
  these files, and `.tmp` scratch copies polluted its inventory in slice M1-S1), and stale
  references to files that no longer exist — the four deleted 0-byte probes are still named in
  archived traces. `.gitignore` covers scratch evidence directories but does not cover `.ide`.
  Not repaired here: untracking 3516 files changes history-visible repository content and needs an
  explicit decision (see the open decision gate in the M1 next-step note below).

## Scope boundary and non-claims

- No scenario was promoted or demoted. `REQ-KMS-KEY-LIFECYCLE-008` and `REQ-KMS-ENCRYPTION-007`
  keep their declared `@partial` status; they simply became observable in the default reactor.
- The remaining `@implemented-and-validated` evidence gaps (D-002: five `NO-RUNNER` and one
  `TAG-EXCLUDED` row) are unchanged and still open — they need Gherkin/runner work, not a build
  pattern.
- The 18 newly executed pickles are acceptance evidence over the existing application and
  infrastructure composition; they do not validate custody assurance, authentication, packaging,
  or any deployment target.
- D-011 remains open: the `kms-journal-es` module is still referenced only by acceptance glue and
  is not replacement-safe.

## Evidence bundle

Directory `docs/baselines/evidence/M1-S2-kms-runner-execution/` (SHA-256 in `manifest-sha256.txt`):

| File | Content |
|---|---|
| `dormant-runners.log` | the seven previously-dormant runners executed by name |
| `kms-module-after-pom-fix.log` | KMS acceptance module verification in the default reactor |
| `full-reactor-after-pom-fix.log` | 23-module `BUILD SUCCESS` |
| `matrix-after-pom-fix.txt` | requirement matrix incl. the new dormant-runner section (`count=0`) and the changed `REQ-KMS-*` rows |
| `runner-report-inventory.txt` | per-module `@Suite` runner versus Surefire report counts |
