# Baseline BL-PKI-M0-REPRODUCIBLE-BASELINE-20260930-001

Reproducible-baseline receipt for the approved PKI/KMS remediation roadmap (milestone M0). It establishes current evidence at a pinned revision and registers the coverage and honesty gaps that M1 must resolve. It authorizes no implementation beyond M0.

## Baseline identity

- **Baseline ID:** `BL-PKI-M0-REPRODUCIBLE-BASELINE-20260930-001`
- **Baseline date:** 2026-09-30 (UTC run window 2026-09-29T17:06Z .. 2026-09-30T06:34Z)
- **Pinned revision (HEAD):** `76009204b62f89744d34f4f987d492a2f7516257` (tree `7076fc96e40e135a12300457f4da919b81a127a1`)
- **Worktree at start and at end:** clean (`git status --short` empty; only ignored `target/`, `.tmp/`, `web-ui/dist/` changed)
- **Prior build outputs preserved:** 133 earlier Surefire report files hashed to `prior-reports.sha256` (manifest SHA-256 `d284f5c170238da31e98743aa248ccdf0bf2d3430fc0c4b15d5a4295e0901500`) before any new run; they remain historical, not current evidence.
- **Scratch evidence directory (untracked):** `.tmp/evidence-m0-20260929-1506/`
  - `mvn-test-full.log` — `31d63d482c28af028e186a2381859d11ffb15b52a6c8730fbd5a879a3aa3edc3`
  - `runtime-probe.log` — `470baa994337fbdb6e74b72ec92f7b83b9f274698900679b85864f96221b3a17`
  - `requirement-execution-matrix.txt` — `e420b55d63b0308a371cd43071b715e9ff5fb06bbd8d62b590e0355aed738f3b`
  - `requirement-rollup.txt` — `920e65300fadff8ef07af3170048bbed5990ac6f1d9615ba796ffec9feb16068`
- **Durable tool:** `scripts/requirement-execution-matrix.py` — `f191ec4bb2696b68a74b235f8ab58c53ebbe30dad574b8a75a096094b89db8f0` (read-only; regenerates the matrix from `features/**` plus `target/surefire-reports`)

## User intent (bounded)

Authorize the roadmap direction and execute **M0 only**: establish a reproducible Java 21 baseline, inventory every Gherkin declaration against the runner that selects it and the execution that backs it, and register defects. No production behavior, Gherkin text, requirement status, ADR, POM, or adapter is changed by this receipt.

## Environment and toolchain fingerprints

| Item | Value |
|---|---|
| Build JDK | `21.0.11+10` (`/usr/lib/jvm/java-21-openjdk`) — pinned via `JAVA_HOME` and `PATH` |
| Host default JDK | GraalVM `25.0.3` — deliberately not used; recorded as tooling debt |
| Maven | `3.9.16` |
| JavaSpec launcher | `bin/javaspec` (SHA-256 `a09dc51e575a7ab1e73a0613f4b115a1e0f1d0a35bee2999b9972778da4d22e3`), version `1.0.0-RC4`, JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`, container `localhost/magrathea-build:fedora42` present |
| JavaSpec skill | `~/.pi/agent/skills/javaspec/SKILL.md` SHA-256 `91be050ec27b11e3652afa9a7d1e8e3e516df3dad72215c2f88056802fa02551` |
| Node | `v22.23.0`, npm `10.9.8`; Playwright browser cache present (chromium/firefox/webkit) |
| Agent discipline | `spec-driven` v12, `story-driven` v10, `gherkin-writer` v5, `bdd-java-planner` v16 contracts loaded; no workflow activated for M0 |

## Verification receipts

| # | Command | Exit | Observed result |
|---|---|---:|---|
| V1 | `mvn -B test-compile -DskipTests` (JDK 21, full reactor) | 0 | No diagnostics; all 23 reactor modules compile |
| V2 | `mvn -B test -DskipITs=false` (JDK 21, full reactor) | 0 | `BUILD SUCCESS`, 23/23 modules SUCCESS, total time 49.9s |
| V3 | Surefire/domain suites (V2) | 0 | `trust-engine-kms-domain` 98 executed; `trust-engine-x509-domain` 319 executed; `trust-engine-architecture-tests` 9 rules executed; 0 failures, 0 errors |
| V4 | KMS acceptance pickles (V2) | 0 | 261 executed, 1022 runner-tag-filtered skip entries, 0 failures |
| V5 | X.509 acceptance pickles (V2) | 0 | 103 executed, 37 runner-tag-filtered skip entries, 0 failures |
| V6 | Web acceptance (V2) | 0 | 3 executed (`WebAcceptanceTest`, structural assertions only) |
| V7 | `./bin/javaspec --launcher-fingerprint` | 0 | Launcher authority verified; no RC substitution |
| V8 | `npm run build` (web-ui) | 0 | `dist/` built: `index-C4Ytld3y.js` 251.80 kB, `index-CzUQO2QD.css` 9.63 kB |
| V9 | `npm test` (web-ui, Vitest) | 0 | 1 test file, 1 test passed |
| V10 | `npm run lint` (web-ui, ESLint) | 1 | 1 error: `web-ui/src/api/client.ts:35:21` `@typescript-eslint/no-explicit-any` |
| V11 | `npm run test:e2e` (Playwright) | 0 | 4 tests passed against the Vite dev server; the Java backend is not wired in this harness |
| V12 | `java -jar bootstrap-application-1.0.0-SNAPSHOT.jar --server.port=18099` (JDK 21) | — | Started in 0.981s on Java 21.0.11; `/actuator/health` `UP`; `GET /` 200 SPA; `GET /keys` 200 deep-link fallback; `GET /api/kms/keys`, `/api/keys`, `/api/` and `POST /api/kms/keys` all **404** |

V2..V6 are the current reactor evidence for this revision. V4/V5 skip counts are runner tag-filter artifacts (`cucumber.filter.tags=... did not match this scenario`), not executed-and-skipped behavior, and must not be read as passing or as failing validation.

## Requirement inventory and execution matrix

Measured from `features/**` at the pinned revision with `scripts/requirement-execution-matrix.py`:

- **19 feature files**, **192 repository-unique `@REQ-*` IDs**, **202 scenario definitions** (161 regular + 41 `Scenario Outline`), **453 expanded cases** (292 `Examples` data rows).
- `features/kms`: 7 files; `features/x509`: 9 files; `features/platform`: 2 files; `features/documentation`: 1 file.
- 43 Cucumber-style runner classes; **36 produce Surefire reports and 7 do not execute** in the default reactor (see D-003).

Declared status versus execution (scenario definitions):

| Declared status | EXECUTED | TAG-EXCLUDED | ALL-SKIPPED | NO-RUNNER | total |
|---|---:|---:|---:|---:|---:|
| `@implemented-and-validated` | 105 | 1 | 0 | 5 | 111 |
| `@partial` | 19 | 29 | 2 | 15 | 65 |
| `@placeholder` | 0 | 12 | 0 | 2 | 14 |
| `@not-implemented` | 0 | 8 | 0 | 0 | 8 |
| `@absent` | 0 | 0 | 0 | 4 | 4 |
| **total** | 124 | 50 | 2 | 26 | 202 |

`TAG-EXCLUDED` means a runner exists for the feature but its tag expression does not select the scenario; `NO-RUNNER` means no runner references the feature file at all.

## Defect register

| ID | Defect | Evidence | Consequence |
|---|---|---|---|
| **D-001** | No API endpoint exists at runtime. `bootstrap-application/pom.xml` has no `trust-engine-api-adapter` dependency; the component-scan root is `com.magrathea.bootstrap` while routers/handlers live in `com.magrathea.trustengine.api.adapter`; no `@Bean` or `@Component` supplies `KmsKeyHandler`, `CertificateProfileHandler`, `DeploymentPolicyHandler`, any use case, or any custody port. | V12 (all `/api/**` 404); zero matches for `new KmsKeyHandler`/`ComponentScan` in `bootstrap-application`, `trust-engine-api-adapter`, `assembly`; `bootstrap-application/src/main/java/com/magrathea/bootstrap/MagratheaPKIApplication.java:13-18` still declares `@placeholder` | `server-web`/`server-api` deliver the SPA and actuator only. No UI→API→application→infrastructure journey exists yet. |
| **D-002** | Six `@implemented-and-validated` declarations have no executed evidence. | `features/platform/web-interface.feature` REQ-001..004 (feature referenced by no runner); `features/platform/product-delivery-variants.feature` REQ-002 (tag-excluded from the only `@web-acceptance` runner); `features/documentation/user-manual-appendices.feature` REQ-001 (no runner) | Declared completion exceeds observed validation; violates the anti-fake rule and the `@implemented-and-validated` evidence requirement. |
| **D-003** | Seven acceptance runner classes never execute. | `trust-engine-kms-acceptance-tests/pom.xml:74-76` includes only `**/*CucumberTest.java`; no report for `KmsAesLifecycleBoundariesSelectedScenario`, `KmsTerminalAesKeyUseAuditSelectedScenario`, `KmsSigningJournalForceOutcomeSelectedScenario`, `KmsSigningJournalKeyUnavailableSelectedScenario`, `KmsSigningResultReplayUnavailableSelectedScenario`, `RestrictedPlaintextCustodyCrashCucumber`, `RestrictedPlaintextDestructionAssuranceCucumber` | `REQ-KMS-KEY-LIFECYCLE-008` and `REQ-KMS-ENCRYPTION-007` are never validated in the reactor (their only runner names do not match the include pattern); `REQ-KMS-KEY-AUDIT-013/015/016` and `REQ-KMS-PLAINTEXT-CUSTODY-012/016` run only through overlapping aggregate runners. |
| **D-004** | Seven acceptance source files are excluded from compilation; the exclusion patterns are partly dead. | `trust-engine-kms-acceptance-tests/pom.xml:83-98` excludes `**/lifecycle008/**` (3 files), `**/infrastructure/kms/encryption/**` (3 files), `**/infrastructure/kms/**` (adds `.../kms/nonce` 1 file). Patterns `**/decryptionfailure/**`, `**/nonceexhaustion/**`, `**/canonicalencryption/**`, `**/canonicaldecryption/**`, `**/nonceallocation/**` match no directory (actual packages are `decryptionfailure004`, `nonceexhaustion006`, `canonicalencryption001`, `canonicaldecrypt`, `nonceallocation005`); three empty orphan directories remain. | Hidden acceptance code and misleading build configuration; the module cannot be described as a complete acceptance suite. |
| **D-005** | `pathLenConstraint = 0` is omitted from issued CA certificates. | `trust-engine-x509-infrastructure/.../BouncyCastleTbsDerEncoder.java:162` (`if (pathLength > 0)`); `trust-engine-x509-domain/.../profile/BasicConstraints.java` permits `BasicConstraints(true, 0)`; `features/x509/certificate-issuance.feature` has no `pathLength 0` scenario | A CA intended to forbid subordinate CAs is encoded with no `pathLenConstraint`, i.e. unbounded path length. Security-relevant encoding defect; no scenario currently proves either behavior. |
| **D-006** | The served SPA bundle is stale relative to `web-ui` source. | Committed `bootstrap-application/src/main/resources/static/assets/index-q6SOemMa.js` + `index-fkhijsyF.css` (dated 2026-08-18, commit `e99e682a`) versus fresh build `index-C4Ytld3y.js` + `index-CzUQO2QD.css`; `index.html` hashes differ (`301f423a…` committed, `6706a6b7…` fresh) | `server-web` serves an outdated UI; no build step regenerates the bundle, so frontend changes silently do not ship. |
| **D-007** | SPA and Java API contracts disagree. | Paths: `web-ui/src/api/client.ts:34-45` default base `/api/` with `web-ui/src/api/kms.ts:58-90` requesting `keys`, `keys/{id}`, `keys/{id}/sign`, `keys/{id}/verify` → `/api/keys…`, while `trust-engine-api-adapter/.../KmsRouter.java:25-40` routes `/api/kms/keys…`. Payloads: `KeyResponse.keyId`/`List keys` vs SPA `id`/`items`; `contentBase64`/`signatureBase64` vs SPA `content`/`signature`. URL normalization: `web-ui/src/api/client.ts:43` applies `.replace(/\/+/g, '/')` to the full URL, corrupting `https://host/…` into `https:/host/…`. | Even after D-001 is fixed, the SPA cannot reach the API; the remote/local base override (REQ-003/004/007) is broken for absolute HTTPS bases. |
| **D-008** | Domain serialization violations persist behind ArchUnit legacy exemptions. | `trust-engine-architecture-tests/.../ArchitectureRulesTest.java:35-37,69,77` exempt `.*CertificateDistributionService`, `.*CrlService`, `.*OcspService`, `.*DeploymentPolicySnapshotDiff`; `trust-engine-x509-domain/.../CrlService.java:109-121` builds the signed CRL payload with `StringBuilder` and `getBytes`; `.../OcspService.java:71`, `.../CertificateDistributionService.java:53,64`, `.../DeploymentPolicySnapshotDiff.java:49` likewise | The 9 green architecture rules (V3) do not establish serialization-delegation compliance; the `SERIALIZATION_DELEGATION_VIOLATION` gate remains open for revocation/distribution/policy-diff behavior. |
| **D-009** | `README.md` requirement inventory is stale. | `README.md:3` declares 167 requirements / 18 files / 426 cases with 78 implemented, 67 partial, 8 not implemented, 14 placeholders; the measured tree is 192 / 19 / 453 definitions-and-cases with 111 implemented, 65 partial, 14 placeholder, 8 not implemented, 4 absent | The entry-point summary no longer reconciles with `features/**` or with `docs/arc42/appendix-requirements.adoc:11-14` (which already states 19/192/453). |
| **D-010** | Issuance still carries raw bytes and orchestration in the domain. | `trust-engine-x509-domain/.../TbsCertificateStruct.java:15-25` (domain record with `byte[] subjectPublicKeyInfo` and a `@TODO: replace with proper FORMAT parser/encoder` marker); `.../IssuanceService.java:20-21,36-37,49-50,57-59` performs encode→sign orchestration, uses an algorithm string literal, and fixes `serial` to `BigInteger.ONE` | ADR 0015 phase 7 (serialization extraction) and ADR 0016/0017 aggregate ownership are incomplete; the fixed serial is unacceptable for a production CA and is declared out of scope by the current feature. |
| **D-011** | The alternative signing journal is not replacement-safe. | `trust-engine-kms-journal-es/.../ops/JournalOpCommit.java:95-105` appends once with no complete-write loop and no force; `.../ops/JournalOpQuery.java:49,107,184,250,318` allocate `(int) size` and read the whole file, and `:88,162,231,299,343` silently `catch (Exception ignored)` past malformed or authentication-failing frames; `.../EventSourcingSigningResultJournalAdapter.java:44,71,78,88,102,114,128,146,160,174,187` bridge with `blockLast()`/`block()`/`collectList()`; `.../ops/JournalOpInit.java:67` starts an internal `subscribe()` | Per ADR 0015 the store is a WAL/idempotency/exact-result store, not event sourcing. It is referenced only by acceptance glue (`LogicalSigningJournalEvidence`, `KmsKeyPolicyDenialSteps`, `KmsKeyPolicyGateSteps`) and never by production composition; it must not replace `RestrictedLocalSigningResultJournalAdapter` without the equivalence matrix. |
| **D-012** | Web acceptance checks files instead of operating behavior. | `trust-engine-web-acceptance-tests/.../WebUiSteps.java:77,103,322,356` assert POM contents, `tauri.conf.json` strings, `api_bridge.rs`/`local_api.rs` substrings and `web-ui/dist/index.html` existence for REQ-006..008 | Structural evidence cannot support `@implemented-and-validated` for browser, remote-client and local-desktop journeys; D-001/D-006/D-007 show the journeys do not currently run. |

## Scope boundary and non-claims

- M0 establishes **build, test-compile, suite execution and inventory** evidence only. It does not validate any production deployment, custody assurance, authentication, HSM/PKCS#11/TPM integration, WORM or external evidence anchoring, backup/restore, migration, packaging, Alpine images, or regulatory conformity.
- The restricted plaintext custody path remains development/bootstrap only; no compliance claim is made or implied.
- `@partial`, `@placeholder`, `@absent` and `@not-implemented` declarations stay at their declared status; this receipt does not promote or demote any requirement.
- Historical figures elsewhere (README, ADR status sections, ARC42 appendix narratives citing earlier commits) remain historical evidence at their own pinned revisions and are not rewritten here.
- No `PLAN.md` is created; Gherkin remains the executable plan.

## M0 gate result

- **Reproducible baseline:** PASS (V1, V2, V3, V7 green under pinned Java 21; V8, V9, V11 green for the frontend; V10 red with one lint error).
- **Explicit gap list:** PASS — twelve defects registered (D-001..D-012), each with current evidence and file/line or command references.
- **No pre-existing semantic failure is worked around:** PASS — V2 reports zero failures and zero errors; no assertion was weakened for M0.

## Next action

Admit **M1** as two separate slices under the `bdd-java` contracts:

1. A `gherkin-writer` `GherkinReceipt` for `REQ-X509-CERT-ISSUANCE` selecting the new `pathLength 0` scenario (D-005), then a `spec-driven`/`story-driven` RED→GREEN slice against the production issuance and DER path.
2. A `gherkin-writer`/`requirements-quality-reviewer` reconciliation of the D-002, D-003, D-004, D-009 and D-012 honesty gaps: honest status corrections, runner/include corrections, and removal of dead exclusion patterns. No production behavior change is implied by the reconciliation.

Deferred to later milestones (not authorized here): M2 aggregate completion, M3 port/persistence contracts, M4 WAL and serialization hardening, M5 secure KMS vertical slice, M6 governed PKI journey, M7 UI/delivery validation, M8 packaging and qualification.

## Open decision gates before the affected milestones

- Authentication: credential issuer, bearer exchange, actor identity derivation, authorization model (blocks M5/M7).
- Custody assurance profile for any non-development target (blocks M5/M8).
- Profile approval and emergency-revocation authority/quorum semantics (blocks M2 governance slices).
- CA persistence authority and migration policy (blocks M3/M4).
- Whether to reopen the approved-deferred issuance scope `REQ-X509-CERT-ISSUANCE-006..010` and a new serial-allocation requirement (blocks M6).
