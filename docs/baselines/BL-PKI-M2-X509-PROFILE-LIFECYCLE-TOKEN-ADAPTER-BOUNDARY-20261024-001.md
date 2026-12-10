# Approved-profile lifecycle token parsing boundary — 2026-10-24

**Status:** Implemented and focused-validated; no requirement status changed.

## Requirement and ownership trace

- **Trace:** `features/x509/certificate-profile-integrity.feature`, `REQ-X509-PROFILE-INTEGRITY-001`; ADR 0017's separately documented coexistence of the legacy lowercase manifest-state enum and the uppercase lifecycle-aggregate state enum.
- The legacy manifest `CertificateProfileLifecycleState` remains a semantic five-value domain vocabulary (`draft`, `active`, `deprecated`, `revoked`, `archived`) but no longer stores protocol tokens or parses strings.
- Application now declares `CertificateProfileLifecycleStateTokenParserPort`; infrastructure `StrictCertificateProfileLifecycleStateTokenParserAdapter` owns the exact token mapping. `ValidateApprovedCertificateProfileManifestEntryUseCase` uses that port, and Cucumber inbound glue uses the same adapter rather than domain parsing.
- Exact case and boundary-whitespace behavior is unchanged. This slice does not merge the legacy manifest enum with the aggregate's distinct `REGISTERED`/`APPROVED` lifecycle state or claim that aggregate's planned state machine is implemented.

## RED / GREEN evidence

- Added an ArchUnit rule prohibiting `wireToken`, `wireToken()`, and `findByWireToken` in the legacy manifest domain enum. Before the move, architecture execution recorded **101 tests, 1 failure**, identifying the domain codec. RED log: `/tmp/pki-profile-lifecycle-token-boundary-architecture-red-20261024.log`, SHA-256 `4318986a09768188b726fffeda8d0c6057a013f78b6e404bb80a9842a6deb71a`.
- Added two Gherkin scenario outlines (9 expanded examples) for all five accepted tokens, mixed case, unknown values, and leading/trailing whitespace. Before the boundary move, the focused integrity runner passed **37 scenarios / 164 steps** using the existing domain parser. Baseline log: `/tmp/pki-profile-lifecycle-token-boundary-cucumber-redbaseline-20261024.log`, SHA-256 `6c64912be0ebe8f5180bdd09e385036ce0ab45cffe11f84b4dcb12119fcba185`.
- After the move, focused X.509 profile-integrity Cucumber passed **37/37 scenarios and 164/164 steps**; profile-lifecycle envelope Cucumber passed **1/1 scenario and 8/8 steps**. Log: `/tmp/pki-profile-lifecycle-token-boundary-cucumber-green-20261024.log`, SHA-256 `65368926f3ae1bf8b6e18a49d7ba838710b2255fcda7bf3249d43b2c7ebcf687`.
- The pure-domain JavaSpec now asserts the closed semantic manifest-state vocabulary: **1/1 passed**. Log: `/tmp/pki-profile-lifecycle-token-boundary-javaspec-green-20261024.log`, SHA-256 `7f06a9ec3e3caad1bdb7227af4b580d04075f32d6c03ccaf6ba462f9fb4a602a`.
- Architecture module after the move: **101/101 passed**. Log: `/tmp/pki-profile-lifecycle-token-boundary-architecture-green-20261024.log`, SHA-256 `f117666736aa35f6c742f9a13dd4e01cb00c8d494c6f89ee5911f9829b09af2a`.
- X.509 domain module `mvn -B -pl trust-engine-x509-domain -am test`: **290/290 passed**. Log: `/tmp/pki-profile-lifecycle-token-boundary-domain-green-20261024.log`, SHA-256 `ebf10e5961bb42d8da6a59fbbfc2c2deb9e18a7cf681514d4f3db0ca4d1cb928`.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**, X.509 domain **290/290**, architecture rules **101/101**. Log: `/tmp/pki-full-maven-profile-lifecycle-token-boundary-20261024.log`, SHA-256 `5c7fbb1201933a3ef60e1600a9b61aeb334bac7e10bc8364e4d04e540a03a6e8`.
- Refreshed requirement catalogue: **21 feature files, 194 unique requirement IDs, 246 scenario definitions, 536 expanded cases, 249 requirement-scenario mappings, 542 requirement-case mappings**. `/tmp/pki-requirement-matrix-20261024-profile-lifecycle-token-boundary.txt`, SHA-256 `cfd1cb13874c046e435bcd83401df0cb2f35dd06310ea25b2fd26042ab4ba9f2`.
- Broad partial-acceptance observation remains **174 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered** and is not promotion evidence. `/tmp/pki-partial-acceptance-report-20261024-profile-lifecycle-token-boundary.txt`, SHA-256 `8ccf0bfe397c5d61408430449d14c1f3d12aab1a2f80036e754c38c57b675f17`.
- Source scan confirms no token parser or wire-token field/method remains in the domain enum; application owns the parser port and infrastructure owns the exact mapping. `/tmp/pki-profile-lifecycle-token-boundary-source-scan-20261024.txt`, SHA-256 `42d61e1d98492d8b4eda64ab55f0c23c94a986632403df61cab8bb9ad7896b51`.
- `git diff --check` and `git diff --cached --check` passed.

## Limits

This moves only the legacy manifest-state scalar codec. The lowercase manifest vocabulary and the separate uppercase aggregate lifecycle vocabulary still coexist as noted by ADR 0017; aggregate state-machine, persistence, authorization, and runtime behavior remain outside this slice. No requirement was promoted, and no new runtime route or manifest parser was claimed.
