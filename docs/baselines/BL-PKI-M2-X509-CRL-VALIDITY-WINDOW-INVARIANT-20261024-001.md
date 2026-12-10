# X.509 CRL validity-window invariant

**Baseline ID:** `BL-PKI-M2-X509-CRL-VALIDITY-WINDOW-INVARIANT-20261024-001`

**Status:** One domain value-object invariant implemented and verified; revocation requirements remain partial.

**Date:** 2026-10-24

## Requirement and classification

- **Authority:** D-M2-03 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001`, RFC 5280 CRL update-time semantics, and the `REQ-X509-CERT-REVOCATION-001` scenario requiring `thisUpdate` and `nextUpdate` within the expected interval.
- **Subject:** `com.magrathea.trustengine.x509.certificate.revocation.Crl` — immutable domain value object containing issuer-scoped semantic CRL facts, not DER or signing material.
- **Behavior:** reject a CRL whose `nextUpdate` is equal to or earlier than `thisUpdate`; preserve valid issuer, update-time, and entry values.

## RED/GREEN evidence

JavaSpec launcher: `1.0.0-RC4`, `/home/paperboy/.m2/repository/io/github/jvmspec/javaspec/1.0.0-RC4/javaspec-1.0.0-RC4.jar`, SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`.

- Baseline focused `CrlServiceSpec`: 8/8 passed.
- RED: `cd trust-engine-x509-domain && ../bin/javaspec run --class com.magrathea.trustengine.x509.certificate.revocation.Crl --profile java21 --generate --compile --formatter pretty --generation-report target/javaspec/crl-validity-window-generation-apply.json --report target/javaspec/crl-validity-window-red.json`. Report: 3 total, 1 passed, 2 meaningful failed examples (equal and earlier `nextUpdate`), 0 broken, 0 pending; SHA-256 `ffcff406f2d55cb19eaa96675fbf77b23804dcb5b9cc60ecbb76aeeb9cb0f562`. Generation was limited to the spec-support source; apply report SHA-256 `a21db0c0b5328bccd5c1d7cff6434808615caf3134f757ad2ac5a290ee410452`, with no pending stubs. No production code was generated.
- GREEN: the same focused JavaSpec selection without `--generate` passed 3/3, 0 failures/broken/pending; report SHA-256 `0ecefb5f6532703b64afc59aa60bfc2057a06ee323e88d5041cdddeb746d8273`.
- A dry-run generation plan proposed only the in-scope `CrlSpecSupport` update; plan SHA-256 `0a7903e95a619bb1d21956b99e9174a36659c7cbfea3a1b3423a805893655737`.

## Verification

- `mvn -B -pl trust-engine-x509-domain -am test`: X.509 domain passed **296/296** specifications. A direct standalone `cd trust-engine-x509-domain && mvn -B test` invocation failed in SpotBugs because `trust-engine-x509-domain/spotbugs-include.xml` is absent; the repository reactor-targeted command above is the verified module gate.
- `mvn -B -pl trust-engine-x509-acceptance-tests -am -Ppartial-acceptance -Dtest=X509CertificateRevocationPartialScenario -Dsurefire.failIfNoSpecifiedTests=false test`: observational revocation run passed **13 scenarios / 76 steps**. This partial runner is not a requirement-promotion signal. Log `/tmp/pi-bash-ae19e58fcd435014.log`, SHA-256 `35d2d4bb91c21e6485ffccda5a0688998e89f0f705c8e3ec0c14315847fbc770`.
- `mvn -B test -DskipITs=false`: all **23/23** reactor projects passed; `ArchitectureRulesTest` passed **95/95**. Log `/tmp/pi-bash-0765957ab9d7dffb.log`, SHA-256 `7c470a9b719a4b08f4fd78af80a48d1e1177db740651a9a8dd347d8420a904e2`.
- `git diff --check` passed after the implementation and receipt updates.

## Scope and nonclaims

`Crl` now enforces a strictly increasing validity window using only `Instant` comparison; no serializer, protocol bytes, provider, persistence, or application dependency was added. The feature text and status tags were not changed. This invariant does not implement or allocate a durable per-issuer CRLNumber, production revocation persistence, KMS/ACL-backed signing, publication, or runtime orchestration. All revocation requirements remain `@partial`.
