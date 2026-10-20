# BL-PKI-M2-X509-CERTIFICATE-CHAIN-ENCODING-20261020-001

## Outcome

**One M2 serialization-delegation slice implemented and validated.** Implementation assessment:
`@implemented-not-e2e-validated`. The Gherkin requirement remains `@partial`; no requirement tag or
completion claim changed. The packaged runtime/API is not wired (D-001 remains deferred).

## Admitted behavior

- **Requirement:** `REQ-X509-CERT-DISTRIBUTION-004`
- **Scenario:** `Download certificate chain as PKCS#7 CERTIFICATE-CHAIN PBM`
- **Feature:** `features/x509/certificate-distribution.feature` (scenario begins at line 51)
- **Observable behavior:** a chain download returns a standards-parseable, certificate-only CMS
  `SignedData` containing the leaf, intermediate, and root certificates; a missing leaf or issuer
  chain still returns the corresponding typed failure.

The Gherkin text was reused unchanged. Its existing glue had been parsing the handcrafted output
format written by the domain implementation, so the assertion was replaced with BouncyCastle's CMS
parser and checks the three certificate subjects without assuming an ordering inside the PKCS#7
certificate set.

## Implementation

- Added application-owned reactive `CertificateChainSourcePort` and
  `CertificateChainEncoderPort`; natural cardinality is `Mono<byte[]>` for one artifact and
  `Mono<List<byte[]>>` for a chain lookup.
- `DownloadChainUseCase` now owns chain retrieval/error mapping and delegates PEM and PKCS#7 output
  to the encoder port. It contains no blocking bridge.
- Added `BouncyCastleCertificateChainEncoderAdapter`, using BouncyCastle's `JcaPEMWriter`,
  `CMSSignedDataGenerator`, and `CMSAbsentContent`; it does not write DER tags or manually assemble
  PEM. The PKCS#7 result is certificate-only SignedData with no signer; this slice makes no
  signature claim.
- Moved chain lookup out of the domain `CertificateDistributionService`; the domain repository no
  longer owns the issuer-chain byte-array query. The existing single-certificate PEM method remains
  separate legacy debt and carries the required `// @TODO: replace with proper PEM parser/encoder`
  marker.
- Removed the domain `java.io` exemption from `ArchitectureRulesTest`. The domain no-java.io rule
  now passes without an exception. StringBuilder exemptions remain only for still-open legacy sites.

## RED / GREEN evidence

**RED:** before production changes, the selected Gherkin assertion was switched from a custom
handwritten PKCS#7 parser to `CMSSignedData`. Against the old domain output,
`Download certificate chain as PKCS#7 CERTIFICATE-CHAIN PBM` failed with
`CMSException: IOException reading content`. Surefire reported 1 error in the 6-pickle feature run;
the profile's `testFailureIgnore` kept the observation build successful. Evidence:
`docs/baselines/evidence/M2-S1-pkcs7-chain-serialization/red-observation.txt`.

**Focused GREEN:**

```text
mvn -B -P partial-acceptance -pl trust-engine-x509-acceptance-tests -am \
  -Dtest=X509CertificateDistributionPartialScenario \
  -Dsurefire.failIfNoSpecifiedTests=false \
  '-Dcucumber.filter.name=Download certificate chain as PKCS#7 CERTIFICATE-CHAIN PBM' test
```

The selected scenario passed; the other five feature scenarios were skipped. The complete X.509
partial-acceptance profile then passed: 5 profile runners, 45 tests, 0 failures, 0 errors, 19
skipped (some feature/glue pairs select no matching partial pickle).

## Verification

- `mvn -B -pl trust-engine-x509-domain test`: **315 tests passed**.
- `mvn -B -pl trust-engine-architecture-tests -am test`: **9 architecture rules passed**, including
  the now-unexempted domain no-java.io rule.
- `mvn -B test -DskipITs=false`: **BUILD SUCCESS**, all **23 reactor modules**; **0** profile-only
  partial runners executed by the default reactor.
- `python3 scripts/generate-partial-runners.py --verify`:
  `planned=20 stale_or_missing=0 written=0`.
- Requirement matrix remains `TOTAL 203 454`, dormant runners `count=0`, profile-only runners `20`;
  statuses and requirement classifications are unchanged.
- `git diff --check`: clean.

Command extracts and the matrix summary are in
`docs/baselines/evidence/M2-S1-pkcs7-chain-serialization/`; their SHA-256 values are recorded in
`manifest-sha256.txt`.

## Remaining D-008 scope

D-008 is **not closed**. `CrlService` and `OcspService` still build signed input bytes with
`StringBuilder`/`getBytes`; `CertificateDistributionService` still hand-builds PEM for the
single-certificate download. The `DeploymentPolicySnapshotDiff` builder currently produces a
human-readable domain summary rather than an identified wire representation and should be
reclassified before treating it as the same serializer defect. No other site or requirement was
changed in this slice.
