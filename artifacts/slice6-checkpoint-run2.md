# story-driven checkpoint — ADR 0020 slice 6 (run 2, resume after infra edits)

Run: 6960f2ff-4364-46fe-8352-5a9e6a2920fd · blocked by DELEGATION_BUDGET_REACHED
(REQUEST_COUNT, requests=25/24, toolCalls=24/40, context ~14%). Do not start over.

## GherkinReceipt (unchanged, from slice 3a, REUSED_VALIDATED)
features/x509/certificate-issuance.feature SHA-256 352d43273c00bb1cbba7c65646c299e33354f91d63fde74d88fcdff634f259e2,
scenario REQ-X509-CERT-ISSUANCE-003#tls-server-cert-issuance (analyzer tag-slug:
functional-requirement#an-intermediate-ca-issues-a-tls-server-certificate-to-an-end-entity).
Analyzer report: artifacts/slice6-analyzer.json — selected scenario 11 steps, EXACT_REUSE=11,
NEW_REQUIRED=0, AMBIGUOUS=0.

## Completed edits (4 changed files total budget; all within slice6)
1. trust-engine-x509-infrastructure/.../BouncyCastleTbsDerEncoder.java:
   buildTbsDer(TbsCertificateStruct) now `public static byte[]` with Javadoc note
   ("canonical TBS DER assembly shared with the certificate DER encoder"); Mono port method
   unchanged and still delegates to it.
2. trust-engine-x509-infrastructure/.../BouncyCastleCertificateDerEncoder.java:
   encode(...) signature unchanged; now consumes certificate.tbsStruct() and builds canonical
   TBS DER via BouncyCastleTbsDerEncoder.buildTbsDer(struct) (no new port, no reactive block).
   Imports TbsCertificateStruct.

## Current compile error set (measured after infra edits; glue not yet repaired)
`mvn -q -pl trust-engine-x509-infrastructure,trust-engine-x509-acceptance-tests -am clean test-compile`
→ infrastructure compiles; remaining errors all in the two bounded glue files:
- CertificateIssuanceSteps.java: 296,630,632,633,634,636,637,640,641 (cannot find symbol tbsCertDer())
  and 842 (incompatible types: byte[] cannot be converted to TbsCertificateStruct).
- CertificateCaHierarchySteps.java: 211,307,326,343,460,567,585 (byte[] dummy `new byte[]{0x30,0x45}`
  in 5th constructor position must become a TbsCertificateStruct) and 484,545
  (parentCert.tbsCertDer() → parentCert.tbsStruct()).

## Continuation plan (bounded, in order)
1. CertificateIssuanceSteps.java:296 — replace tbsCertDer hash debug print with tbsStruct-based
   print (e.g. spki hash) keeping honest debug output.
2. CertificateIssuanceSteps.java:630-641 (verifyRootCa step) — remove the stale issued-TBS
   compare/diff debug block referencing removed tbsCertDer(); keep parsed-cert tbs/sig hash prints
   and the real assertion `cert.verify(publicKey)`. Do not re-create TbsCertificateDerBuilder.
3. CertificateIssuanceSteps.java:842 and CertificateCaHierarchySteps.java 211/307/326/343/460/567/585 —
   replace 5th-arg byte[] dummy with a minimal fixture `new TbsCertificateStruct(<issuer>,
   BigInteger.ONE, <subject>, notBefore, notAfter, new byte[]{0x30,0x45}, List.of())`; add
   imports (java.math.BigInteger, TbsCertificateStruct) as needed. No IssuedCertificate shape change.
4. CertificateCaHierarchySteps.java:484,545 — pass parentCert.tbsStruct() (keep other fields).
5. Re-run step-3 verify: `mvn -q -pl trust-engine-x509-acceptance-tests -am test
   -Dtest=X509CertificateCsrCucumberTest,X509CertificateIssuanceCucumberTest,X509CertificateCaHierarchyCucumberTest
   -Dsurefire.failIfNoSpecifiedTests=false` → CSR 6/6 (38 steps), issuance 0/0, hierarchy 8/8 (78 steps).
6. `mvn -q -pl trust-engine-x509-domain -am clean test` EXIT=0.
7. git diff --check, git diff --stat, changed-file hashes; ≤8 changed files (4 expected),
   0 new steps, 1 active scenario.
8. Return bdd-jvm-handoff-v1: filesChanged, verification exits, deviations (baseline single-error
   evidence inherited from prior-run checkpoint artifacts/slice6-checkpoint.md; glue error set wider
   than predicted — same two files, constructor-arg migration), datasetMode NONE,
   next action = planner re-delegates slice 6 continuation from this checkpoint.
