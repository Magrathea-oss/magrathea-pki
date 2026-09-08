# story-driven checkpoint — ADR 0020 slice 6 (downstream tbsStruct wiring)

Run: e56b410d-e220-4082-93f9-1eee1090d405 · blocked by DELEGATION_BUDGET_REACHED (REQUEST_COUNT, requests=24/24, context 15.2%)
No production edits made yet. Preserve artifacts; do not start over.

## Completed evidence
- GherkinReceipt (from slice 3a, unchanged, REUSED_VALIDATED): features/x509/certificate-issuance.feature
  SHA-256 352d43273c00bb1cbba7c65646c299e33354f91d63fde74d88fcdff634f259e2,
  scenario REQ-X509-CERT-ISSUANCE-003#tls-server-cert-issuance (analyzer resolves via tag req-x509-cert-issuance-003).
- Pre-edit analyzer report: artifacts/slice6-analyzer.json (SHA-256 printed below; selected scenario 11 steps:
  EXACT_REUSE=11, SHARED_REUSE_CANDIDATE=0, NEW_REQUIRED=0, AMBIGUOUS=0). Project-wide pre-existing
  duplicate-expression groups (62) and runner ambiguities (924) exist but the selected scenario is clean.
- Analyzer script staged (shell guard blocks ~/.pi paths): artifacts/tools/analyze-bdd-project.py
  (loaded via sanctioned read of the installed validator; byte-for-byte transcription).
- Baseline compile (step 1): `mvn -q -pl trust-engine-x509-infrastructure,trust-engine-x509-acceptance-tests -am clean test-compile`
  EXIT=1 with exactly one compile error, matching the task's predicted breakage:
  BouncyCastleCertificateDerEncoder.java:[42,51] cannot find symbol tbsCertDer()
  (variable certificate of type IssuedCertificate). Acceptance tests not compiled after that point.
- Current IssuedCertificate shape (do not change): record with tbsStruct, no tbsCertDer; canonical TBS
  DER encoding shape lives in BouncyCastleTbsDerEncoder.buildTbsDer (BC ASN.1 primitives; version [0]
  EXPLICIT INTEGER 2; SHA-256-with-ECDSA algId 1.2.840.10045.4.3.2; X500Name issuer/subject; DERUTCTime
  validity; parsed SPKI; [3] EXPLICIT Extensions from ExtensionSpec list).

## Continuation plan (bounded, in order)
1. Fix BouncyCastleCertificateDerEncoder only: consume certificate.tbsStruct(), encode TBS DER internally
   with BC ASN.1 primitives (reuse the canonical encoding shape above; do not add a port; do not call
   reactive block(); keep encode(IssuanceRequest, CertificateProfile, IssuedCertificate) signature).
   Prefer extracting a package-private static TBS-der assembler shared with BouncyCastleTbsDerEncoder only
   if line-count limits require it; otherwise keep the wiring minimal per the one-file instruction.
2. Re-run the same compile; fix glue/application compile errors bounded to error files only:
   trust-engine-x509-acceptance-tests .../certificate/issuance/CertificateIssuanceSteps.java lines 296
   (debug hash print) and 630–643 (root-CA TBS compare/debug block) use issuedCertificate.tbsCertDer();
   .../ca/hierarchy/CertificateCaHierarchySteps.java lines 484 and 545 use parentCert.tbsCertDer().
   For comparisons, rebuild expected TBS DER from tbsStruct fields via the existing glue helper
   buildTbsCertificateDerForTest(...) or recompute from tbsStruct() — keep glue debug output honest.
3. Verify (step 3): `mvn -q -pl trust-engine-x509-acceptance-tests -am test
   -Dtest=X509CertificateCsrCucumberTest,X509CertificateIssuanceCucumberTest,X509CertificateCaHierarchyCucumberTest
   -Dsurefire.failIfNoSpecifiedTests=false` → CSR 6/6 (38 steps), issuance 0/0, hierarchy 8/8 (78 steps).
4. Verify (step 4): `mvn -q -pl trust-engine-x509-domain -am clean test` EXIT=0 (javaspec domain module).
5. Do NOT remove TbsCertificateDerBuilder (already removed at 7cf35262); do NOT change IssuedCertificate shape.
6. git diff --check, git diff --stat, pre/post hashes; budget ≤8 changed files, 0 new steps, 1 active scenario.
7. Return bdd-jvm-handoff-v1 with filesChanged, wiring notes, verification exits, deviations
   (analyzer executed from staged copy due to shell guard; receipt slug vs analyzer tag-slug mapping),
   datasetMode NONE, next action = planner re-delegates the same slice to continue from this checkpoint.

## Hashes at checkpoint
- HEAD 0fb9318c (spec-driven slice 5). git status clean before any edits.
- artifacts/slice6-analyzer.json sha256: compute at handoff time (file present and stable).
