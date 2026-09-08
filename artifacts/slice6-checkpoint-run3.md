# story-driven checkpoint — ADR 0020 slice 6 (run 3, resume after partial glue repair)

Run: 3f949fb1-1b09-4cd2-ae83-4cae58933be8 · blocked by DELEGATION_BUDGET_REACHED
(REQUEST_COUNT, requests=24/24, toolCalls=20/40, context ~12.6%). Do not start over.
Inherits context from artifacts/slice6-checkpoint-run2.md (GherkinReceipt + analyzer + budget facts unchanged).

## Baseline (this run, before glue edits)
`mvn -q -pl trust-engine-x509-infrastructure,trust-engine-x509-acceptance-tests -am clean test-compile`
→ infrastructure compiles; error set EXACTLY matches prior-run checkpoint: only the two glue files,
IssuanceSteps 296,630-641 (tbsCertDer symbol), 842 (byte[]→TbsCertificateStruct);
HierarchySteps 211,307,326,343,460,567,585 (byte[] 5th ctor arg) + 484,545 (parentCert.tbsCertDer()).
No other compile errors. (Glue files' broken state is committed at HEAD; only the two infrastructure
files carry uncommitted slice-6 changes.)

## Completed edits (this run)
1. CertificateIssuanceSteps.java — FULLY REPAIRED, compiles pending verification:
   - imports: +TbsCertificateStruct, +java.math.BigInteger;
   - L296 debug print → `[DEBUG] issued tbs SPKI hash:` via issuedCertificate.tbsStruct().subjectPublicKeyInfo();
   - L630-641 verifyRootCa stale issued-TBS compare/diff block removed; kept issued sig hash print,
     parsed-cert tbs/sig prints, real assertion cert.verify(publicKey);
   - L842 ctor arg 5 → fixture `new TbsCertificateStruct(ROOT_CA_SUBJECT, BigInteger.ONE,
     expandedSubject, computedNotBefore, computedNotAfter, testEcKey.keyPair().getPublic().getEncoded(),
     List.of())` (real SPKI, honest fixture; no production DER fabricated).
2. CertificateCaHierarchySteps.java — PARTIAL + CORRUPTED BY BAD PERL (MUST RESTORE FIRST):
   - imports edit applied (+TbsCertificateStruct, +java.math.BigInteger);
   - perl -0pi replacement mis-fired: wrote literal `minimalTbsStruct($1, $2)` at ~211,305,563,579
     and left 324/325, 341/342, 458/459, 564/580 byte[] dummies untouched; parentCert.tbsCertDer()→
     parentCert.tbsStruct() DID apply at ~482,543.
   - The attempted `git checkout -- <file>` restore DID NOT EXECUTE (budget gate fired first).
     File remains corrupted on disk.

## Continuation plan (bounded, in order)
1. `git checkout -- trust-engine-x509-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/x509/ca/hierarchy/CertificateCaHierarchySteps.java`
   (restores committed broken baseline; discard corruption).
2. Redo hierarchy repairs with edit tool only (no perl on repeated patterns):
   - imports: +TbsCertificateStruct (after IssuedCertificate import), +java.math.BigInteger (before java.time.Instant);
   - insert private static helper before first ctor site (rootCaExistsWithSubject):
     `minimalTbsStruct(String issuer, String subject)` returning
     `new TbsCertificateStruct(issuer, BigInteger.ONE, subject,
     Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2036-01-01T00:00:00Z"),
     new byte[]{0x04,0x00}, List.of())` with comment "glue-side minimal fixture, not production DER";
   - 7 ctor sites: replace FIRST of each adjacent double-byte[] pair
     (211/212→minimalTbsStruct(subject,subject); 307/308→(subject,subject); 326/327→(currentRootIdentity.subject(),subject);
     343/344→(currentRootIdentity.subject(),subject); 460/461→(currentRootIdentity.subject(),subject);
     567/568→(subject,subject); 585/586→(subject,subject)). Signature byte[] (second of pair) STAYS byte[].
     Each site anchored by its unique method declaration line (rootCaExistsWithSubject /
     rootCaExistsWithSubjectString / intermediateCaExistsUnderRootCaWithSubject /
     secondIntermediateCaExistsUnderRootCaWithSubject / intermediateCaExistsWithSubject /
     firstRootCaExistsWithSubject / secondRootCaExistsWithSubject).
   - parentCert.tbsCertDer() → parentCert.tbsStruct() at 484 and 545.
3. Verify: `mvn -q -pl trust-engine-x509-infrastructure,trust-engine-x509-acceptance-tests -am clean test-compile` → EXIT 0.
4. `mvn -q -pl trust-engine-x509-acceptance-tests -am test -Dtest=X509CertificateCsrCucumberTest,X509CertificateIssuanceCucumberTest,X509CertificateCaHierarchyCucumberTest -Dsurefire.failIfNoSpecifiedTests=false`
   → CSR 6/6 (38 steps), issuance 0/0, hierarchy 8/8 (78 steps).
5. `mvn -q -pl trust-engine-x509-domain -am clean test` → EXIT 0.
6. `git diff --check` EXIT 0; `git diff --stat`; changed-file hashes (expect 4 changed files total: 2 infra + 2 glue); 0 new steps, 1 active scenario.
7. Return bdd-jvm-handoff-v1: filesChanged, verification exits, deviations (glue error set wider than
   predicted but confined to same two files; one mis-fired perl restored cleanly), datasetMode NONE,
   next action = planner re-delegates slice 6 continuation from this checkpoint.
