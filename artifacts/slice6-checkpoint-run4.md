# story-driven checkpoint — ADR 0020 slice 6 (run 4, continuation complete pending final diff gate)

Run: f9b85659-b0eb-4b4f-a59b-9390a1cd4397 · blocked by DELEGATION_BUDGET_REACHED (REQUEST_COUNT, requests=25/25, toolCalls=25/40, context ~12.8%).
Inherits context from artifacts/slice6-checkpoint-run3.md (GherkinReceipt, analyzer report, budgets unchanged). Do not start over.

## Completed this run
1. Restored CertificateCaHierarchySteps.java from HEAD via `git checkout -- <file>`
   (corruption discarded; pre-restore hash 4c07a6db..., post-restore HEAD hash 971cf48a91e1819c45a8bdd75967b155ce62ffd7).
2. Redid ALL hierarchy repairs with edit tool ONLY (no perl/sed), 11 edits in one batch:
   - +import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct (after IssuedCertificate import, line 34);
   - +import java.math.BigInteger (before java.time.Instant, line 47);
   - helper minimalTbsStruct(String issuer, String subject) inserted at line 204 before rootCaExistsWithSubject:
     returns new TbsCertificateStruct(issuer, BigInteger.ONE, subject, Instant.parse("2026-01-01T00:00:00Z"),
     Instant.parse("2036-01-01T00:00:00Z"), new byte[]{0x04,0x00}, List.of()) with comment "glue-side minimal fixture, not production DER";
   - 7 ctor sites migrated (FIRST of adjacent double-byte[] pair → minimalTbsStruct(...), signature byte[] (2nd) STAYS byte[]):
     225/226 rootCaExistsWithSubject → (subject, subject); 321/322 rootCaExistsWithSubjectString → (subject, subject);
     340/341 intermediateCaExistsUnderRootCaWithSubject → (currentRootIdentity.subject(), subject);
     357/358 secondIntermediateCaExistsUnderRootCaWithSubject → (currentRootIdentity.subject(), subject);
     474/475 intermediateCaExistsWithSubject → (currentRootIdentity.subject(), subject);
     581/582 firstRootCaExistsWithSubject → (subject, subject); 599/600 secondRootCaExistsWithSubject → (subject, subject).
   - 2 tbsCertDer() accessor sites migrated to tbsStruct(): rootCaCertificateHasBasicConstraintsCaFalse
     (parentCert.tbsStruct()/parentCert.signature()/new BasicConstraints(false,0) block) and
     rootCaCertificateIsExpired (parentCert.tbsStruct()/parentCert.signature()/parentCert.basicConstraints() block).
   - Post-edit grep: 0 occurrences of tbsCertDer; 7 minimalTbsStruct call sites + helper present.
   CertificateIssuanceSteps.java untouched this run (already fully repaired + verified in run 3).

## Verification receipts (all completed BEFORE the gate fired)
- `mvn -q -pl trust-engine-x509-infrastructure,trust-engine-x509-acceptance-tests -am clean test-compile` → EXIT 0.
- `mvn -q -pl trust-engine-x509-acceptance-tests -am test -Dtest=X509CertificateCsrCucumberTest,X509CertificateIssuanceCucumberTest,X509CertificateCaHierarchyCucumberTest -Dsurefire.failIfNoSpecifiedTests=false` → EXIT 0.
  Surefire XML: CSR tests=8 skip=2 → 6 executed 0 fail (38 steps expected); Issuance tests=11 skip=11 → 0 executed 0 fail;
  Hierarchy tests=8 skip=0 fail=0 err=0 → 8/8 (78 steps expected). Matches run-3 expectations exactly.
- `mvn -q -pl trust-engine-x509-domain -am clean test` → EXIT 0.

## NOT completed (gate fired first)
- `git diff --check` final run (exit expected 0; no whitespace corruption observed in any applied edit).
- Post-state `git diff --stat` / changed-file hashes (expect 4 changed files: 2 infra + 2 glue; pre-diff stat already showed exactly those 4 files).
- Final post-hashes of both glue files and infra files.

## Continuation (bounded, single delegation)
1. `git diff --check` → EXIT 0; `git diff --stat` (expect 4 files, ~+60/-20 lines); record post-hashes:
   `git hash-object` on the 4 files (2 infra, issuance glue, hierarchy glue).
2. Confirm no unexpected files: `git status --short` = 4 modified + artifacts/ untracked only.
3. Return compact bdd-jvm-handoff-v1 with slice6 completion, RED/GREEN receipts, datasetMode NONE,
   status @implemented-and-validated for hierarchy glue migration slice; next action = planner re-delegates
   the final diff-gate completion from this checkpoint (no further code edits expected).
