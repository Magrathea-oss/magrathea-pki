# CRL RFC 5280 reason-code mapping — 2026-10-21

> Historical implementation record: this baseline originally placed the integer-code lookup on `RevocationReason`. That ownership was superseded on 2026-10-24; RFC code mapping now belongs to X.509 infrastructure. See `BL-PKI-M2-X509-CRL-REASON-CODE-OWNERSHIP-20261024-001.md` for the current boundary and verification evidence.

## Requirement and behavior

- **Authority:** D-M2-03 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001`; RFC 5280 §5.3.1; `REQ-X509-CERT-REVOCATION-003` in `features/x509/certificate-revocation.feature`.
- **Subject:** `RevocationReason` (PKI X.509 value taxonomy).
- **Behavior:** domain code lookup and infrastructure DER encoding agree on the RFC 5280 reasonCode values; unused code 7 is rejected.
- **Launcher:** JavaSpec `1.0.0-RC4`, JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`; run from `trust-engine-x509-domain` with `--profile java21`.

## RED / GREEN evidence

- Baseline focused `RevocationReasonSpec`: **13/13 passed**; report `trust-engine-x509-domain/target/javaspec/revocation-reason-rfc5280-baseline.json`, SHA-256 `3d3d9bc81031a95c105a480bdb5b630d550028cafb139905021bcab8d3cf3fc3`. Baseline domain module command `mvn -B -pl trust-engine-x509-domain test` passed (log `/tmp/pki-crl-revocation-reason-rfc5280-module-baseline.log`, SHA-256 `6f6323a8e5b529ff819b5b155e3bf320381ab014b2e707c2159f88328c7c7049`).
- Meaningful RED: selected example `it_parses_rfc5280_remove_from_crl_code` failed because RFC code 8 was rejected; report `trust-engine-x509-domain/target/javaspec/revocation-reason-remove-from-crl-red.json`, SHA-256 `04d2a3dc5461b467fe298e1ad7a9fb637077a1295ea9b2ebe8c9b69975fc4f75` (1 failed, 0 broken).
- Focused GREEN: all `RevocationReasonSpec` examples **17/17 passed**; report `trust-engine-x509-domain/target/javaspec/revocation-reason-rfc5280-green.json`, SHA-256 `61006175bd9feb71dba95612bbde8be7f08491fe8def56849d8e1370a24ccdc0`.
- Domain module GREEN: `mvn -B -pl trust-engine-x509-domain test`, **310/310** domain specifications passed; log `/tmp/pki-crl-revocation-reason-rfc5280-module-green.log`, SHA-256 `2ff8e4fca178d3ee8776a807e1e579a242e5b96f2bb729ed99da8a2f97d1ac98`.
- Partial revocation acceptance: **13 scenarios / 76 steps passed**, including a new DER scenario proving RFC-spelled `cACompromise` encoding; log `/tmp/pki-crl-revocation-reason-rfc5280-acceptance-green-final.log`, SHA-256 `1355bcd3aeacfc3a0f0a78132e342b62384be2e4121f8c43e138f83a511a55f5`.
- Full reactor: `mvn -B test -DskipITs=false`, **23/23 projects succeeded**; X.509 domain **310/310**, architecture **62/62**; log `/tmp/pki-full-maven-20261021-domain-boundary-current.log`, SHA-256 `39a2ea7ac9d3eb7ec0fbeba17e4a494354c17c9c880d46570f85880bcab57411`.
- Requirement inventory: **239 scenario definitions / 503 expanded cases**, no requirement status changes; `/tmp/pki-requirement-matrix-20261021-current.txt`, SHA-256 `1fc93593f5a5162d4b75b4864c18c744fec91aef0c848d5ba6ec49e7d4525470`.

## Change

`RevocationReason` now names RFC code 2 `CA_COMPROMISE`, maps `REMOVE_FROM_CRL` to code 8, and rejects unused code 7 in `fromCode`. The infrastructure mapper emits code 2 for `CA_COMPROMISE` and code 8 for `REMOVE_FROM_CRL`. Acceptance vocabulary uses the RFC spelling `cACompromise`; the prior non-standard `codeCompromise` name was removed. A Gherkin scenario verifies that a CA-compromise entry is encoded into the generated DER CRL with the correct RFC reason.

## Limitations

The full-CRL-only design remains in force; the reason-code correction does not add delta-CRL support. CRLNumber allocation, production persistence, KMS/ACL-backed signing, production runtime wiring, and secure endpoint exposure remain incomplete. The acceptance signing fixture is not proof of KMS integration. All revocation requirements remain `@partial`; this slice does not promote requirement status.

`git diff --check` and `git diff --cached --check` passed. Existing unrelated staged changes were left untouched.
