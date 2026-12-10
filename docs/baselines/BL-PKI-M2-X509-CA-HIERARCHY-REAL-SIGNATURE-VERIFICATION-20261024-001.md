# CA hierarchy signature verification in the partial runner — 2026-10-24

**Status:** Acceptance evidence strengthened with real test-local ECDSA; `REQ-X509-CA-HIERARCHY-007` and `REQ-X509-CA-HIERARCHY-008` remain `@partial`.

## Requirement and behavior

- **Trace:** `features/x509/ca-hierarchy.feature`, scenarios “Cross-certificate between two root CAs (mesh trust)” and “CA certificate renewal (re-sign with same key before expiry)”.
- The existing signature-verification steps now perform ECDSA verification over the infrastructure-encoded TBS DER, using the issuer certificate's SPKI. Cross-certification verifies each direction against its issuing root; renewal verifies against the original root certificate's SPKI.
- `CaHierarchyTestSigningKeys` replaces the fixed-signature stub in the CA hierarchy Cucumber configuration with JCA ECDSA signing. Scenario fixtures register generated P-256 key pairs under the corresponding test key references, and use each pair's public SPKI in the certificates under test.
- This changes only acceptance glue/configuration and test support. No production source, requirement status, feature status, or runtime wiring changed.

## RED / GREEN evidence

- **Meaningful RED:** strengthened verification glue was run against the old fixed signature stub. The focused partial runner recorded **4 scenarios (2 passed, 2 failed), 44 steps (42 passed, 2 failed)**. Cross-certification and renewal both failed with `SignatureException: Invalid encoding for signature`. Log: `/tmp/pki-ca-hierarchy-real-signature-red-20261024.log`, SHA-256 `8b7ba1b4210b5c98176db92713c5d39604ac91e389d4d2cb888fbcc998a41633`. The partial-acceptance Maven profile sets `testFailureIgnore=true`, so the Cucumber failures appear in the log despite a successful Maven process exit.
- **Focused GREEN:** after replacing the test stub with the test-local JCA signer and registering matching P-256 fixtures, the same runner passed **4 scenarios / 44 steps**, with 0 failures or errors. Log: `/tmp/pki-ca-hierarchy-real-signature-green-20261024.log`, SHA-256 `44d3aafb56d82a3f0adecef1d67dbda8572b17af469337fb335bddc4af35e5bd`.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**, X.509 domain **290/290**, architecture rules **96/96**. Log: `/tmp/pki-full-maven-ca-hierarchy-real-signature-20261024.log`, SHA-256 `ca5c701054a797534997bf1635a80312d4af13133d27ca9a8b9b11027443f889`.
- Broad partial-acceptance observation remains **174 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered**; it is not promotion evidence. `/tmp/pki-partial-acceptance-report-20261024-ca-hierarchy-real-signature.txt`, SHA-256 `8ccf0bfe397c5d61408430449d14c1f3d12aab1a2f80036e754c38c57b675f17`.
- Requirement catalogue: 21 feature files, 194 unique requirement IDs, 244 scenario definitions, 527 expanded cases, 247 requirement-scenario mappings, and 533 requirement-case mappings. `/tmp/pki-requirement-matrix-20261024-ca-hierarchy-real-signature.txt`, SHA-256 `8940641f9b64c7ec0c9e0a13b2f6ea0b39fd3131295517f7a38b1178498e83d6`.
- `git diff --check` and `git diff --cached --check` passed.

## Limits

The JCA signer and generated keys are test-local; they do not resolve or use deployed KMS-managed keys and establish no operational PKI→KMS ACL. Root creation still has fabricated domain public-key material, and CA hierarchy application code still invokes domain issuance/signing/encoding contracts. This evidence only proves that the cross-certification and renewal scenarios produce signatures verifiable against their fixture SPKIs. Durable persistence, runtime authorization/exposure, real key binding, and the remaining D-M2-02 migration are unresolved. No requirement was promoted, and no changes from this slice were staged; the three pre-existing staged paths were preserved.
