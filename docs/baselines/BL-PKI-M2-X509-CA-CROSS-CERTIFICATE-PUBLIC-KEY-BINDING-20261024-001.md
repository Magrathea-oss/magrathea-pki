# Cross-certificate subject public-key binding — 2026-10-24

**Status:** Implemented and focused-validated as a narrow application slice; `REQ-X509-CA-HIERARCHY-007` remains `@partial`.

## Requirement and behavior

- **Trace:** `features/x509/ca-hierarchy.feature`, scenario “Cross-certificate between two root CAs (mesh trust)” (`REQ-X509-CA-HIERARCHY-007`).
- **Classification:** `CrossCertifyUseCase` is an X.509 application use case. It now takes each target CA's existing `TbsCertificateStruct.subjectPublicKeyInfo()` from the loaded CA entry when constructing the reciprocal certificate requests.
- **Behavior:** the first CA's cross-certificate embeds the second CA certificate's subject public key, and vice versa. The scenario checks exact SPKI equality in both directions. The former cross-certification path selected a hard-coded placeholder SPKI instead.
- No domain source, serialization adapter, protocol encoder, persistence contract, or runtime route changed in this slice.

## RED / GREEN evidence

- The Gherkin scenario gained an assertion for reciprocal public-key binding. Its glue fixture creates distinct P-256 SPKIs using JCA so the assertion cannot pass against the old fixed placeholder.
- **Meaningful RED before production change:** the focused partial runner recorded **4 scenarios (3 passed, 1 failed), 44 steps (42 passed, 1 skipped, 1 failed)**. The new binding assertion failed against the placeholder at byte index 27. Log: `/tmp/pki-crosscert-keybinding-red.log`, SHA-256 `23b99c19d2082a12b376495098ce0815c7f54d4522d5a9feaec94755fb33ba8b`. The partial-acceptance Maven profile intentionally has `testFailureIgnore=true`; therefore Maven reports a successful build even though the Cucumber log contains this failure.
- **Focused GREEN:** the same runner passed **4 scenarios / 44 steps**, with 0 failures or errors. Log: `/tmp/pki-crosscert-keybinding-green-20261024.log`, SHA-256 `bd2c3e94de92e5363359b157ca134277798740664930d6bff398bfb5c6331151`.
- X.509 domain module `mvn -B -pl trust-engine-x509-domain -am test`: **290/290 passed**. Log: `/tmp/pki-crosscert-keybinding-domain-20261024.log`, SHA-256 `d0075ecabedf061e6a9ee5d7ffbdeb4eb587ca7a25cd656da797592214f81a37`.
- Architecture module `mvn -B -pl trust-engine-architecture-tests -am test`: **96/96 passed**. Log: `/tmp/pki-crosscert-keybinding-architecture-20261024.log`, SHA-256 `1ce5ab1222b8d0fbcc67de077d898e9eb0fb8d716a31f14fa9a1480f1aa58d85`.
- Full reactor `mvn -B test -DskipITs=false`: **23/23 projects succeeded**. Log: `/tmp/pki-full-maven-crosscert-keybinding-20261024.log`, SHA-256 `e6e7e4458713a1358bc124e214c95f76fc73711fa10e052f5c413b42e74c422c`.
- Broad partial-acceptance observation: **174 passed, 0 failed, 530 undefined, 16 runner errors, 544 filtered**. The CA hierarchy partial runner reports 4 passed; broad observations remain non-promotion evidence. Report: `/tmp/pki-partial-acceptance-report-20261024-crosscert-keybinding.txt`, SHA-256 `8ccf0bfe397c5d61408430449d14c1f3d12aab1a2f80036e754c38c57b675f17`.
- Refreshed catalogue: 21 feature files, 194 unique requirement IDs, 244 scenario definitions, 527 expanded cases, 247 requirement-scenario mappings, and 533 requirement-case mappings. `/tmp/pki-requirement-matrix-20261024-crosscert-keybinding.txt`, SHA-256 `8940641f9b64c7ec0c9e0a13b2f6ea0b39fd3131295517f7a38b1178498e83d6`.
- Refreshed domain import scan found no scanned framework/provider/serialization/I/O/persistence/application imports and no direct KMS↔X.509 domain imports. `/tmp/pki-domain-scan-20261024-crosscert-keybinding.txt`, SHA-256 `c0cedf6a6e85beb4704720b23ddba17673d2ccd95ad25d1cc76b604b58150bae`.
- `git diff --check` and `git diff --cached --check` passed.

## Limits

The feature and requirement remain `@partial`; no status was promoted. The acceptance configuration still uses a signing stub, and the existing “signature verifies” glue only checks that signature bytes are nonempty. Actual PKI-owned KMS ACL/key resolution, binding to deployed KMS-managed key material, cryptographic signature verification, durable CA persistence, and runtime exposure remain unresolved. The shared placeholder extraction helper was still used by CA renewal when this slice was recorded; the follow-up renewal change removes it, as documented in [the renewal public-key binding baseline](BL-PKI-M2-X509-CA-RENEWAL-SUBJECT-PUBLIC-KEY-BINDING-20261024-001.md). X.509 issuance/signing byte contracts and domain orchestration remain D-M2-02 debt. No changes from this slice were staged; the three pre-existing staged paths were preserved.
