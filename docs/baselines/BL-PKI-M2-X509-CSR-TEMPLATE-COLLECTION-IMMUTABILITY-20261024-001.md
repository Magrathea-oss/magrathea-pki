# Certificate template collection immutability

**Status:** `@implemented-and-validated` for `CertificateTemplate`'s three collection components only. CSR feature requirements remain at their prior statuses.  
**Date:** 2026-10-24  
**Trace:** ADR 0015, “Aggregate roots, immutable documents, and projections” (records protect collection state); ADR 0018 classifies `CertificateTemplate` as a domain value/projection that consumes semantic CSR/profile values.

## Behavior

The `CertificateTemplate` compact constructor now snapshots `keyUsage`, `extendedKeyUsage`, and `subjectAlternativeNames` with `List.copyOf`. Mutation of caller-owned lists no longer changes the value, and accessors expose immutable lists. The existing `CertificateTemplateService` continues to form templates from the same semantic values; no feature text or status tag changed.

## RED/GREEN and validation

- Focused baseline: `CertificateTemplateServiceSpec` passed **4/4** examples. JavaSpec JSON output: `/tmp/pki-certificate-template-collection-immutability-baseline-20261024.log`, SHA-256 `60ca7f330f7649ec1f09bd92be097df650144e0333672b2bf99c256d4eaa0504`.
- Generation plan: JavaSpec dry-run identified only derived support at `target/generated-sources/javaspec/spec/com/magrathea/trustengine/x509/certificate/csr/CertificateTemplateSpecSupport.java` and reported no writes; its exit 1 reflected pending generation, not a failed behavior example. Log: `/tmp/pki-certificate-template-immutability-generation-plan-20261024.log`, SHA-256 `e4b3e0b1a8745261a02c6c90ac2f1f903e78af75786ef0ea500968035cedbc4c`.
- Support generation: Maven `generate-test-sources` generated support for the module's 43 specs; this did not generate or modify production source. Log: `/tmp/pki-certificate-template-immutability-support-generation-20261024.log`, SHA-256 `a8b0dc566e1144b24c68781db4ad3eff9d1d5c7470f9f861de5975262ba6e07f`.
- Meaningful RED: both new constructor-immutability examples failed against the original aliased lists. Captured JavaSpec JSON: `/tmp/pki-certificate-template-collection-immutability-red-20261024.log`, SHA-256 `04d89d3e4db035abb3beae9e46c614b02cb4daca091a843cf99c272aec4ac3d8`.
- Focused GREEN: **2/2** `CertificateTemplate` examples passed, zero failed, broken, skipped, or pending. Captured JavaSpec JSON: `/tmp/pki-certificate-template-collection-immutability-green-20261024.log`, SHA-256 `2e04ad75815cc04cd6a9f2373e57fd7aae9ad7a0de3eeee13335c895536bfda8`.
- X.509 domain Maven module: **291/291** passed. Log: `/tmp/pki-certificate-template-collection-immutability-domain-20261024.log`, SHA-256 `c2d782f5c7b659aefb2a433be750b2f31b4d554cdd60fc6cadbb6e0d489d0995`.
- CSR default acceptance runner: **6 scenarios / 38 steps passed**. Log: `/tmp/pki-certificate-template-collection-immutability-csr-acceptance-20261024.log`, SHA-256 `a93ddd320d2b105073c71f8221b8992b5d192542679c52770e7b8d0c3b2e11f3`.
- CSR partial runner: **2 scenarios / 19 steps passed**. This is observational evidence only; partial requirements were not promoted. Log: `/tmp/pki-certificate-template-collection-immutability-csr-partial-20261024.log`, SHA-256 `d9e82cc1fdfcc3a70e3753b57036d81acffb9e1d733fadd5ceb3e506210a59a1`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**, including architecture tests. Log: `/tmp/pki-certificate-template-collection-immutability-full-reactor-20261024.log`, SHA-256 `e5d1a61fc86a27113b2a9bd12c5f81d271b53418bda0439d2649be7ebb9c1a42`.

## Limits

This is shallow collection immutability for a domain value/projection. It does not resolve the remaining PKI aggregate, signed-document, durable serial allocation, persistence, or PKI-to-KMS ACL/security gaps. No requirement status was promoted.
