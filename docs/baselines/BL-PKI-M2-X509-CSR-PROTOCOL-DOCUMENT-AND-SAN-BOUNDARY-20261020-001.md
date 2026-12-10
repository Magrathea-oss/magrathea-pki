# M2 X.509 CSR Protocol-Document and SAN Boundary

## Outcome

**GREEN — CSR parse documents are application-owned protocol records, SAN interpretation is delegated to the BouncyCastle infrastructure parser, and domain template formation consumes semantic values only.** The unused domain CSR repository port and its in-memory adapter were removed after call-site and requirement searches showed no application use case or Gherkin behavior. No feature text, requirement ID, or status tag changed.

CSR statuses remain conservative: `REQ-X509-CSR-HANDLING-002/003` are `@implemented-and-validated`; `-001` and `-007` remain `@partial`. The partial runner is observation evidence, not a status-promotion signal.

## DDD classification and ownership

- `CertificateSigningRequest`, `SubjectPublicKeyInfo`, `CsrAttribute`, and `CsrExtension` are application-owned PKCS#10 protocol records in `trust-engine-x509-application`; array-valued components clone on construction and access, and collection components are copied.
- `JcaCsrParserAdapter` is the infrastructure parser. It returns the application document and uses BouncyCastle `GeneralNames` to project DNS SAN names. Malformed SAN extension values remain omitted, preserving the former application behavior.
- `FormTemplateUseCase` is the application orchestration boundary. It maps profile values and passes only the CSR subject and semantic DNS SAN names to the domain.
- `CertificateTemplate` is a domain value/projection and `CertificateTemplateService` is a pure domain service. It accepts semantic values, preserves the supplied SAN names, and enforces the existing optional subject-domain constraint. It no longer accepts CSR wire documents, byte arrays, or extensions.
- The domain `CsrRepository` was an unused persistence contract; the infrastructure `InMemoryCsrRepository` had no application caller and was registered only as an unused acceptance bean. Neither represented a Gherkin requirement or active workflow, so both dead artifacts and the unused bean were removed rather than retained as a compatibility layer.

## RED / GREEN evidence

- A focused JavaSpec baseline for `CertificateTemplateService` passed **4 examples** before the refactor. Launcher fingerprint: JavaSpec `1.0.0-RC4`, JAR `/home/paperboy/.m2/repository/io/github/jvmspec/javaspec/1.0.0-RC4/javaspec-1.0.0-RC4.jar`, SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`.
- Architecture RED was run before production changes with `mvn -B -pl trust-engine-architecture-tests -am -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false test`; the new `x509_csr_protocol_and_signature_contracts_are_not_domain_types` rule failed on exactly five then-present domain classes: `CertificateSigningRequest`, `SubjectPublicKeyInfo`, `CsrAttribute`, `CsrExtension`, and `CsrRepository`. This is the meaningful ownership RED. The command output was observed in the execution transcript; a later attempted tee capture did not reach the architecture test because the already-authored semantic JavaSpec signature was not yet implemented, so no standalone architecture-RED log hash is claimed.
- The authored domain JavaSpec was changed before production implementation to require semantic subject/SAN inputs. Before GREEN, the domain test compiler reported the absent semantic overloads; this is structural API evidence, not an executable behavior result. The architecture RED above is the meaningful failing test.
- Focused JavaSpec GREEN: `cd trust-engine-x509-domain && ../bin/javaspec run --class com.magrathea.trustengine.x509.certificate.csr.CertificateTemplateService --compile --formatter pretty --report target/certificate-template-semantic-final.json`; **4 examples passed, 0 failed/broken/skipped/pending**. Report SHA-256 `b0bdb4a8f63b6c90c577020d608b13ef6ecc36f31891af1066f3c7f312c15137`.
- Clean affected-reactor command `mvn -B clean -pl trust-engine-x509-acceptance-tests,trust-engine-architecture-tests -am test` passed: **63 KMS-domain JavaSpec tests, 305 X.509-domain JavaSpec tests, the CSR default runner (6 scenarios), and all 19 architecture rules**. Log `/tmp/pki-csr-document-boundary-clean-green.log`, SHA-256 `50015e05a9734036d12c373be2e29d9fc416a05b63cd0a14ff58d905f0ef4c3a`.
- The CSR partial runner under `-Ppartial-acceptance` passed **2 scenarios / 19 steps**, including SAN projection into the formed template. Log `/tmp/pki-csr-document-boundary-partial.log`, SHA-256 `ec70ba1faaaaa6ce288b71b294957361edf3a9307bbdb59ce6babac2b93b9a4b`.
- Fresh full-root `mvn -B test -DskipITs=false` passed all **23 reactor projects**, including 63 KMS-domain and 305 X.509-domain JavaSpec tests, 19 architecture rules, and 3 web acceptance tests. Log `/tmp/pki-full-maven-20261020-csr-protocol-document-boundary.log`, SHA-256 `bcc018c0fd0a56375577cf8683c8721a00ba38ce4a39daace0acb1943e3d1a4b`.

## Requirement-inventory checkpoint

- Current inventory: 19 feature files, 193 unique requirement IDs, 203 scenario definitions, and 454 expanded cases. Scenario-definition statuses: 108 implemented, 69 partial, 8 not implemented, 14 placeholders, and 4 absent.
- The default reactor has execution evidence for 123 scenario definitions; 54 are tag-excluded and 26 have no runner. Six declared implemented IDs still lack execution evidence. There are 44 suites, including 21 profile-only partial runners; none are dormant.
- Matrix: `/tmp/pki-requirement-matrix-20261020-csr-protocol-document-boundary.txt`, SHA-256 `fb08eb1a5edb4b351fa4e40cc5ad203f6844cf87bcfeb9f6e7744150f2805877`.
- `scripts/generate-partial-runners.py --verify` reports 21 current runners and no stale/missing runners; log `/tmp/pki-partial-runner-verify-20261020-csr-protocol-document-boundary.log`, SHA-256 `e412d6948cae0f1505cac747756a7a1c3078206acbad0ad37a7aa4cb6a4c2ade`.
- `git diff --check` passed after the source, receipt, and architecture-document edits.

## Remaining CSR work

The old domain `CsrParser` and reactive parallel parser types are absent; the wired synchronous application port and JCA infrastructure adapter are the sole remaining CSR parse path. Do not promote `REQ-X509-CSR-HANDLING-001` or `-007` based on the partial profile. Other issuance/revocation protocol-byte concerns are independent slices; CRL/OCSP remain stopped on the documented `SPECIFICATION_AMBIGUITY` decision.
