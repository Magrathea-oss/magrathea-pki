# CRL RFC 5280 DER boundary — 2026-10-21

## Scope and decision

The CRL domain model owns issuer-scoped semantic facts only. Application owns CRL generation orchestration, the `CrlDocumentEncoderPort`, and the immutable `CrlDocument` protocol-output handoff. Infrastructure owns RFC 5280 DER encoding, issuer-name construction, reason-code mapping, and signing. This slice removes the domain's pseudo-serialized payload and signing-function boundary; it does not claim production signing or persistence.

## RED / GREEN evidence

- RED: `/tmp/pki-crl-rfc5280-der-red.log`, SHA-256 `8a31e5568ead9a248acffca7675e29fadf4d59489882b9c0987dafbca5f17f38`. The revocation partial runner executed 12 scenarios / 73 steps: 11 passed and the CRL distribution scenario failed because the stored artifact was not a standards-based X.509 CRL.
- GREEN: `/tmp/pki-crl-rfc5280-der-green-final.log`, SHA-256 `5ec2659f758e28a1de29d5e5190b5c96ba9c1cd618e792d9f58d4a81e89fc966`. The same runner passed 12 scenarios / 73 steps. It parses stored DER with `CertificateFactory`, checks issuer and reason extensions, and verifies the CRL signature against the configured public key.
- Domain JavaSpec/module and architecture reactor evidence: `/tmp/pki-crl-rfc5280-architecture-final.log`, SHA-256 `b12508945525a38a5af206a28ab86d812fc7545d98f018c6616e6baf3abf9e7f`; X.509 domain **306/306**, architecture rules **61/61**.
- Full reactor: `mvn -B test -DskipITs=false`, `/tmp/pki-full-maven-20261021-crl-rfc5280-der-boundary.log`, SHA-256 `5875b19d865ba585e0211a0ea397d43d3ac0b3e99dcf9fa322550c25e96c515a`; reactor **23/23 projects**, build success. The aggregate test summary includes skipped tests; the dedicated partial runner above is the evidence for these `@partial` revocation scenarios.
- X.509 application dependency analysis: `/tmp/pki-x509-crl-der-dependency-analysis.log`, SHA-256 `499ade7de2a03c60f08b43dbcd5332c42cae90a226ef75f1d67fbcef42d32ad1`, build success. The previously recorded unused, scaffolder-owned KMS application dependency remains unresolved; its POM was not changed.
- Requirement matrix: `/tmp/pki-requirement-matrix-20261021-crl-rfc5280-der-boundary.txt`, SHA-256 `df6bb94e00e130aae1407c8b7d65829f9db0977215291a21f8ad30ea64168562`; **238 scenario definitions / 502 expanded cases**, no requirement promotions.

## Boundary result

- `Crl` now contains only `CaId`, update timestamps, and semantic `CrlEntry` values. Domain `CrlService` selects issuer-scoped entries and applies explicit time; it no longer builds pseudo-payload bytes or accepts a signing function.
- `GenerateCrlUseCase` delegates protocol document production through the application-owned encoder port. Bouncy Castle infrastructure emits signed RFC 5280 DER with issuer name, update times, entries, reason extensions, and `AuthorityKeyIdentifier`; the adapter rejects a requested issuer that differs from the semantic CRL issuer.
- The CRL command's revocation facts remain application inputs. No domain repository, raw DER/signature bytes, crypto-provider type, file I/O, or reactive API was introduced into the domain.
- The use-case Javadocs now point to the existing `UC-X509-CERT-REVOCATION`, `features/x509/certificate-revocation.feature`, and the actual ARC42 requirement appendix IDs.

## Explicit limitations

- The acceptance encoder is configured with local `KeyPair` fixtures. This does not demonstrate the declared CA KMS key, PKI-owned KMS ACL/binding, or production key lifecycle checks.
- Durable monotonic `CRLNumber`, production revocation persistence, publication/storage, runtime orchestration, and runtime security are not implemented.
- The follow-up `BL-PKI-M2-X509-CRL-REASON-CODE-MAPPING-20261021-001` reconciles `RevocationReason`, `fromCode`, the infrastructure mapper, and the acceptance vocabulary with RFC 5280 §5.3.1. This reason-code correction does not close production CRL numbering, persistence, KMS/ACL signing, or runtime wiring.
- Revocation requirements `REQ-X509-CERT-REVOCATION-001` through `-010` remain `@partial`. The DER acceptance fixture and aggregate build do not promote them.

`git diff --check` passed for the working-tree changes. Existing unrelated staged changes were left untouched.
