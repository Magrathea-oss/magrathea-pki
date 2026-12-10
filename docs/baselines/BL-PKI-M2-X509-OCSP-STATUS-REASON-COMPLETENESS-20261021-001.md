# OCSP status reason completeness

**Baseline ID:** `BL-PKI-M2-X509-OCSP-STATUS-REASON-COMPLETENESS-20261021-001`  
**Status:** `@implemented-and-validated` for the domain invariant only; revocation requirements remain `@partial`  
**Date:** 2026-10-21

## Scope and requirement trace

`CertificateStatus` is a PKI/X.509 revocation value object keyed by issuer-scoped `CertificateId`. D-M2-03 in `BL-PKI-M2-BOUNDARY-DECISIONS-20261021-001` approves OCSP `good`, `revoked`, and `unknown` status values. Existing feature scenarios cover good (`REQ-X509-CERT-REVOCATION-006`), revoked with reason/time (`-007`), and unknown (`-010`); all remain `@partial`. The `CertificateStatus` contract states that a revocation reason is present only for `REVOKED` status.

This slice enforces that existing domain contract: `GOOD` and `UNKNOWN` cannot carry a revocation reason. A `REVOKED` status may still omit the optional reason, but must carry its revocation time. No persistence, request parsing, protocol encoding, signing, or runtime orchestration was added.

## RED/GREEN evidence

- Existing `CertificateStatusSpec` baseline: **3/3** examples passed.
- Added `it_rejects_a_revocation_reason_for_non_revoked_status`, covering both `GOOD` and `UNKNOWN`. RED failed because construction with a `GOOD` status and `KEY_COMPROMISE` reason returned normally instead of throwing `IllegalArgumentException`.
- GREEN: the constructor rejects a present reason for every non-revoked status; focused JavaSpec passes **4/4**.
- X.509 domain module: **307/307** tests passed.
- Focused observational revocation partial runner: **11 scenarios / 70 steps passed**. This acceptance profile is not promotion evidence.

## Verification

- Architecture suite: `ArchitectureRulesTest` **60/60**.
- Full reactor: `mvn -B test`, **23/23 projects**, `BUILD SUCCESS`.
- Requirement execution matrix: **237 scenario definitions / 501 expanded cases**, SHA-256 `f49a74cfdc2a52169de4565ad71110ac2cb4e0ce1121489b0b71d9717c95c78a`. The revocation declarations remain partial; no requirement status changed.
- No wire format or accepted valid status representation changed. Requirements `REQ-X509-CERT-REVOCATION-001` through `-010` remain `@partial`; this value-object invariant does not establish production OCSP request handling or lookup.

## Reproducible evidence

JavaSpec launcher: `1.0.0-RC4`.

| Artifact | SHA-256 |
|---|---|
| RED log `/tmp/pki-certificate-status-reason-completeness-javaspec-red.log` | `25e8bf65528c74d1fb655eb11f0eb811b4fc6322a26bb4c446362ac26fe6b22a` |
| RED report `trust-engine-x509-domain/target/javaspec/certificate-status-reason-completeness-red.json` | `cbbec9edd7686c092ab62deb04ec4ff9ebb904d5cec4d9aded4b9e7183e446bd` |
| GREEN focused log `/tmp/pki-certificate-status-reason-completeness-javaspec-green.log` | `ba52f01f3a25ce1c289e07ae5b2e318efe3a040baca15c1d162cefd2622cdf09` |
| GREEN report `trust-engine-x509-domain/target/javaspec/certificate-status-reason-completeness-green.json` | `3d1cf1e76248e70483297aea9ab7438be3df26e000f0d9d1ce0a546ea98c3255` |
| Domain module `/tmp/pki-certificate-status-reason-completeness-domain-green.log` | `5c172c65a8615c32e39fd33de61a0cb262ed749748ca490cdf779ec75fb17d9e` |
| Revocation partial runner `/tmp/pki-certificate-status-reason-completeness-revocation-partial-reactor.log` | `d6f8c1195175a5fe980b0f582dbc304be3f6449e681e92c80ee3375bc380b2de` |
| Architecture suite `/tmp/pki-certificate-status-reason-completeness-architecture-green.log` | `68b52b63c349a9c6e70b2d3e1d51b2a206abe90edf00501e8ab43b3f76fd354b` |
| Full Maven `/tmp/pki-full-maven-20261021-certificate-status-reason-completeness.log` | `a66f8c11d6f3e1837dc13376a81b51b6cb170967adaede1d496b9db51639859b` |
| Requirement matrix `/tmp/pki-requirement-matrix-20261021-certificate-status-reason-completeness.txt` | `f49a74cfdc2a52169de4565ad71110ac2cb4e0ce1121489b0b71d9717c95c78a` |

