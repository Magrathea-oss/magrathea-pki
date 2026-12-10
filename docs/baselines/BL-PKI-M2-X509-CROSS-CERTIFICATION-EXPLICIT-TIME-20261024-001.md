# Cross-certification uses an application-supplied clock

**Status:** `@implemented-and-validated` for deterministic time acquisition in the cross-certification use case; `REQ-X509-CA-HIERARCHY-007` remains `@partial`.  
**Date:** 2026-10-24  
**Trace:** ADR 0015 application orchestration; `features/x509/ca-hierarchy.feature`, scenario “Cross-certificate between two root CAs (mesh trust)”.

## Change

`CrossCertifyUseCase` now requires an injected `Clock` and uses `clock.instant()` when forming reciprocal certificate issuance commands. The CA hierarchy acceptance configuration supplies its existing fixed UTC clock. This preserves the use case's time-dependent behavior while making it deterministic and composition-root controlled. No feature text or requirement status changed.

## RED/GREEN and validation

- Meaningful ArchUnit RED: `mvn -B -pl trust-engine-architecture-tests -am test` reported **114 tests, one failure**: `CrossCertifyUseCase` called `Instant.now()`. Log: `/tmp/pki-cross-certify-explicit-clock-red-20261024.log`, SHA-256 `9c508f53fbf5362d15649e3dba662292a138e56de69142518285a35b6620f14b`.
- Architecture GREEN: same command passed **114/114** tests, including `x509_cross_certify_uses_injected_clock`. Log: `/tmp/pki-cross-certify-explicit-clock-architecture-green-20261024.log`, SHA-256 `aa74ea1e505b4185f3e3d5dac8064f709bd5e8dc809958c877541a7005112423`.
- CA hierarchy partial runner: **4 scenarios / 46 steps passed**, including the cross-certification scenario. This remains observational evidence for a `@partial` requirement, not a promotion signal. Log: `/tmp/pki-cross-certify-explicit-clock-partial-green-20261024.log`, SHA-256 `f303b68531a55631d8cc4fadf8e9be28963d9b869e2fbec6d8730521f6aeb0bb`.
- Full `mvn -B test -DskipITs=false`: all **23 reactor projects succeeded**. Log: `/tmp/pki-cross-certify-explicit-clock-full-reactor-20261024.log`, SHA-256 `0eb504a9b6306a4ed5ab2a8c28ed05a9182bbe13716435683ebc75d2bea90c32`.

## Limits

This establishes explicit application time input only. It does not validate the public-key references against persisted CA identities, provide a production PKI-to-KMS ACL, authorization, durable CA persistence, or deployed signatures. `REQ-X509-CA-HIERARCHY-007` remains `@partial`; no requirement was promoted.
