# BL-PKI-M2-X509-REVOCATION-RECORD-COMPLETENESS-20261021-001

## Scope and ownership

- Trace: `REQ-X509-CERT-REVOCATION-003` in `features/x509/certificate-revocation.feature` and the approved D-M2-03 revocation-fact model. The requirement remains `@partial`.
- Subject: `RevocationRecord`, an immutable PKI-domain revocation fact/value record identified by issuer-scoped `CertificateId`; it is not an aggregate root.
- Behavior: construction requires a certificate identity, revocation timestamp, and revocation reason. `revocationDate` and `reason` are now checked with `Objects.requireNonNull`, matching the existing null behavior for `certificateId`.
- The feature already requires CRL entries to carry a revocation date and reason, so no Gherkin text changed. No serialized output, time, persistence, or cryptographic behavior changed; no requirement was promoted.

## RED / GREEN evidence

- JavaSpec launcher fingerprint: `1.0.0-RC4`; JAR SHA-256 `75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f`.
- Baseline focused subject spec: 1/1 passed. Report SHA-256 `d504ac97cafec3139463914c452f157ddc769ed0516b6d071afb444fa0a6a580`.
- Meaningful RED: the new `it_requires_a_revocation_time_and_reason` example failed because construction with a null timestamp returned normally instead of throwing `NullPointerException`. The failure is in the behavior assertion, not compilation. Report SHA-256 `b52a6eabdd890a516862eca4ebe886da53ccf99f132736faa9fb04cfa3a8e569`.
- GREEN focused subject spec: 2/2 passed, zero failed/broken/skipped/pending. Report SHA-256 `8f1f98ce3bbe1cbc3ff8fd9b98af56aa2cc69a9cfe8a4d4b211fc21aa7724137`.
- X.509 domain module: 305 tests passed at baseline; after the change, 306 passed with zero failures/errors. Green log SHA-256 `819527a8d48a0568d7d21f7e443af2d037d5f5330235e5def7910bdc3f47b931`.

## Wider verification and limits

- Focused X.509 revocation partial runner: 11 scenarios / 70 steps passed. This remains observational evidence only; the CRL path still uses its pseudo-payload and test-side signing. Log SHA-256 `4d807149992210bf95d6f9a132efbf699b3e9bff111ad05ce3341a247e137c3c`.
- Full `mvn -B test -DskipITs=false`: all 23 reactor projects passed; architecture tests passed 60/60. Log SHA-256 `f791330499a0ecae866aeb55c606c60b45560ee5e1aecdac6f9011a10c6911de`.
- This establishes only the domain invariant that a stored revocation fact is complete. It does not validate RFC 5280 CRL DER, monotonic CRL numbering, production repository orchestration, KMS signing, or revocation-requirement completeness. Keep all revocation requirements `@partial`.
- The requirement matrix was regenerated twice with identical output (237 scenario definitions / 501 expanded cases), SHA-256 `f49a74cfdc2a52169de4565ad71110ac2cb4e0ce1121489b0b71d9717c95c78a`; `REQ-X509-CERT-REVOCATION-003` remains `partial` and excluded from default execution.
