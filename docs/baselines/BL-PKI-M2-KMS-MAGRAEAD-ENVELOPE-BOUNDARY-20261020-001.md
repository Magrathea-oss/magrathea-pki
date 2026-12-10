# M2 KMS MAGRAEAD Envelope Boundary — 2026-10-20

## Scope and requirement trace

This slice moves the binary MAGRAEAD v1 document out of the KMS domain while preserving the existing encryption/decryption acceptance behavior. It traces to ADR 0013 and `features/kms/key-encryption.feature`, requirements `REQ-KMS-ENCRYPTION-001`, `002`, and `004`. No feature text, requirement tag, or declaration status changed.

## DDD and ownership classification

- The former domain `AuditEnvelope` was an immutable **protocol document**, not an entity, aggregate, value object, or domain service: it had no domain identity or lifecycle, and owned binary parsing, framing, canonical AAD construction, and byte-oriented failure behavior.
- `AesGcmEnvelopeCodecPort` is an application **port**. Its nested `AuditEnvelope` is an application protocol-data projection with defensive byte-array ownership; it does not define the wire layout.
- `AuditEnvelopeCodecAdapter` is a KMS infrastructure **adapter** implementing that port. It owns MAGRAEAD v1 encoding, strict parsing, and canonical AAD generation.
- `EncryptContentUseCase` and `DecryptContentUseCase` own orchestration and delegate format operations through the port. JCA adapters retain provider integration and delegate canonical-AAD computation to the codec adapter rather than duplicating format logic.
- Bounded context: **Key Management**. Durable boundary: none; these operations return or consume an immutable request/response document and add no persistence.

## Change

Removed the domain `AuditEnvelope`, its domain parser exception, and its JavaSpec. Added the application codec port and protocol-data projection; moved MAGRAEAD handling behind the infrastructure adapter; and added an architecture rule forbidding an `AuditEnvelope` type in the KMS domain. The application use cases now depend on the port. Acceptance fixture wiring uses the infrastructure adapter.

The adapter still uses hand-coded `ByteBuffer` operations for this project-specific wire format and is marked `// @TODO: replace with proper MAGRAEAD parser/encoder`. This is a boundary correction, **not** serialization compliance. D-008 and `SERIALIZATION_DELEGATION_VIOLATION` remain open. In particular, this receipt does not authorize promotion of `REQ-KMS-ENCRYPTION-001`, which remains `@partial`.

## Verification evidence

- **Architecture RED:** before removing the domain document, the added `kms_domain_no_wire_envelope` rule failed because `com.magrathea.trustengine.kms.encryption.AuditEnvelope` resided in the KMS domain (14 rules discovered, one failure).
- **Clean compile:** `mvn -B -pl trust-engine-kms-acceptance-tests -am clean test -DskipTests` — all seven selected reactor modules succeeded; tests were intentionally skipped in this compile-only check.
- **KMS semantic acceptance:** `./scripts/verify-kms-acceptance-tests` — `BUILD SUCCESS`; 891 Surefire executions, zero failures/errors, 612 skipped. Relevant encryption profiles executed in this run, including the 37 scenarios / 1369 steps for `REQ-KMS-ENCRYPTION-005` and one scenario / 10 steps for `REQ-KMS-ENCRYPTION-006`.
- **Architecture GREEN:** `mvn -B -pl trust-engine-architecture-tests -am test -Dtest=ArchitectureRulesTest -Dsurefire.failIfNoSpecifiedTests=false` — 14 architecture rules, zero failures/errors.
- **Full-root verification:** `mvn -B test -DskipITs=false` — `BUILD SUCCESS` across all 23 reactor projects (log `/tmp/pi-bash-85009eeb635bc925.log`, SHA-256 `6f85ebe920579d804350c4909142302b8ddb65c189f71be24a791720a47a162d`). KMS domain JavaSpec: 92/92; X.509 domain JavaSpec: 310/310; architecture: 14/14; KMS acceptance: 891 Surefire executions, 0 failures/errors, 612 skipped; X.509 acceptance: 141 executions, 0 failures/errors, 37 skipped; web acceptance: 3/3. Cucumber execution totals were 279 KMS and 104 X.509 scenarios. This is semantic reactor evidence, not a packaged API/runtime e2e or promotion of skipped/partial requirements.
- **Requirement execution matrix:** `python3 scripts/requirement-execution-matrix.py` — 193 repository-unique requirement IDs, 203 scenario definitions, and 454 expanded cases. Of the scenario definitions, 127 have default-reactor execution evidence, 50 are tag-excluded, and 26 have no runner. Six `@implemented-and-validated` requirement IDs still lack executed evidence (D-002); the script reports 0 dormant declared `@Suite` runners. The 20 ADR 0022 partial-profile runners remain a distinct validation mode and do not promote declarations.
- This evidence does not establish a packaged API/runtime e2e path, production deployment, serializer compliance, HSM support, WORM evidence, rollback resistance, or regulatory assurance.

## Outcome

**Boundary extraction implemented and full-reactor validated; serialization remains non-compliant; no requirement status promoted.**
