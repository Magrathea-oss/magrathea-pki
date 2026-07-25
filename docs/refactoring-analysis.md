# Refactoring Analysis — Magrathea PKI Trust Engine

> Analysis date: 2026-07-15  
> Analyzer: domain-expert  
> Modules analyzed: domain (KMS + X.509), infrastructure (KMS + X.509), application (KMS + X.509), API adapter  
> Scope: structural problems, DDD purity violations, naming, code organization, file size, separation of concerns

---

## Table of Contents

1. [KMS Domain — trust-engine-kms-domain](#1-kms-domain--trust-engine-kms-domain)
2. [X.509 Domain — trust-engine-x509-domain](#2-x509-domain--trust-engine-x509-domain)
3. [KMS Infrastructure — trust-engine-kms-infrastructure](#3-kms-infrastructure--trust-engine-kms-infrastructure)
4. [X.509 Infrastructure — trust-engine-x509-infrastructure](#4-x509-infrastructure--trust-engine-x509-infrastructure)
5. [KMS Application — trust-engine-kms-application](#5-kms-application--trust-engine-kms-application)
6. [X.509 Application — trust-engine-x509-application](#6-x509-application--trust-engine-x509-application)
7. [API Adapter — trust-engine-api-adapter](#7-api-adapter--trust-engine-api-adapter)
8. [Priority Execution Order](#8-priority-execution-order)
9. [Cross-Cutting Concerns](#9-cross-cutting-concerns)

---

## 1. KMS Domain — trust-engine-kms-domain

### 1.1 Files and Problem Inventory

| File | Lines | Problems |
|---|---|---|
| `MagnonceAuthority.java` | 179 | P0: byte-level binary encoding/parsing/checksum in domain; private impl methods; redundant equals/hashCode on Reservation inner class |
| `MagraeadEnvelope.java` | 205 | P0: byte-level encode/parse/canonicalAad; redundant equals/hashCode on record; private binary parsing methods |
| `NonceFixedField.java` | 18 | P2: redundant equals/hashCode on record |
| `NonceHighWater.java` | 71 | P1: byte-level nonce construction; Reservation inner class uses hand-rolled equals/hashCode instead of record |
| `MagnonceAuthorityStateBasename.java` | 186 | P1: SHA-256 checksum + HexFormat in domain; Reservation inner class with hand-rolled equals/hashCode |
| `AesKeyUseAuditEvent.java` | 49 | P1: strictUtf8Length — encoding logic in domain |
| `KeyHandle.java` | 31 | P1: strictUtf8Length — encoding logic in domain |
| `SigningRequestBinding.java` | 35 | P1: getBytes().length check — byte-level constraint in domain |
| `SigningSuccessResult.java` | 85 | P0: DER signature parsing (isValidP256DerSignature, endOfValidScalar); redundant equals/hashCode on record |
| `PolicyDenialEvent.java` | 62 | P1: strictUtf8Length — encoding logic in domain |
| `Sha256PrehashedDigest.java` | 26 | P2: byte[] record with defensive copy (acceptable for domain but review) |
| `SigningRequestFingerprint.java` | 22 | P2: byte[] record with defensive copy (acceptable for domain but review) |

### 1.2 Detailed Problem Descriptions

#### P0 — Infrastructure logic in domain

**Problem: `MagnonceAuthority` implements a full binary wire protocol in the domain record.**

- File: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/encryption/MagnonceAuthority.java`
- Violation: DDD pure domain rule — binary encoding, magic bytes, checksums, and byte-level parsing are infrastructure concerns.
- Evidence:
  - `encode()` — returns `byte[]` with binary layout
  - `parse(byte[])` — parses binary format
  - `checksum()` — SHA-256 digest computation
  - `hasMagic()`, `hasValidStructure()`, `readUnsignedShort()`, `hasValidChecksum()`, `decodeCanonicalKeyHandle()` — all private static byte-level methods
  - `ByteBuffer`, `MessageDigest`, `StandardCharsets` imports
- Fix: Extract `MagnonceWireProtocol` or `MagnonceEncoderDecoder` to infrastructure. Keep `MagnonceAuthority` as a pure domain record holding `KeyHandle` and `NonceFixedField`. The infrastructure adapter performs encode/parse and delegates to domain validation.

**Problem: `MagraeadEnvelope` implements binary envelope serialization in the domain.**

- File: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/encryption/MagraeadEnvelope.java`
- Violation: Same — binary layout, magic bytes, wire format parsing are infrastructure.
- Evidence:
  - `encode()`, `parse(byte[])`, `canonicalAad()` — all binary serialization
  - `hasMagic()`, `strictKeyHandle()`, `unsignedByte()`, `unsignedShort()`, `unsignedInt()` — private binary helpers
  - `equals()` / `hashCode()` explicitly written (redundant on record)
- Fix: Extract `MagraeadEnvelopeWireProtocol` to infrastructure. Keep record holding domain-relevant components.

**Problem: `SigningSuccessResult` implements DER signature validation in the domain.**

- File: `trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/signing/SigningSuccessResult.java`
- Violation: DER encoding format validation is a cryptographic wire-format concern, not pure domain behavior.
- Evidence:
  - `isValidP256DerSignature()` — DER structure parsing
  - `endOfValidScalar()` — DER scalar boundary detection
  - `unsigned()` — byte-level utility
- Fix: Move DER validation to a `DerSignatureValidator` in infrastructure. The domain record accepts a validated `byte[] derSignature` with a domain-relevant invariant (e.g., length bounds).

#### P1 — Encoding logic in domain constructors

| File | Problem | Fix |
|---|---|---|
| `KeyHandle.java` | `strictUtf8Length()` computes UTF-8 byte length in constructor | Move UTF-8 length validation to `KeyHandleValidator` in infrastructure; pass pre-validated length or use domain-relevant invariant |
| `AesKeyUseAuditEvent.java` | Same `strictUtf8Length()` pattern | Same fix |
| `SigningRequestBinding.java` | `callerIdentity.getBytes(StandardCharsets.UTF_8).length` | Same fix |
| `PolicyDenialEvent.java` | Same `strictUtf8Length()` pattern | Same fix |

#### P2 — Redundant equals/hashCode on records

| File | Lines | Fix |
|---|---|---|
| `MagraeadEnvelope.java` | 15 lines of equals/hashCode | Delete — records auto-generate these |
| `NonceFixedField.java` | 8 lines of equals/hashCode | Delete — records auto-generate these |
| `SigningSuccessResult.java` | 8 lines of equals/hashCode | Delete — records auto-generate these |
| `NonceHighWater.java` | `Reservation` inner class (14 lines) | Convert `Reservation` to a record |
| `MagnonceAuthorityStateBasename.java` | `Reservation` inner class (14 lines) | Convert `Reservation` to a record |

#### P2 — Magrathea abbreviation naming

Classes using `Magnonce` (MAGrathea + nonce) and `Magraead` (MAGrathea + [r]ead) prefixes:

| File | Problem |
|---|---|
| `MagnonceAuthority.java` | Abbreviation makes class purpose unclear |
| `MagnonceAuthorityStateBasename.java` | Same |
| `MagnonceDirectoryBasename.java` | Same |
| `MagraeadEnvelope.java` | Same |

Recommendation: Rename to domain-meaningful names:
- `MagnonceAuthority` → `NonceAuthority`
- `MagnonceAuthorityStateBasename` → `NonceAuthorityStateBasename`
- `MagnonceDirectoryBasename` → `NonceDirectoryBasename`
- `MagraeadEnvelope` → `AeadEnvelope` or `EncryptedEnvelope`

#### P2 — Unused imports

Several domain files import `CharacterCodingException` and `CodingErrorAction` but these are only used in the infrastructure methods (`strictUtf8Length`) that should be moved out.

---

## 2. X.509 Domain — trust-engine-x509-domain

### 2.1 Files and Problem Inventory

| File | Lines | Problems |
|---|---|---|
| `CertificateProfile.java` | 147 | P0: JSON serialization logic (canonicalJson) in domain; byte-level UTF-8 comparison (compareUnsignedUtf8); private JSON helpers |
| `CertificateProfileIdentity.java` | 44 | P1: SHA-256 digest + HexFormat in domain |
| `SubjectTemplate.java` | 27 | P2: getBytes().length check (minor) |
| `DeploymentPolicyContentAddressedBuilder.java` | 1 | P2: Empty class (skeleton) |
| `DeploymentPolicyYamlParser.java` | 1 | P2: Empty class (skeleton) |

### 2.2 Detailed Problem Descriptions

#### P0 — JSON serialization in domain

**Problem: `CertificateProfile.canonicalJson()` builds JSON by hand in the domain.**

- File: `trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/profile/CertificateProfile.java`
- Violation: DDD pure domain rule — wire-format serialization (JSON bytes) is infrastructure.
- Evidence:
  - `canonicalJson()` returns `byte[]` with hand-crafted JSON
  - `appendJsonArray()`, `appendJsonString()` — private JSON serialization helpers
  - `canonicalSet()` with `compareUnsignedUtf8()` — byte-level UTF-8 comparison for canonical ordering
- Fix:
  - Move `canonicalJson()` to a `CertificateProfileJsonSerializer` in infrastructure
  - The domain record should expose a `canonicalJsonString()` method returning `String` (not `byte[]`)
  - `identity()` should accept a pre-computed digest rather than computing it internally

#### P1 — Crypto/hash in domain

**Problem: `CertificateProfileIdentity` computes SHA-256 and hex-format in the domain.**

- File: `trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/profile/CertificateProfileIdentity.java`
- Evidence:
  - `sha256Hex()` — `MessageDigest.getInstance("SHA-256")`
  - `HexFormat.of().formatHex(digest)`
- Fix: Move digest computation to `CertificateProfileDigestProvider` in infrastructure. The domain record holds the identity components and validates consistency via a port.

#### P2 — Empty skeleton classes

- `DeploymentPolicyContentAddressedBuilder.java` and `DeploymentPolicyYamlParser.java` are empty shells.
- Fix: Either implement or remove.

---

## 3. KMS Infrastructure — trust-engine-kms-infrastructure

### 3.1 Files and Problem Inventory

| File | Lines | Problems |
|---|---|---|
| `CustodyRecoveryIndex.java` | 1747 | P0: Chilometric; no sub-package decomposition; domain logic mixed with filesystem I/O |
| `RestrictedLocalSigningResultJournalAdapter.java` | 1661 | P0: Chilometric; same issues |
| `RestrictedLocalPolicyDenialAuditOutboxAdapter.java` | 1271 | P1: Chilometric; no decomposition |
| `RestrictedLocalSigningAuditOutboxAdapter.java` | 1204 | P1: Chilometric; no decomposition |
| `RestrictedSigningReservationSegments.java` | 911 | P1: Large; no decomposition |
| `RestrictedLocalKeyAuditOutboxAdapter.java` | 830 | P1: Large; no decomposition |
| `PlainFileKeyStoreAdapter.java` | 799 | P1: Large; 6 overloaded factory methods; crypto key generation in adapter |
| `RestrictedLocalMagnonceAuthorityAdapter.java` | 582 | P2: Large |
| `RestrictedSigningResultSegments.java` | 466 | P2: Large |

### 3.2 Detailed Problem Descriptions

#### P0 — Chilometric files (>1000 lines)

**Problem: 3 files exceed 1200 lines; 5 files exceed 700 lines.**

| File | Lines | Recommended max | Suggested decomposition |
|---|---|---|---|
| `CustodyRecoveryIndex.java` | 1747 | 200 | Split into: `RecoveryIndexWriter`, `RecoveryIndexReader`, `RecoveryIndexMetadata`, `RecoveryIndexSecretContext` |
| `RestrictedLocalSigningResultJournalAdapter.java` | 1661 | 200 | Split into: `JournalWriter`, `JournalReader`, `JournalReplay`, `JournalKeys` |
| `RestrictedLocalPolicyDenialAuditOutboxAdapter.java` | 1271 | 200 | Split into: `OutboxWriter`, `OutboxReader`, `OutboxReconciliation` |
| `RestrictedLocalSigningAuditOutboxAdapter.java` | 1204 | 200 | Same pattern |
| `RestrictedSigningReservationSegments.java` | 911 | 200 | Split into: `ReservationWriter`, `ReservationReader` |
| `RestrictedLocalKeyAuditOutboxAdapter.java` | 830 | 200 | Same outbox pattern |
| `PlainFileKeyStoreAdapter.java` | 799 | 200 | Split into: `KeyStoreWriter`, `KeyStoreReader`, `KeyStoreCrypto` |

#### P1 — No package-by-feature organization

All 51 infrastructure classes are in a single flat package:
```
infrastructure/kms/key/
```

No sub-packages for:
- `audit/` — audit outbox adapters
- `journal/` — signing result journal
- `custody/` — key custody and recovery
- `crypto/` — JCA adapters (signing, encryption)
- `nonce/` — nonce/magnonce adapters
- `filesystem/` — file channel, POSIX operations

**Fix:** Restructure into feature packages. Move classes to:
```
infrastructure/kms/audit/
infrastructure/kms/journal/
infrastructure/kms/custody/
infrastructure/kms/crypto/
infrastructure/kms/nonce/
infrastructure/kms/filesystem/
```

#### P1 — Domain logic in infrastructure

**Problem: `PlainFileKeyStoreAdapter` contains key generation logic (EC key pair, AES-256).**

- The adapter calls `KeyPairGenerator`, `KeyGenerator`, `SecureRandom` directly.
- This is key-material generation, not pure adapter logic.
- Fix: Delegate key generation to a `KeyMaterialGenerator` port implemented in a crypto sub-package.

**Problem: `CustodyRecoveryIndex` contains domain-like state machine logic.**

- The recovery index validates lifecycle transitions and metadata consistency — domain responsibilities.
- Fix: Keep persistence in infrastructure; move transition validation to domain.

#### P2 — Excessive factory method overloads

`PlainFileKeyStoreAdapter` has 6 overloads of `selectedForAcceptance()`:
- 3-param: `configuration, handleTokenGenerator, publicationDurability`
- 4-param: `configuration, handleTokenGenerator, publicationDurability, recoveryIndexDurability`
- 4-param: `configuration, handleTokenGenerator, publicationDurability, recoveryIndexDurability, secureRandom`
- 5-param: `configuration, handleTokenGenerator, pendingFileTokenGenerator, publicationDurability`
- 6-param: `configuration, handleTokenGenerator, pendingFileTokenGenerator, publicationDurability, filesystemCapabilityProbe`

**Fix:** Replace overloads with a builder pattern (`PlainFileKeyStoreAdapterBuilder`).

---

## 4. X.509 Infrastructure — trust-engine-x509-infrastructure

### 4.1 Files and Problem Inventory

| File | Lines | Problems |
|---|---|---|
| `SnakeYamlDeploymentPolicyAdmissionAdapter.java` | 414 | P2: Large but well-structured |
| `SnakeYamlCertificateProfileAdmissionAdapter.java` | 363 | P2: Large but well-structured |
| `InMemoryDeploymentPolicySnapshotRepository.java` | — | P2: No decomposition issue |
| `PolicyEvaluatorAdapter.java` | — | P2: No decomposition issue |

### 4.2 Analysis

The X.509 infrastructure is healthier than KMS infrastructure:
- Files are under 450 lines
- Package-by-feature: `deployment/policy/` and `profile/` sub-packages exist
- Classes follow adapter pattern

**Minor issues:**
- `SnakeYamlDeploymentPolicyAdmissionAdapter` (414 lines) could be split into `YamlParser` + `YamlValidator` + `YamlToDomainMapper`
- `SnakeYamlCertificateProfileAdmissionAdapter` (363 lines) same pattern

---

## 5. KMS Application — trust-engine-kms-application

### 5.1 Files and Problem Inventory

| File | Lines | Problems |
|---|---|---|
| `AuditedSignContentUseCase.java` | 445 | P1: Large use case — contains orchestration + some domain validation |
| `RecoverAuditedSigningUseCase.java` | 346 | P1: Large |
| `PolicyEnforcedAesOperationAdmissionUseCase.java` | 316 | P1: Large |
| `PolicyEnforcedAuditedSignContentUseCase.java` | 201 | P2: Moderate |
| `DestroyKeyUseCase.java` | 194 | P2: Moderate |

### 5.2 Detailed Problem Descriptions

#### P1 — Large use cases (>200 lines)

**Problem: Use cases contain both orchestration and domain validation logic.**

While the use cases generally follow proper orchestration patterns, several are large enough to indicate missing decomposition:

- `AuditedSignContentUseCase` (445 lines) — orchestrates authorization, journal reservation, provider invocation, audit commitment, and response release. The 20-step flow could be broken into smaller pipeline steps.
- `RecoverAuditedSigningUseCase` (346 lines) — similar complexity.

**Fix:** Extract reusable pipeline steps (e.g., `SigningAdmissionStep`, `SigningJournalStep`, `SigningAuditStep`) as package-private collaborators.

#### P1 — Naming inconsistency

The application layer mixes naming conventions:
- Use cases: `*UseCase` suffix (e.g., `GenerateKeyUseCase`)
- Ports: `*Port` suffix (e.g., `KeyCustodyPort`)
- DTOs: `*Command`, `*Result` suffixes (e.g., `GenerateKeyCommand`, `GenerateKeyResult`)
- Events: `*Event` suffix (e.g., `KeyAuditEvent`, `SigningAuditEvent`)

This is acceptable but some classes blur boundaries:
- `AuditedSigningRequestBindingFactory` — factory logic in application (could be domain)
- `CommittedAuditedSigningOperation` — application-level DTO with domain concepts mixed

#### P2 — Command/result naming

Some commands/results have inconsistent naming:
- `DestroyKeyCommand` vs `DestroyKeyResult` — good
- `GenerateKeyCommand` vs `GenerateKeyResult` — good
- But `EvaluateDeploymentPolicyCommand` / `EvaluateDeploymentPolicyResult` live in X.509 application

---

## 6. X.509 Application — trust-engine-x509-application

### 6.1 Files and Problem Inventory

| File | Lines | Problems |
|---|---|---|
| `AdmitCertificateProfileForIdentityFormationUseCase.java` | 37 | Clean |
| `ValidateApprovedCertificateProfileManifestEntryUseCase.java` | — | P2: Check for completeness |
| `RegisterCertificateProfileLifecycleChangeUseCase.java` | — | P2: Check for completeness |
| `VerifyApprovedCertificateProfileIntegrityUseCase.java` | — | P2: Check for completeness |
| `EvaluateDeploymentPolicyUseCase.java` | — | P2: Check for completeness |

### 6.2 Analysis

The X.509 application layer is healthier than KMS application:
- Smaller files
- Clear separation of command/result/port
- Proper delegation to infrastructure ports

**Minor issues:**
- `DeploymentPolicyAdmissionFailure.java` and `CertificateProfileAdmissionFailure.java` — failure types could be unified
- `ApprovedCertificateProfileManifestEntry.java` + `ApprovedCertificateProfileManifestEntryValidationResult.java` — naming could be simplified

---

## 7. API Adapter — trust-engine-api-adapter

### 7.1 Files and Problem Inventory

| File | Lines | Problems |
|---|---|---|
| `KmsKeyHandler.java` | 267 | P2: Error handling inconsistent |
| `CertificateProfileHandler.java` | 133 | P2: Error handling inconsistent |
| `DeploymentPolicyHandler.java` | 55 | Clean |
| `KmsLinks.java` | 106 | Clean |
| `X509Links.java` | — | Clean |
| `KmsRouter.java` | 34 | Clean |
| `X509Router.java` | 34 | Clean |
| `KeyResponse.java` | — | P2: Review for DTO cleanliness |
| `PolicyResponse.java` | — | P2: Review |
| `ProfileResponse.java` | — | P2: Review |

### 7.2 Detailed Problem Descriptions

#### P2 — Inconsistent error handling

**Problem: `KmsKeyHandler` uses mixed error-handling patterns.**

Some handlers use:
```java
return Mono.error(new ResponseStatusException(...))
```

Others use:
```java
throw new ResponseStatusException(...)
```

And `getKey()` throws inside `try` but `destroyKey()` returns `Mono.error(...)`.

**Fix:** Standardize to one pattern — either all `Mono.error()` or all throw. The `extract → delegate → response` pattern favors throwing from the extract block and wrapping in `Mono.error()` from the flatMap.

#### P2 — Handler logic boundaries

`KmsKeyHandler.destroyKey()` extracts `X-Caller-Identity` header and falls back to "anonymous" — this is acceptable adapter logic.

`KmsKeyHandler.listKeys()` calls `keyCustodyPort.recoverAllCommitted()` directly — this bypasses a use case. If no use case is needed, this is acceptable; if a use case should exist, add `ListKeysUseCase`.

---

## 8. Priority Execution Order

### Phase 1 — Domain Purity (P0) — Estimated effort: 3-4 days

| Task | Effort | Dependencies |
|---|---|---|
| Extract `MagnonceAuthority` byte logic to `MagnonceWireProtocol` in KMS infrastructure | 6 hours | None |
| Extract `MagraeadEnvelope` byte logic to `MagraeadEnvelopeWireProtocol` | 6 hours | None |
| Extract `SigningSuccessResult` DER validation to `DerSignatureValidator` | 4 hours | None |
| Extract `CertificateProfile.canonicalJson()` to `CertificateProfileJsonSerializer` | 4 hours | None |
| Remove redundant equals/hashCode from domain records | 1 hour | None |
| Convert `NonceHighWater.Reservation` and `MagnonceAuthorityStateBasename.Reservation` to records | 1 hour | None |

### Phase 2 — Infrastructure Decomposition (P1) — Estimated effort: 5-7 days

| Task | Effort | Dependencies |
|---|---|---|
| Decompose `CustodyRecoveryIndex.java` (1747 lines) into 4-5 files | 2 days | Phase 1 (domain extraction) |
| Decompose `RestrictedLocalSigningResultJournalAdapter.java` (1661 lines) | 2 days | Phase 1 |
| Decompose `RestrictedLocalPolicyDenialAuditOutboxAdapter.java` (1271 lines) | 1 day | None |
| Decompose `RestrictedLocalSigningAuditOutboxAdapter.java` (1204 lines) | 1 day | None |
| Decompose `RestrictedSigningReservationSegments.java` (911 lines) | 1 day | None |
| Decompose `RestrictedLocalKeyAuditOutboxAdapter.java` (830 lines) | 1 day | None |
| Decompose `PlainFileKeyStoreAdapter.java` (799 lines) | 1 day | None |
| Restructure KMS infrastructure into feature sub-packages | 4 hours | All decompositions above |

### Phase 3 — Domain Encoding Extraction (P1) — Estimated effort: 2 days

| Task | Effort | Dependencies |
|---|---|---|
| Extract `strictUtf8Length()` to `Utf8ByteLengthValidator` in infrastructure | 4 hours | None |
| Move `KeyHandle` UTF-8 validation to infrastructure | 2 hours | None |
| Move `AesKeyUseAuditEvent` UTF-8 validation | 2 hours | None |
| Move `SigningRequestBinding` byte-length check | 1 hour | None |
| Move `PolicyDenialEvent` UTF-8 validation | 1 hour | None |
| Move `CertificateProfileIdentity` SHA-256 to infrastructure | 3 hours | None |

### Phase 4 — Application Refinement (P1-P2) — Estimated effort: 3 days

| Task | Effort | Dependencies |
|---|---|---|
| Split `AuditedSignContentUseCase` (445 lines) into pipeline steps | 1 day | None |
| Split `RecoverAuditedSigningUseCase` (346 lines) | 1 day | None |
| Split `PolicyEnforcedAesOperationAdmissionUseCase` (316 lines) | 1 day | None |

### Phase 5 — API Standardization (P2) — Estimated effort: 1 day

| Task | Effort | Dependencies |
|---|---|---|
| Standardize error handling in `KmsKeyHandler` | 2 hours | None |
| Add `ListKeysUseCase` if needed | 1 hour | None |
| Review response DTO cleanliness | 2 hours | None |

### Phase 6 — Naming Cleanup (P2) — Estimated effort: 1 day

| Task | Effort | Dependencies |
|---|---|---|
| Rename `Magnonce*` → `Nonce*` throughout | 2 hours | Phase 1 |
| Rename `MagraeadEnvelope` → `AeadEnvelope` | 1 hour | Phase 1 |
| Remove empty skeleton classes | 30 min | None |
| Clean up unused imports | 1 hour | None |

---

## 9. Cross-Cutting Concerns

### 9.1 Package-by-Layer vs Package-by-Feature

Current state: **Package-by-layer** — all infrastructure classes in `infrastructure/kms/key/`.

Recommended: **Package-by-feature** within each layer:

```
infrastructure/kms/
├── audit/          (AuditOutboxDurability, RestrictedLocalKeyAuditOutboxAdapter, etc.)
├── journal/        (SigningResultJournalDurability, RestrictedLocalSigningResultJournalAdapter, etc.)
├── custody/        (PlainFileKeyStoreAdapter, CustodyRecoveryIndex, etc.)
├── crypto/         (JcaContentSigningAdapter, JcaPrehashedSigningAdapter, etc.)
├── nonce/          (MagnonceTransitionDurability, RestrictedLocalMagnonceAuthorityAdapter, etc.)
└── filesystem/     (LinuxNoFollowFileDescriptor, FileChannel*, etc.)
```

### 9.2 Missing Reactive Elements

The codebase uses **WebFlux** (`Mono<ServerResponse>`) in the API adapter layer, but:
- Infrastructure adapters are **blocking** (FileChannel, Files API)
- No reactive back-pressure or non-blocking I/O in persistence

This is acceptable for a file-system-bound KMS but should be noted for future evolution.

### 9.3 DDD Principles

| Principle | Status | Notes |
|---|---|---|
| Pure domain (no infrastructure concerns) | ❌ Violated | Byte-level logic, crypto, serialization in domain |
| Repository pattern | ✅ Good | `KeyCustodyPort`, `DeploymentPolicySnapshotRepository` |
| Anti-corruption layer | ✅ Good | KMS→X.509 ACL via application ports |
| Adapter pattern | ✅ Good | Infrastructure adapters implement application ports |
| Domain events | ⚠️ Partial | Audit events exist but some contain infrastructure logic |
| Value objects (immutable) | ✅ Good | Records used throughout |
| Aggregates | ❌ Missing | No explicit aggregate roots with consistency boundaries |

### 9.4 Effort Summary

| Phase | Priority | Effort | Files touched |
|---|---|---|---|
| 1 — Domain Purity | P0 | 3-4 days | 15-20 files |
| 2 — Infrastructure Decomposition | P1 | 5-7 days | 15-20 files (splitting into 30-40) |
| 3 — Encoding Extraction | P1 | 2 days | 8-10 files |
| 4 — Application Refinement | P1-P2 | 3 days | 5-6 files |
| 5 — API Standardization | P2 | 1 day | 3-5 files |
| 6 — Naming Cleanup | P2 | 1 day | 20-30 files |
| **Total** | | **15-20 days** | **~50-70 files** |

---

## Appendix A — File Size Heatmap

```
0-200 lines   ████████████████████████████████████████   ~55 files
200-500 lines  ████████████████                        ~10 files
500-1000 lines  ███████                                 ~5 files
1000+ lines     ███                                     ~3 files (worst offenders)
```

### Files requiring immediate decomposition (>1000 lines):

1. `CustodyRecoveryIndex.java` — 1747 lines
2. `RestrictedLocalSigningResultJournalAdapter.java` — 1661 lines
3. `RestrictedLocalPolicyDenialAuditOutboxAdapter.java` — 1271 lines
4. `RestrictedLocalSigningAuditOutboxAdapter.java` — 1204 lines

### Files requiring review (700-1000 lines):

5. `RestrictedSigningReservationSegments.java` — 911 lines
6. `RestrictedLocalKeyAuditOutboxAdapter.java` — 830 lines
7. `PlainFileKeyStoreAdapter.java` — 799 lines

---

## Appendix B — Abbreviation Map

| Abbreviation | Expansion | Occurrences |
|---|---|---|
| `Magnonce` | MAGrathea + nonce | 8 classes (domain) + 8 classes (infra) + 3 classes (application) |
| `Magraead` | MAGrathea + [r]ead envelope | 2 classes (domain) + 2 exception classes |

Recommendation: Replace with `NonceAuthority`, `NonceState`, `NonceDirectory`, `AeadEnvelope` etc.

---

## Appendix C — Key Architectural Diagrams (ASCII)

```
┌──────────────────────────────────────────────┐
│              DOMAIN (pure DDD)                │
│  Record value objects  │  Domain services    │
│  No byte-level logic   │  No crypto          │
│  No serialization      │  No wire protocols  │
└──────────────────────────────────────────────┘
         ▲                            ▲
         │ Ports                      │ Ports
         ▼                            ▼
┌──────────────────────────────────────────────┐
│           APPLICATION (orchestration)         │
│  Use cases  │  Commands  │  Results          │
│  No domain logic      │  Delegates to infra │
└──────────────────────────────────────────────┘
         ▲                            ▲
         │ Ports                      │ Ports
         ▼                            ▼
┌──────────────────────────────────────────────┐
│         INFRASTRUCTURE (adapters)             │
│  Wire protocols  │  Crypto  │  Persistence   │
│  No domain logic │  Implements ports         │
└──────────────────────────────────────────────┘
         ▲
         │ extract→delegate→response
         ▼
┌──────────────────────────────────────────────┐
│            API ADAPTER (handlers)             │
│  WebFlux  │  HATEOAS  │  Error handling      │
│  No domain/infra logic  │  Thin glue          │
└──────────────────────────────────────────────┘
```

**Current violations (red arrows):**

```
DOMAIN ──(byte[] encode/parse)──→ ❌ (should be infrastructure)
DOMAIN ──(SHA-256, HexFormat)──→ ❌ (should be infrastructure)
DOMAIN ──(DER signature parsing)──→ ❌ (should be infrastructure)
INFRASTRUCTURE ──(key generation)──→ ❌ (should delegate to crypto port)
```
