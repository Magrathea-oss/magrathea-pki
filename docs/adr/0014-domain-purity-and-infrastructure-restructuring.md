# ADR 0014 — Enforce domain purity and restructure infrastructure

## Status

Accepted as an architectural refactoring plan.

Implementation status: in progress. Several bounded domain-purity and infrastructure-boundary slices are implemented and validated; the broader Phases 1–5 remain incomplete. The M2 receipts document completed slices and typed stops. The X.509 profile identity SHA-256 computation and protocol projection have also moved out of the domain, with existing golden identity evidence retained; see `BL-PKI-M2-X509-CERTIFICATE-PROFILE-IDENTITY-DIGEST-BOUNDARY-20261020-001`. The X.509 `SubjectTemplate` 1–1024 UTF-8-byte admission bound is now checked by `SnakeYamlCertificateProfileAdmissionAdapter` after NFC normalization; the domain no longer encodes that string. See `BL-PKI-M2-X509-SUBJECT-TEMPLATE-UTF8-BOUNDARY-20261021-001`. For KMS, `PolicyDenialEvent` and `AesKeyUseAuditEvent` no longer compute strict UTF-8 length: their existing 512-byte serialization bounds are enforced by `PolicyDenialRecordSerializer` and `KeyAuditRecordSerializer`, respectively. See `BL-PKI-M2-KMS-POLICY-DENIAL-UTF8-BOUNDARY-20261021-001` and `BL-PKI-M2-KMS-AES-KEY-USE-UTF8-BOUNDARY-20261021-001`. `AuditEventIdentityConflictException` no longer computes destruction-identity UTF-8 length in application; `KeyAuditRecordSerializer` uses one strict UTF-8 encoder for all audit text fields, enforcing the approved per-field wire bounds and rejecting malformed UTF-16 (receipts `BL-PKI-M2-KMS-AUDIT-OPERATION-IDENTITY-STRICT-UTF8-20261021-001`, `BL-PKI-M2-KMS-DESTRUCTION-CALLER-STRICT-UTF8-20261021-001`, and `BL-PKI-M2-KMS-AUDIT-SERIALIZER-STRICT-UTF8-20261021-001`). The separate `SigningAuditRecordSerializer` now strictly UTF-8/ASCII encodes signing-audit text and fixed tokens at its infrastructure persistence edge (receipt `BL-PKI-M2-KMS-SIGNING-AUDIT-STRICT-TEXT-UTF8-20261021-001`); its manual binary format remains TODO-marked D-008 debt. The `KeyHandle` 1–255-byte UTF-8 wire bound now belongs to infrastructure admission; the domain value retains nonempty and well-formed-Unicode identity invariants, following an audit of every production construction path (receipt `BL-PKI-M2-KMS-KEY-HANDLE-DOMAIN-WIRE-BOUNDARY-20261021-001`). `SigningRequestBinding` no longer computes caller UTF-8 byte length in domain; infrastructure fingerprint encoding and journal parsers enforce the 512-byte bound (receipt `BL-PKI-M2-KMS-SIGNING-BINDING-DOMAIN-WIRE-BOUNDARY-20261021-001`). The persisted signing-terminal parser now strict-decodes both caller identity and KeyHandle fields in infrastructure rather than using replacement decoding; see `BL-PKI-M2-KMS-TERMINAL-PAYLOAD-STRICT-UTF8-20261021-001` and `BL-PKI-M2-KMS-SIGNING-CALLER-IDENTITY-STRICT-UTF8-20261021-001`. `TerminalPayloadEncoder` now delegates its caller/KeyHandle UTF-8 fields to strict bounded `WireHelper` methods (receipt `BL-PKI-M2-KMS-TERMINAL-PAYLOAD-STRICT-UTF8-ENCODER-20261021-001`), and event-sourcing `FrameBinding` uses the same helper for canonical HMAC fields (receipt `BL-PKI-M2-KMS-FRAME-BINDING-BOUNDED-UTF8-20261021-001`). The application signing-binding factory now validates the existing identity invariant and delegates canonical field encoding/HMAC-SHA-256 through `SigningRequestFingerprintPort` to infrastructure `JcaSigningRequestFingerprintAdapter` (receipt `BL-PKI-M2-KMS-SIGNING-REQUEST-FINGERPRINT-INFRASTRUCTURE-BOUNDARY-20261021-001`). `SigningRequestBinding` now retains only semantic identity and well-formed-Unicode checks; strict byte bounds are enforced by its infrastructure fingerprint and journal paths (receipt `BL-PKI-M2-KMS-SIGNING-BINDING-DOMAIN-WIRE-BOUNDARY-20261021-001`). The restricted-local journal now strictly encodes caller/KeyHandle fields, canonical request-binding HMAC text, and other wire tokens, and rejects malformed UTF-8/ASCII during terminal parsing (receipts `BL-PKI-M2-KMS-RESTRICTED-LOCAL-TERMINAL-STRICT-UTF8-20261021-001` and `BL-PKI-M2-KMS-RESTRICTED-LOCAL-TERMINAL-STRICT-UTF8-ENCODER-20261021-001`). The restricted signing-reservation metadata boundary also rejects malformed text on read/write (receipt `BL-PKI-M2-KMS-RESERVATION-METADATA-STRICT-TEXT-20261021-001`), and the shared application journal-key bundle no longer performs wire-byte encoding (receipt `BL-PKI-M2-KMS-SIGNING-RESULT-JOURNAL-KEY-ID-STRICT-UTF8-20261021-001`). These slices do not remove the remaining domain validation. The production KeyHandle serializer/parser construction paths have now been audited and the domain wire-length guard removed (receipt `BL-PKI-M2-KMS-KEY-HANDLE-DOMAIN-WIRE-BOUNDARY-20261021-001`). The restricted signing-reservation metadata reader and writer now strictly decode bounded UTF-8 key identifiers, reject malformed UTF-16 during encoding, and use strict US-ASCII for operation tokens and commitments (receipt `BL-PKI-M2-KMS-RESERVATION-METADATA-STRICT-TEXT-20261021-001`). The application `SigningResultJournalKeys` contract no longer calculates the identifier's UTF-8 byte length; both restricted-local and event-sourced journal infrastructure enforce the 128-byte strict UTF-8 bound (receipt `BL-PKI-M2-KMS-SIGNING-RESULT-JOURNAL-KEY-ID-STRICT-UTF8-20261021-001`). Neither `SigningRequestBinding` nor `KeyHandle` computes UTF-8 byte length in domain; their bounds remain at infrastructure edges (receipts `BL-PKI-M2-KMS-SIGNING-BINDING-DOMAIN-WIRE-BOUNDARY-20261021-001` and `BL-PKI-M2-KMS-KEY-HANDLE-DOMAIN-WIRE-BOUNDARY-20261021-001`). Manual journal framing remains D-008 debt. In particular, `NonceAuthorityState` now contains semantic state behavior only; former domain basename serializers were removed, while the active infrastructure codec remains manual and non-compliant. The immutable Nonce Authority v1 `NonceCodec` now strictly encodes bounded UTF-8 KeyHandle text and its US-ASCII format constants (receipt `BL-PKI-M2-KMS-NONCE-AUTHORITY-STRICT-UTF8-20261021-001`). `NonceAuthoritySerializer` uses shared strict text encoding for directory-name KeyHandles and ASCII domains (receipt `BL-PKI-M2-KMS-NONCE-TEXT-ENCODERS-STRICT-UTF8-20261021-001`). The `KeyHandle` and `SigningRequestBinding` byte bounds are enforced at infrastructure admission/serialization edges; both domain values retain semantic Unicode-validity checks (receipts `BL-PKI-M2-KMS-KEY-HANDLE-DOMAIN-WIRE-BOUNDARY-20261021-001` and `BL-PKI-M2-KMS-SIGNING-BINDING-DOMAIN-WIRE-BOUNDARY-20261021-001`). The manual wire/path formats remain D-008 debt. The former KMS-domain MAGRAEAD `AuditEnvelope` document and codec were also removed from the domain: an application codec port now delegates to infrastructure `AuditEnvelopeCodecAdapter`, whose manual project-specific encoder remains TODO-marked and non-compliant. Its KeyHandle envelope/AAD fields now use strict UTF-8 encoding and preserve valid multi-byte bytes (receipt `BL-PKI-M2-KMS-MAGRAEAD-KEYHANDLE-STRICT-UTF8-20261021-001`). See also `BL-PKI-M2-KMS-MAGRAEAD-ENVELOPE-BOUNDARY-20261020-001`. `RecoveryIndexSerializer` now rejects malformed UTF-16 before writing persisted recovery-index string fields and strictly encodes ASCII fields (receipt `BL-PKI-M2-KMS-RECOVERY-INDEX-STRICT-TEXT-UTF8-20261021-001`); its manual binary format remains TODO-marked D-008 debt. `KmsKeyHandler` list and metadata reads now delegate to `KeyClientAccessUseCase` rather than calling custody directly; RED/GREEN evidence is recorded in `BL-PKI-M2-KMS-KEY-HANDLER-USECASE-DELEGATION-20261021-001`. Runtime API wiring remains deferred. The unreferenced X.509 deployment-policy diff summary helper was removed after a repository-wide no-caller/no-feature audit, and its domain StringBuilder whitelist was deleted (receipt `BL-PKI-M2-X509-DEPLOYMENT-POLICY-DIFF-DEAD-CODE-20261021-001`). No requirement status is promoted by these changes.

The 2026-10-24 KMS signing-boundary slices remove raw byte arrays from domain production source: `SigningRequestFingerprint` now stores four `long` words with an infrastructure-owned fixed-width codec, and `SigningSuccessResult` is application-owned behind a domain semantic marker. Architecture tests forbid byte-array fields, methods, or constructors throughout KMS domain. The exact evidence is recorded in `BL-PKI-M2-KMS-SIGNING-FINGERPRINT-256-BIT-DOMAIN-REPRESENTATION-20261024-001` and `BL-PKI-M2-KMS-SIGNING-SUCCESS-RESULT-APPLICATION-OWNERSHIP-20261024-001`. Other DDD purity, serialization, and X.509 issuance debt remains.

For the nonce-authority naming portion only, baseline `BL-MAGNONCE-RENAME-20260809-002` preserves this ADR's Accepted lifecycle and makes **Nonce Authority v1** the canonical active term. It is a naming-only pre-release namespace revision, not v2, a compatibility layer, a migration, a new backend, a new aggregate, a new repository, a new allocator, or a new persistence design. The later domain-codec cleanup is recorded in `BL-PKI-M2-KMS-NONCE-STATE-DOMAIN-CLEANUP-20261020-001`.

## Context

The Magrathea PKI Trust Engine codebase has grown organically through multiple implementation cycles. A structural analysis conducted on 2026-07-15 ([`docs/refactoring-analysis.md`](../refactoring-analysis.md)) identified systematic violations of DDD purity and architectural layering across four layers. Names beginning with `Magnonce` below are retained only where necessary as historical source identifiers from that analysis or as the source side of an explicit rename mapping; they are not active architecture vocabulary.

### Domain-layer violations (P0 — critical)

The domain modules (`trust-engine-kms-domain` and `trust-engine-x509-domain`) contain infrastructure concerns that violate the DDD pure-domain rule:

**Byte-level binary protocols in KMS domain:**
- `MagnonceAuthority` implements a full binary wire protocol — `encode()`, `parse(byte[])`, `checksum()`, `hasMagic()`, `hasValidStructure()`, `readUnsignedShort()`, `hasValidChecksum()`, `decodeCanonicalKeyHandle()` — all private static byte-level methods using `ByteBuffer`, `MessageDigest`, and `StandardCharsets`.
- `MagraeadEnvelope` implements binary envelope serialization — `encode()`, `parse(byte[])`, `canonicalAad()`, `hasMagic()`, `strictKeyHandle()`, `unsignedByte()`, `unsignedShort()`, `unsignedInt()` — plus hand-written `equals()`/`hashCode()` that are redundant on a record.
- The former domain `SigningSuccessResult` retained exact signature bytes. Receipt `BL-PKI-M2-KMS-SIGNING-SUCCESS-RESULT-APPLICATION-OWNERSHIP-20261024-001` moves that payload and its admission error to KMS application; the domain keeps only a semantic `SigningSuccessPayload` marker. The application result wrapper preserves defensive copies but does not parse or validate DER, so no DER-validation capability is claimed.

**JSON serialization in X.509 domain:**
- `CertificateProfile.canonicalJson()` builds JSON by hand — `appendJsonArray()`, `appendJsonString()`, `canonicalSet()`, `compareUnsignedUtf8()` — byte-level UTF-8 comparison for canonical ordering.
- `CertificateProfileIdentity` computes SHA-256 digest and hex-formats it via `MessageDigest.getInstance("SHA-256")` and `HexFormat.of().formatHex(digest)`.

**Encoding logic in domain constructors (P1 — high):**
- Neither `KeyHandle` nor `SigningRequestBinding` computes UTF-8 byte length in domain; their bounded strict text paths are infrastructure-owned (receipts `BL-PKI-M2-KMS-KEY-HANDLE-DOMAIN-WIRE-BOUNDARY-20261021-001` and `BL-PKI-M2-KMS-SIGNING-BINDING-DOMAIN-WIRE-BOUNDARY-20261021-001`). The `PolicyDenialEvent` and `AesKeyUseAuditEvent` checks have moved to infrastructure serialization; see `BL-PKI-M2-KMS-POLICY-DENIAL-UTF8-BOUNDARY-20261021-001` and `BL-PKI-M2-KMS-AES-KEY-USE-UTF8-BOUNDARY-20261021-001`.
- `SubjectTemplate.getBytes().length` check in X.509 domain (moved to the YAML infrastructure admission adapter; see `BL-PKI-M2-X509-SUBJECT-TEMPLATE-UTF8-BOUNDARY-20261021-001`).

**Redundant equals/hashCode on records (P2 — medium):**
- `MagraeadEnvelope` and `NonceFixedField` hand-write equals/hashCode that records auto-generate. The application `SigningSuccessResult` intentionally retains byte-content equality/hash behavior because a record's generated array equality would compare references.
- `NonceHighWater.Reservation` and `MagnonceAuthorityStateBasename.Reservation` are hand-rolled inner classes instead of records.

**Cryptic abbreviation naming (P2 — medium):**
- `MagnonceAuthority`, `MagnonceAuthorityStateBasename`, `MagnonceDirectoryBasename` — `Magnonce` prefix (MAGrathea + nonce) obscures domain meaning.
- `MagraeadEnvelope` — `Magraead` prefix (MAGrathea + [r]ead) similarly obscure.
- Recommendation: `NonceAuthority`, semantic `NonceAuthorityState`, infrastructure-owned namespace serialization, `AeadEnvelope`.

### Infrastructure-layer violations (P1 — high)

The KMS infrastructure module (`trust-engine-kms-infrastructure`) has three structural problems:

**Chilometric files:** Four files exceed 1200 lines and three more exceed 700 lines:
- `CustodyRecoveryIndex.java` — 1747 lines
- `RestrictedLocalSigningResultJournalAdapter.java` — 1661 lines
- `RestrictedLocalPolicyDenialAuditOutboxAdapter.java` — 1271 lines
- `RestrictedLocalSigningAuditOutboxAdapter.java` — 1204 lines
- `RestrictedSigningReservationSegments.java` — 911 lines
- `RestrictedLocalKeyAuditOutboxAdapter.java` — 830 lines
- `PlainFileKeyStoreAdapter.java` — 799 lines

**Flat package structure:** All 51 KMS infrastructure classes reside in a single flat package `infrastructure/kms/key/` with no sub-packages for audit, journal, custody, crypto, nonce, or filesystem concerns.

**Domain logic in infrastructure:**
- `PlainFileKeyStoreAdapter` contains key generation logic (`KeyPairGenerator`, `KeyGenerator`, `SecureRandom`) — should delegate to a `KeyMaterialGenerator` port.
- `CustodyRecoveryIndex` contains domain-like lifecycle transition validation — should move to domain.

### Application-layer violations (P1 — medium)

Several KMS application use cases exceed 200 lines:
- `AuditedSignContentUseCase` — 445 lines
- `RecoverAuditedSigningUseCase` — 346 lines
- `PolicyEnforcedAesOperationAdmissionUseCase` — 316 lines

These mix orchestration and domain validation logic without decomposing into reusable pipeline steps. Naming is also inconsistent between KMS and X.509 application modules.

### API-adapter violations (P2 — low)

`KmsKeyHandler` mixes error-handling patterns (some `Mono.error()`, some `throw`) and directly calls infrastructure ports (`keyCustodyPort.recoverAllCommitted()`) bypassing the use-case layer.

## Decision

Adopt a phased refactoring plan to systematically restore architectural integrity. Each phase has a designated owner, explicit success criteria, and dependency ordering. No phase proceeds until its predecessor phases are validated.

### Phase 1 — Domain purity enforcement (owner: spec-driven)

Extract all infrastructure concerns from domain modules into dedicated infrastructure components. The domain modules must contain only pure domain value objects, invariants, domain services, and aggregate roots — no byte-level logic, no crypto/hash, no serialization, no wire-format parsing.

| Task | Extracted infrastructure component |
|---|---|
| Extract historical `MagnonceAuthority` byte logic | `NonceAuthorityWireProtocol` in `trust-engine-kms-infrastructure` |
| Extract former MAGRAEAD envelope byte logic from domain | Completed in M2 through application `AesGcmEnvelopeCodecPort` and infrastructure `AuditEnvelopeCodecAdapter`; the adapter's manual codec remains non-compliant and TODO-marked (see `BL-PKI-M2-KMS-MAGRAEAD-ENVELOPE-BOUNDARY-20261020-001`) |
| Move exact signing-success bytes out of the domain | Completed in M2: application `SigningSuccessResult` implements the domain's `SigningSuccessPayload` marker; strict DER provider-result validation remains unimplemented and is not claimed. See `BL-PKI-M2-KMS-SIGNING-SUCCESS-RESULT-APPLICATION-OWNERSHIP-20261024-001`. |
| Extract `CertificateProfile.canonicalJson()` | `CertificateProfileJsonSerializer` in `trust-engine-x509-infrastructure` |
| Remove redundant equals/hashCode from records | Delete explicit methods (auto-generated by record) |
| Convert hand-rolled inner classes to records | `NonceHighWater.Reservation`, `NonceAuthorityState.Reservation` (both are records) |
| Extract UTF-8 encoding validators | `Utf8ByteLengthValidator` in `trust-engine-kms-infrastructure`; X.509 `subjectTemplate` bound in `SnakeYamlCertificateProfileAdmissionAdapter` |

**Domain purity rules (normative):**
- Domain records must not import `java.nio.ByteBuffer`, `java.security.MessageDigest`, `javax.xml.bind.*`, or any JSON/YAML parser.
- Domain records must not define `equals()`/`hashCode()` unless the auto-generated record version is incorrect (proven by test).
- Domain records must not compute cryptographic digests, hex-format, or encode/decode wire formats.
- Domain constructors must not compute UTF-8 byte lengths; accept pre-validated lengths or defer to infrastructure.
- Domain classes must use domain-meaningful names without the historical Magrathea-prefix abbreviations (`Magnonce*`, `Magraead*`).

**Success criteria:** All domain JavaSpec suites pass. Zero imports of `java.nio.ByteBuffer`, `java.security.MessageDigest`, JSON, or YAML in domain source. Zero explicit equals/hashCode on records (proven by diff). Zero byte-level encoding or parsing in domain.

### Phase 2 — Infrastructure restructuring (owner: story-driven)

Decompose chilometric infrastructure files into cohesive, feature-packaged components.

**File decomposition targets (max 200 lines per file):**

| Current file | Proposed decomposition |
|---|---|
| `CustodyRecoveryIndex.java` (1747) | `RecoveryIndexWriter`, `RecoveryIndexReader`, `RecoveryIndexMetadata`, `RecoveryIndexSecretContext` |
| `RestrictedLocalSigningResultJournalAdapter.java` (1661) | `JournalWriter`, `JournalReader`, `JournalReplay`, `JournalKeys` |
| `RestrictedLocalPolicyDenialAuditOutboxAdapter.java` (1271) | `OutboxWriter`, `OutboxReader`, `OutboxReconciliation` |
| `RestrictedLocalSigningAuditOutboxAdapter.java` (1204) | Same pattern |
| `RestrictedSigningReservationSegments.java` (911) | `ReservationWriter`, `ReservationReader` |
| `RestrictedLocalKeyAuditOutboxAdapter.java` (830) | Same outbox pattern |
| `PlainFileKeyStoreAdapter.java` (799) | `KeyStoreWriter`, `KeyStoreReader`, `KeyStoreCrypto` |

**Package-by-feature structure for KMS infrastructure:**

```
infrastructure/kms/
├── audit/          (AuditOutboxDurability, RestrictedLocalKeyAuditOutboxAdapter, etc.)
├── journal/        (SigningResultJournalDurability, RestrictedLocalSigningResultJournalAdapter, etc.)
├── custody/        (PlainFileKeyStoreAdapter, CustodyRecoveryIndex, etc.)
├── crypto/         (JcaContentSigningAdapter, JcaPrehashedSigningAdapter, KeyMaterialGenerator, etc.)
├── nonce/          (NonceAuthorityTransitionDurability, RestrictedLocalNonceAuthorityAdapter, etc.)
└── filesystem/     (LinuxNoFollowFileDescriptor, FileChannel*, etc.)
```

**Infrastructure purity rules (normative):**
- Infrastructure adapters must not contain key-material generation logic. Delegate to `KeyMaterialGenerator` port.
- Infrastructure adapters must not contain domain lifecycle validation. Keep persistence only; move transition rules to domain.
- Each infrastructure class must have a single responsibility and a maximum of 200 source lines (excluding Javadoc and blank lines).
- Factory method overloads exceeding three variants must use a builder pattern.

**Success criteria:** All existing tests pass after decomposition. No file exceeds 200 lines. Package-by-feature structure is in place. Key generation is delegated to `KeyMaterialGenerator`. No domain lifecycle logic in infrastructure.

### Phase 3 — Application refinement (owner: story-driven)

Decompose large KMS use cases into reusable pipeline steps and standardize naming conventions.

| Task | Effort estimate |
|---|---|
| Split `AuditedSignContentUseCase` (445 lines) into pipeline steps | 1 day |
| Split `RecoverAuditedSigningUseCase` (346 lines) into pipeline steps | 1 day |
| Split `PolicyEnforcedAesOperationAdmissionUseCase` (316 lines) into pipeline steps | 1 day |
| Standardize command/result naming across KMS and X.509 application | 1 day |

**Success criteria:** No use case exceeds 200 lines. All application tests pass. Command/result naming is consistent across both bounded contexts.

### Phase 4 — API standardization (owner: story-driven)

Standardize error handling in `KmsKeyHandler` and review DTO cleanliness.

| Task | Effort estimate |
|---|---|
| Standardize error-handling pattern (all `Mono.error()` or all throw) | 2 hours |
| Delegate KmsKeyHandler list and metadata reads to `KeyClientAccessUseCase` instead of calling custody directly | Implemented in M2; see `BL-PKI-M2-KMS-KEY-HANDLER-USECASE-DELEGATION-20261021-001` |
| Review response DTO cleanliness | 2 hours |

**Success criteria:** Consistent error-handling pattern across all handlers. No direct infrastructure port calls from handlers without a use case. Response DTOs are clean.

### Phase 5 — Naming cleanup (owner: story-driven or spec-driven as appropriate)

Replace Magrathea abbreviation prefixes with domain-meaningful names and remove empty skeleton classes. In the mapping below, each `Magnonce*` token is a historical source identifier; **Nonce Authority v1** is the canonical active term.

The Nonce Authority v1 slice is naming-only. ADR 0013 remains normative for the exact 8-byte ASCII magic `NONCAUTH`; checksum domains `NONCE-AUTHORITY-V1`, `NONCE-AUTHORITY-DIR-V1`, and `NONCE-AUTHORITY-STATE-NAME-V1`; directory `nonce-authority-<D>.v1`; and state basename `nonce-authority-v1-(OPEN|CLOSED)-...authority` with its existing exact counter/UUID/checksum grammar. The slice preserves all field widths, `authorityLength`, `60..314`-byte bounds, state transitions, same-source rename/crash/concurrency/fsync behavior, lifecycle and exhaustion semantics, current-state repository classification, failure codes, exact legacy `nonce-<64hex>.v1` regular-file rejection, and nonclaims. It must not be treated as v2, compatibility, migration, a new backend, aggregate, repository, allocator, or persistence design.

| Task | Status / effort estimate |
|---|---|
| Rename historical `MagnonceAuthority` → `NonceAuthority` | 2 hours |
| Replace the former state-basename domain type with semantic `NonceAuthorityState`; keep filename encoding in infrastructure | Completed in M2; see `BL-PKI-M2-KMS-NONCE-STATE-DOMAIN-CLEANUP-20261020-001` |
| Remove the unused former `NonceDirectoryBasename` domain type after namespace-codec ownership moved to infrastructure | Completed in M2; see `BL-PKI-M2-KMS-NONCE-DIRECTORY-DOMAIN-CLEANUP-20261020-001` |
| Remove historical `MagraeadEnvelope` domain name and codec | Completed in M2; application protocol data and codec boundary are recorded in `BL-PKI-M2-KMS-MAGRAEAD-ENVELOPE-BOUNDARY-20261020-001` |
| Remove empty skeleton classes (`DeploymentPolicyContentAddressedBuilder`, `DeploymentPolicyYamlParser`) | 30 min |
| Clean up unused imports | 1 hour |

**Success criteria:** No historical `Magnonce*` or `Magraead*` class names remain in active code. Empty skeleton classes are removed or implemented. Unused imports are eliminated.

### Dependency ordering

```
Phase 1 (domain purity) ──┐
                           ├── Phase 2 (infrastructure) ── Phase 3 (application) ── Phase 4 (API) ── Phase 5 (naming)
                           │
Phase 1 (naming sub-tasks) ┘
```

Phase 1 is the critical-path prerequisite for Phase 2 because domain extraction changes the boundaries that infrastructure adapters depend on. Phases 3, 4, and 5 are independent of each other but depend on Phase 2 for a stable infrastructure baseline.

### Refactoring workflow rules

Each phase must follow the BDD-first workflow:
1. Define the refactoring scope as Gherkin scenarios where behavior is preserved.
2. Run the existing test suite to establish a green baseline.
3. Make structural changes without changing observable behavior.
4. Run the full test suite to confirm green.
5. Run a regression analysis to confirm no behavior changed.
6. Hand off structured evidence to `dataset-writer` for each completed phase.

A phase is complete only when all success criteria are met and the regression baseline is confirmed green.

## Consequences

**Positive:**
- Domain modules become pure DDD value objects and domain services, making them independently testable, reviewable, and replaceable.
- Infrastructure modules become cohesive, single-responsibility components with explicit feature packaging.
- The architectural layering (domain → application → infrastructure → API) is enforced by module boundaries and import rules.
- Large files are decomposed, making the codebase more navigable and reducing cognitive load.
- Magrathea abbreviation prefixes are replaced with domain-meaningful names, improving readability.
- The refactoring workflow ensures no behavioral regression through BDD-first verification.

**Negative:**
- The refactoring requires 15–20 person-days of effort across 50–70 files.
- Phase 1 domain extraction may temporarily break infrastructure adapter imports; these are resolved in Phase 2.
- Renaming in Phase 5 causes widespread file changes that may conflict with concurrent work; coordinate carefully.
- Some domain records that currently expose `byte[] encode()` methods will lose those methods until infrastructure adapters are created — a transitional state that requires careful sequencing.
- The flat package structure in KMS infrastructure is deeply established; package-by-feature restructuring may require build system adjustments (module-info, package visibility).

**Risks:**
- Domain extraction may reveal that some byte-level logic is actually domain-relevant (e.g., canonical ordering is a domain identity concern). Each extraction must be reviewed case by case.
- Chilometric file decomposition may introduce subtle concurrency or ordering bugs if the original file had implicit coupling between extracted methods.
- The naming cleanup (Phase 5) touches the most files and has the lowest risk, but must be coordinated with other refactoring to avoid merge conflicts.
- The total 15–20 day estimate does not include testing infrastructure changes or CI pipeline adjustments.

## Alternatives Considered

**Full rewrite** — Rejected because the existing codebase has extensive test coverage (JavaSpec and Cucumber suites). A rewrite would discard tested behavior and introduce unknown regressions.

**Big-bang refactoring** — Rejected because the scope (50–70 files, 6 phases) makes a single large change risky for regression detection. Phased, BDD-first refactoring with green-baseline verification reduces risk.

**Leaving violations unaddressed** — Rejected because domain purity violations make the codebase harder to reason about, reduce test effectiveness, and create a maintenance surface where infrastructure changes can inadvertently break domain invariants.

**Domain extraction only, no infrastructure decomposition** — Rejected because chilometric infrastructure files are a practical obstacle to maintenance and review. Without decomposition, the codebase remains hard to navigate even with a pure domain.

## Open Follow-up Decisions

- Decide the exact `KeyMaterialGenerator` port interface and whether key generation should be a separate module or a sub-package of KMS infrastructure.
- Decide whether `CertificateProfile` should expose `canonicalJsonString()` returning `String` or a structured representation that the serializer maps to JSON.
- Decide the builder API for `PlainFileKeyStoreAdapter` — whether to introduce a `PlainFileKeyStoreAdapterBuilder` or a more general `KeyStoreAdapterBuilder` for future key store variants.
- Decide whether the `NonceAuthorityWireProtocol` and `MagraeadEnvelopeWireProtocol` classes should be merged into a single wire-protocol package or remain separate by envelope type.
- **Resolved by** [BL-PKI-M2-X509-DEPLOYMENT-POLICY-SKELETON-CLEANUP-20261020-001](../baselines/BL-PKI-M2-X509-DEPLOYMENT-POLICY-SKELETON-CLEANUP-20261020-001.md): removed both empty, unused domain skeletons. YAML admission remains in the application port/infrastructure adapter; content-addressed identity construction stays deferred while `REQ-X509-DEPLOYMENT-POLICY-013` is `@placeholder`.

## References

- [`docs/refactoring-analysis.md`](../refactoring-analysis.md) — Full structural analysis with file-by-file inventory, effort estimates, and heatmap.
- [ADR 0001](0001-use-content-addressed-yaml-for-certificate-profiles.md) — CertificateProfile v1 identity contract (domain purity boundary).
- [ADR 0004](0004-use-governed-content-addressed-yaml-deployment-policy-snapshots.md) — Deployment policy snapshots (infrastructure adapter pattern).
- [`AGENTS.md`](../../AGENTS.md) — BDD-first Java development workflow, multi-runner rule, thin adapter rule, ownership by layer.
