# ADR 0014 — Enforce domain purity and restructure infrastructure

## Status

Accepted as an architectural refactoring plan.

Implementation status: planned. Phase 1 (domain purity) actionable by `spec-driven`; Phase 2 (infrastructure restructuring) actionable by `story-driven`; Phases 3–5 (application refinement, API standardization, naming cleanup) follow sequentially. No implementation work has begun.

For the nonce-authority naming portion only, baseline `BL-MAGNONCE-RENAME-20260809-002` preserves this ADR's Accepted lifecycle and makes **Nonce Authority v1** the canonical active term. It is a naming-only pre-release namespace revision, not v2, a compatibility layer, a migration, a new backend, a new aggregate, a new repository, a new allocator, or a new persistence design.

## Context

The Magrathea PKI Trust Engine codebase has grown organically through multiple implementation cycles. A structural analysis conducted on 2026-07-15 ([`docs/refactoring-analysis.md`](../refactoring-analysis.md)) identified systematic violations of DDD purity and architectural layering across four layers. Names beginning with `Magnonce` below are retained only where necessary as historical source identifiers from that analysis or as the source side of an explicit rename mapping; they are not active architecture vocabulary.

### Domain-layer violations (P0 — critical)

The domain modules (`trust-engine-kms-domain` and `trust-engine-x509-domain`) contain infrastructure concerns that violate the DDD pure-domain rule:

**Byte-level binary protocols in KMS domain:**
- `MagnonceAuthority` implements a full binary wire protocol — `encode()`, `parse(byte[])`, `checksum()`, `hasMagic()`, `hasValidStructure()`, `readUnsignedShort()`, `hasValidChecksum()`, `decodeCanonicalKeyHandle()` — all private static byte-level methods using `ByteBuffer`, `MessageDigest`, and `StandardCharsets`.
- `MagraeadEnvelope` implements binary envelope serialization — `encode()`, `parse(byte[])`, `canonicalAad()`, `hasMagic()`, `strictKeyHandle()`, `unsignedByte()`, `unsignedShort()`, `unsignedInt()` — plus hand-written `equals()`/`hashCode()` that are redundant on a record.
- `SigningSuccessResult` implements DER signature validation — `isValidP256DerSignature()`, `endOfValidScalar()`, `unsigned()` — DER structure parsing that is a cryptographic wire-format concern, not pure domain behavior.

**JSON serialization in X.509 domain:**
- `CertificateProfile.canonicalJson()` builds JSON by hand — `appendJsonArray()`, `appendJsonString()`, `canonicalSet()`, `compareUnsignedUtf8()` — byte-level UTF-8 comparison for canonical ordering.
- `CertificateProfileIdentity` computes SHA-256 digest and hex-formats it via `MessageDigest.getInstance("SHA-256")` and `HexFormat.of().formatHex(digest)`.

**Encoding logic in domain constructors (P1 — high):**
- `KeyHandle`, `AesKeyUseAuditEvent`, `SigningRequestBinding`, `PolicyDenialEvent` all compute UTF-8 byte length via `strictUtf8Length()` in domain constructors.
- `SubjectTemplate.getBytes().length` check in X.509 domain.

**Redundant equals/hashCode on records (P2 — medium):**
- `MagraeadEnvelope`, `NonceFixedField`, `SigningSuccessResult` hand-write equals/hashCode that records auto-generate.
- `NonceHighWater.Reservation` and `MagnonceAuthorityStateBasename.Reservation` are hand-rolled inner classes instead of records.

**Cryptic abbreviation naming (P2 — medium):**
- `MagnonceAuthority`, `MagnonceAuthorityStateBasename`, `MagnonceDirectoryBasename` — `Magnonce` prefix (MAGrathea + nonce) obscures domain meaning.
- `MagraeadEnvelope` — `Magraead` prefix (MAGrathea + [r]ead) similarly obscure.
- Recommendation: `NonceAuthority`, `NonceAuthorityStateBasename`, `NonceDirectoryBasename`, `AeadEnvelope`.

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
| Extract `MagraeadEnvelope` byte logic | `MagraeadEnvelopeWireProtocol` in `trust-engine-kms-infrastructure` |
| Extract `SigningSuccessResult` DER validation | `DerSignatureValidator` in `trust-engine-kms-infrastructure` |
| Extract `CertificateProfile.canonicalJson()` | `CertificateProfileJsonSerializer` in `trust-engine-x509-infrastructure` |
| Remove redundant equals/hashCode from records | Delete explicit methods (auto-generated by record) |
| Convert hand-rolled inner classes to records | `NonceHighWater.Reservation`, `NonceAuthorityStateBasename.Reservation` |
| Extract UTF-8 encoding validators | `Utf8ByteLengthValidator` in `trust-engine-kms-infrastructure` |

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
| Add `ListKeysUseCase` if direct port call is unjustified | 1 hour |
| Review response DTO cleanliness | 2 hours |

**Success criteria:** Consistent error-handling pattern across all handlers. No direct infrastructure port calls from handlers without a use case. Response DTOs are clean.

### Phase 5 — Naming cleanup (owner: story-driven or spec-driven as appropriate)

Replace Magrathea abbreviation prefixes with domain-meaningful names and remove empty skeleton classes. In the mapping below, each `Magnonce*` token is a historical source identifier; **Nonce Authority v1** is the canonical active term.

The Nonce Authority v1 slice is naming-only. ADR 0013 remains normative for the exact 8-byte ASCII magic `NONCAUTH`; checksum domains `NONCE-AUTHORITY-V1`, `NONCE-AUTHORITY-DIR-V1`, and `NONCE-AUTHORITY-STATE-NAME-V1`; directory `nonce-authority-<D>.v1`; and state basename `nonce-authority-v1-(OPEN|CLOSED)-...authority` with its existing exact counter/UUID/checksum grammar. The slice preserves all field widths, `authorityLength`, `60..314`-byte bounds, state transitions, same-source rename/crash/concurrency/fsync behavior, lifecycle and exhaustion semantics, current-state repository classification, failure codes, exact legacy `nonce-<64hex>.v1` regular-file rejection, and nonclaims. It must not be treated as v2, compatibility, migration, a new backend, aggregate, repository, allocator, or persistence design.

| Task | Effort estimate |
|---|---|
| Rename historical `MagnonceAuthority` → `NonceAuthority` | 2 hours |
| Rename historical `MagnonceAuthorityStateBasename` → `NonceAuthorityStateBasename` | 1 hour |
| Rename historical `MagnonceDirectoryBasename` → `NonceDirectoryBasename` | 1 hour |
| Rename `MagraeadEnvelope` → `AeadEnvelope` | 1 hour |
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
- Decide whether `DeploymentPolicyContentAddressedBuilder` and `DeploymentPolicyYamlParser` should be implemented or removed.

## References

- [`docs/refactoring-analysis.md`](../refactoring-analysis.md) — Full structural analysis with file-by-file inventory, effort estimates, and heatmap.
- [ADR 0001](0001-use-content-addressed-yaml-for-certificate-profiles.md) — CertificateProfile v1 identity contract (domain purity boundary).
- [ADR 0004](0004-use-governed-content-addressed-yaml-deployment-policy-snapshots.md) — Deployment policy snapshots (infrastructure adapter pattern).
- [`AGENTS.md`](../../AGENTS.md) — BDD-first Java development workflow, multi-runner rule, thin adapter rule, ownership by layer.
