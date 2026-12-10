# ADR 0017 — Certificate profile lifecycle aggregate refinements

## Status

Accepted.

Decision lifecycle status: `Accepted` on 2026-08-02.

Implementation status: `@planned` for the full aggregate/event-sourcing scope; the initial lifecycle scaffolding is `implementation-informed` (partial). The aggregate-root/event-sourcing decisions (event-sourced persistence with CAS append, monotonic versioning, deterministic replay, rebuildable projections, remaining event types/transitions, `IllegalLifecycleTransition`, `CertificateProfileLifecycleEventType` beyond `CERTIFICATE_PROFILE_REGISTERED`, security-governance placeholders, Git stream layout) remain `@planned`, gated by ADR 0015 phase 3.

Initial lifecycle scaffolding now exists in `trust-engine-x509-domain` (`com.magrathea.trustengine.x509.profile.lifecycle`): `ProfileLifecycleId` (record, lineage pattern `x509-profile/...`); `CertificateProfileLifecycleState` (uppercase REGISTERED, APPROVED, ACTIVE, DEPRECATED, REVOKED, ARCHIVED — reconciled vocabulary); `CertificateProfileLifecycle` (final immutable aggregate-root-shaped class with static `fold(state,event)` and `decide(RegisterCertificateProfile)`); `CertificateProfileLifecycleEvent` (sealed interface permitting only `CertificateProfileRegistered`); `CertificateProfileRegistered`; `RegisterCertificateProfile`; `ProfileRevisionState` (package-private record); and `ProfileLifecycleVersion` (record, ≥ 1). The fold currently admits only `CertificateProfileRegistered` → REGISTERED. The distinct legacy lowercase `profile.CertificateProfileLifecycleState` (draft/active/deprecated/revoked/archived) remains as the approved-profile manifest vocabulary; its token parsing moved to application port `CertificateProfileLifecycleStateTokenParserPort` and infrastructure adapter `StrictCertificateProfileLifecycleStateTokenParserAdapter` (baseline `BL-PKI-M2-X509-PROFILE-LIFECYCLE-TOKEN-ADAPTER-BOUNDARY-20261024-001`). The two vocabularies are not yet reconciled or migrated into one state model. The canonical-JSON `SERIALIZATION_DELEGATION_VIOLATION` is RESOLVED (implementation-informed): `CertificateProfile.canonicalJson()`/`identity()` were removed from the X.509 domain record, and canonical JSON is now delegated to the application-layer `CertificateProfileEncoderPort.encodeCanonicalJson`, implemented by `JacksonCertificateProfileEncoder` in trust-engine-x509-infrastructure. Content-addressed identity derivation uses the application-layer `CertificateProfileIdentityPort`, implemented by `Sha256CertificateProfileIdentityAdapter` in X.509 infrastructure; the application `CertificateProfileIdentity` is a projection, while `CertificateProfileId` remains the domain value.

## Context

ADR 0015 selected `CertificateProfileLifecycle` as an event-sourced aggregate root within the PKI bounded context. ADR 0002 selected Git as a governed, low-throughput event store for certificate profile lifecycle history. ADR 0001 defined content-addressed profiles where `CertificateProfileId` changes with every content revision.

A domain-expert audit of the planned aggregate identified nine gaps that must be resolved before implementation begins:

1. **State vocabulary conflict.** The existing `CertificateProfileLifecycleState` enum uses lowercase wire tokens (draft, active, deprecated, revoked, archived). ADR 0002's Gherkin scenario `REQ-X509-PROFILE-LIFECYCLE-001` uses `draft` as the lifecycle state. The planned aggregate needs uppercase wire tokens consistent with event-type naming (REGISTERED, APPROVED, ACTIVE, DEPRECATED, REVOKED, ARCHIVED). The Gherkin must also align. *Implementation-informed (partial):* the reconciled lifecycle enum `CertificateProfileLifecycleState` (uppercase REGISTERED, APPROVED, ACTIVE, DEPRECATED, REVOKED, ARCHIVED) now exists in `trust-engine-x509-domain`, but the legacy lowercase `profile.CertificateProfileLifecycleState` still coexists in application/adapter code and has not been migrated.

2. **Identity ambiguity.** The existing `CertificateProfileLifecycleEventEnvelope.aggregateId` uses a single string identity (e.g., `x509-profile/tls-server-baseline`). There is no distinction between the stable *lineage* identity of the profile lifecycle and the *content-addressed revision* identity of the immutable profile document. These are different identities with different lifecycle semantics: the lineage persists across content updates while the revision changes on every content change. *Implementation-informed (partial):* `ProfileLifecycleId` now exists as a record in `trust-engine-x509-domain` with a lineage pattern `x509-profile/...`; the `CertificateProfileId` revision identity is unchanged per ADR 0001.

3. **Incomplete event types.** The event type enum has only `CERTIFICATE_PROFILE_REGISTERED`. The aggregate requires events for approval, activation, deprecation, revocation, emergency revocation, and archival. Without these, the event-sourced fold cannot express the governed lifecycle.

4. **No aggregate fold.** No pure-domain fold function exists that reconstructs aggregate state from ordered domain events. The existing code creates event envelopes but does not fold them into aggregate state. Without a fold, event sourcing is not meaningful. *Implementation-informed (partial):* `CertificateProfileLifecycle.fold(state,event)` now exists as a static pure function in `trust-engine-x509-domain`, but it admits only `CertificateProfileRegistered` → REGISTERED; the full state machine, illegal-transition rejection, and remaining event types remain planned.

5. **No state machine.** The legal transitions between lifecycle states are not defined. Without an explicit state machine, the fold cannot reject illegal transitions, and the aggregate cannot enforce governance invariants.

6. **Serialization violation in CertificateProfile.** `CertificateProfile.canonicalJson()` performed hand-coded JSON byte manipulation with `StringBuilder`, byte array conversion, and manual escape handling. This was a `SERIALIZATION_DELEGATION_VIOLATION` under the repository serialization-delegation policy. RESOLVED for canonical JSON (implementation-informed): `canonicalJson()`/`identity()` were removed from the X.509 domain record; canonical JSON is now delegated to the application-layer `CertificateProfileEncoderPort.encodeCanonicalJson`, implemented by `JacksonCertificateProfileEncoder` in trust-engine-x509-infrastructure (Jackson 3.x `JsonMapper`, custom serializer, canonical field order); content-addressed identity derivation uses the application-layer `CertificateProfileIdentityPort`, implemented by `Sha256CertificateProfileIdentityAdapter` in X.509 infrastructure. The application `CertificateProfileIdentity` projection carries the JSON and digest; the X.509 domain no longer computes the digest or carries that protocol document.

7. **Gherkin coverage gap.** The feature file covers only the registration envelope. No scenarios exist for approval, activation, deprecation, revocation, emergency revocation, or archival transitions. The lifecycle state vocabulary in Gherkin uses `draft` rather than `REGISTERED`.

8. **Security governance placeholders.** Approval roles, quorum requirements, emergency revocation quorum, rollback policy, issuance cutoff rules, and content update governance are undefined. These are placeholder decisions that require future specification.

9. **Git stream layout undefined.** ADR 0002 left the Git stream layout as an open follow-up decision. The aggregate requires a concrete stream identity model: which refs, paths, and aggregate identifiers are used, and how expected-head CAS semantics map to Git.

These decisions refine ADR 0015 phase 3 without altering ADR 0015's aggregate boundary, event-sourcing scope, ACL rule, or two-bounded-context model.

## Decision

### 1. Reconciled state vocabulary

`CertificateProfileLifecycleState` wire tokens are uppercase and aligned with domain event naming:

| Existing lowercase token | New uppercase token | Meaning |
|---|---|---|
| draft | `REGISTERED` | Profile has been registered but not yet approved |
| (absent) | `APPROVED` | Profile has been approved and is ready for activation |
| active | `ACTIVE` | Profile is active and used for certificate issuance |
| deprecated | `DEPRECATED` | Profile is deprecated; issuance permitted with warning |
| revoked | `REVOKED` | Profile is revoked; issuance blocked |
| archived | `ARCHIVED` | Profile is archived; terminal state, no further transitions |

The enum is updated to replace lowercase `wireToken()` values with uppercase constants and to add `APPROVED`. The `findByWireToken` lookup is adjusted accordingly. The Gherkin scenario is updated to use `REGISTERED` instead of `draft`.

### 2. Identity model

Two distinct identity types govern the certificate profile lifecycle:

**`ProfileLifecycleId`** identifies the *lineage* — the stable, governed lifecycle of a certificate profile. It is assigned at registration and never changes. Examples: `x509-profile/tls-server-baseline`, `x509-profile/code-signing`. The aggregate event stream is keyed by `(CertificateProfileLifecycle, ProfileLifecycleId)`.

**`CertificateProfileId`** identifies the *content-addressed revision* of the immutable profile document (per ADR 0001). It changes whenever the profile content changes. It is derived from the canonical JSON of the profile document.

The `ProfileRegistered` domain event binds the initial `CertificateProfileId` to the `ProfileLifecycleId`. Subsequent content updates (future `ProfileContentUpdated` event) bind a new `CertificateProfileId` to the same `ProfileLifecycleId`.

This separation means:

- The lifecycle aggregate tracks lineage identity; it does not contain profile document bytes.
- The profile document is an immutable artifact referenced by `CertificateProfileId`, stored and retrieved outside the lifecycle aggregate.
- A content update creates a new `CertificateProfileId` but does not change the `ProfileLifecycleId`.
- External references (issuance policies, CA certificate profiles) bind to `ProfileLifecycleId`; the `CertificateProfileId` is resolved at issuance time.

### 3. State machine

Legal transitions:

```
REGISTERED  → APPROVED    (via ProfileApproved)
APPROVED    → ACTIVE      (via ProfileActivated)
ACTIVE      → DEPRECATED  (via ProfileDeprecated)
ACTIVE      → REVOKED     (via ProfileRevoked)
DEPRECATED  → REVOKED     (via ProfileRevoked)
DEPRECATED  → ARCHIVED    (via ProfileArchived)
REVOKED     → ARCHIVED    (via ProfileArchived)
```

**Emergency path.** `ProfileEmergencyRevoked` transitions from any non-terminal state (REGISTERED, APPROVED, ACTIVE, DEPRECATED) directly to REVOKED. Requires approval by 2+ authorized approvers (placeholder: quorum model).

**Illegal transitions.** The fold rejects:

- `REGISTERED → ACTIVE` (needs approval first)
- `ACTIVE → ARCHIVED` (needs deprecation or revocation first)
- `APPROVED → ACTIVE → DEPRECATED` without intermediate activation
- Any transition from `ARCHIVED` (terminal)
- Any transition from `REVOKED` other than `ARCHIVED`

**Issuance rules:**

- `REGISTERED`, `APPROVED`, `ARCHIVED`: issuance blocked.
- `ACTIVE`: issuance permitted.
- `DEPRECATED`: issuance permitted with warning.
- `REVOKED`: issuance blocked.

### 4. Event sourcing with Git

The aggregate uses structured domain events persisted in Git under ADR 0002's guardrails.

**Stream layout.** Each aggregate instance has its own Git ref:

```
refs/heads/lifecycle/x509/profile/<ProfileLifecycleId>
```

Each event is a JSON lines envelope (one event per line, newline-terminated). The event envelope follows the structured format from ADR 0002:

```
{
  "eventId": "<uuid>",
  "aggregateId": "<ProfileLifecycleId>",
  "aggregateVersion": <N>,
  "eventType": "<EventTypeWireToken>",
  "occurredAt": "<ISO-8601 UTC>",
  "actor": "<actor-id>",
  "causationId": "<command-id>",
  "correlationId": "<correlation-id>",
  "schemaVersion": "certificate-profile-lifecycle-event.v1",
  "payload": { ... }
}
```

**Expected-head CAS.** Append reads the current ref head, parses the version from the last event, and rejects if the caller's expected version does not match. A concurrent append with a different current version fails with a typed concurrency error.

**No dual authority.** Git is the sole authoritative event store. No secondary database holds aggregate authority. Read models and projections are rebuildable from the Git event stream.

**Profile document separation.** The lifecycle aggregate never contains profile document bytes. The profile document is an immutable artifact stored separately (e.g., content-addressed YAML in Git trees or an object store). The aggregate references it only through `CertificateProfileId`.

### 5. Domain events

| Event | Wire token | Pre-state | Post-state | Payload |
|---|---|---|---|---|
| `ProfileRegistered` | `PROFILE_REGISTERED` | No prior events | REGISTERED | `ProfileLifecycleId`, `CertificateProfileId`, `profilePath`, reason |
| `ProfileApproved` | `PROFILE_APPROVED` | REGISTERED | APPROVED | Approver, reason |
| `ProfileActivated` | `PROFILE_ACTIVATED` | APPROVED | ACTIVE | Actor, reason |
| `ProfileDeprecated` | `PROFILE_DEPRECATED` | ACTIVE | DEPRECATED | Actor, reason, warning config |
| `ProfileRevoked` | `PROFILE_REVOKED` | ACTIVE or DEPRECATED | REVOKED | Actor, reason |
| `ProfileEmergencyRevoked` | `PROFILE_EMERGENCY_REVOKED` | Any non-terminal (not ARCHIVED) | REVOKED | Emergency approvers (2+), reason |
| `ProfileArchived` | `PROFILE_ARCHIVED` | REVOKED or DEPRECATED | ARCHIVED | Actor, reason |

**Future reserved events** (not yet defined, placeholder for later ADRs):

- `ProfileContentUpdated` — binds a new `CertificateProfileId` after content change
- `ProfileAliasMoved` — renames the profile lifecycle identity
- `ProfileReinstated` — reinstates from REVOKED (requires governance decision)

### 6. Fold invariants

- `ProfileRegistered` is always the first event in the stream. It is emitted exactly once.
- Each subsequent event requires the correct pre-state as defined in the state machine above.
- `ProfileEmergencyRevoked` is valid from any non-terminal state except `ARCHIVED` (terminal).
- `ARCHIVED` is terminal. No event is valid after `ProfileArchived`.
- The fold is a pure function: given the same ordered event stream, it returns the same aggregate state.
- An illegal transition produces `IllegalLifecycleTransition` typed domain error with the current state, attempted event type, and expected pre-states.
- The fold does not perform I/O, clock access, random generation, or serialization.

### 7. Serialization delegation

`CertificateProfile.canonicalJson()` is a `SERIALIZATION_DELEGATION_VIOLATION`. It is identified with the required `@TODO` comment and replaced by an adapter pattern:

- Domain defines the structured `CertificateProfile` record as an immutable value object with no serialization methods.
- Application defines `CertificateProfileJsonSerializerPort` with a method `String canonicalJson(CertificateProfile profile)` or equivalent.
- Infrastructure implements a Jackson adapter for `CertificateProfileJsonSerializerPort`.
- The `identity()` method is updated to delegate to the serializer port instead of calling `canonicalJson()` directly.

This is part of ADR 0015 phase 7 (extract serialization).

**Implementation-informed (2026-08-02, commit `12bdebbc`; refined 2026-10-20).** The implemented canonical-JSON port is `CertificateProfileEncoderPort.encodeCanonicalJson`, implemented by `JacksonCertificateProfileEncoder` in trust-engine-x509-infrastructure (Jackson 3.x `JsonMapper`, custom serializer, canonical field order). `CertificateProfile.canonicalJson()`/`identity()` were removed from the X.509 domain record. The remaining digest derivation was also removed from domain: application `CertificateProfileIdentityPort` is implemented by infrastructure `Sha256CertificateProfileIdentityAdapter`, and application `CertificateProfileIdentity` is a protocol projection containing canonical JSON, digest, and the domain `CertificateProfileId`. The canonical-JSON delegation and digest boundary are covered by `BL-PKI-M2-X509-CERTIFICATE-PROFILE-IDENTITY-DIGEST-BOUNDARY-20261020-001`; golden canonical JSON, SHA-256 digests, and content-addressed IDs are preserved by the profile-integrity and taxonomy scenarios.

### 8. Security placeholders

The following governance decisions are `@placeholder` and require future specification:

| Decision | Placeholder status | Proposed default |
|---|---|---|
| Approval roles and quorum for REGISTERED→APPROVED | `@placeholder` | 2-of-3 designated approvers |
| Emergency revocation quorum | `@placeholder` | 2 authorized approvers |
| Rollback policy (non-monotonic state changes) | `@placeholder` | Not supported; aggregate is monotonic |
| Issuance cutoff after REVOKED | `@placeholder` | Immediate block; grace period configurable |
| Content update governance | `@placeholder` | Requires new approval after content change |

### 9. Gherkin alignment

The feature file `certificate-profile-lifecycle.feature` is updated to:

- Replace `draft` with `REGISTERED` in lifecycle state
- Add scenario for `APPROVED` state (REGISTERED→APPROVED)
- Add scenario for `ACTIVE` state (APPROVED→ACTIVE)
- Add scenario for `DEPRECATED` state (ACTIVE→DEPRECATED)
- Add scenario for `REVOKED` state (ACTIVE→REVOKED, DEPRECATED→REVOKED)
- Add scenario for emergency revocation
- Add scenario for `ARCHIVED` state (REVOKED→ARCHIVED, DEPRECATED→ARCHIVED)
- Add scenario for illegal transition rejection
- Mark existing registration scenario as `@partial` pending vocabulary alignment

## Consequences

Positive consequences:

- Reconciled uppercase vocabulary eliminates ambiguity between lowercase wire tokens and event-type naming.
- Identity separation (`ProfileLifecycleId` vs `CertificateProfileId`) correctly models the difference between stable lineage and content-addressed revision.
- Explicit state machine with legal, illegal, and emergency transitions provides a complete governance model.
- Emergency revocation path covers compromise scenarios without requiring a multi-step deprecation→revocation sequence.
- Git stream layout with expected-head CAS provides deterministic ordering and concurrency control.
- Serialization delegation removes hand-coded JSON from domain code and aligns with the repository serialization-delegation policy.

Negative consequences and trade-offs:

- Six-state lifecycle (REGISTERED, APPROVED, ACTIVE, DEPRECATED, REVOKED, ARCHIVED) adds complexity compared to the simpler three-state model (draft, active, archived).
- Two identity types require both `ProfileLifecycleId` and `CertificateProfileId` to be understood and managed.
- Emergency revocation requires a multi-approver quorum, adding infrastructure cost.
- Git stream design adds operational complexity: ref management, expected-head CAS, JSON lines parsing.
- Serialization refactoring requires migrating `CertificateProfile.canonicalJson()` and `identity()` to an adapter, which is a non-trivial change affecting multiple call sites.
- Security placeholders mean several governance decisions remain deferred.

## Alternatives Considered

**Keep lowercase wire tokens** (draft, approved, active, etc.) was not selected. Lowercase tokens are inconsistent with event-type naming convention (`CERTIFICATE_PROFILE_REGISTERED`) and create ambiguity in wire representation. Uppercase tokens match event-type style and make the state vocabulary self-consistent.

**Single identity without lineage/revision separation** was not selected. Without `ProfileLifecycleId`, a content update would change the aggregate identity, breaking the event stream continuity. External references to the profile would need to be updated on every content change. The separation cost is justified by the stability of lineage identity.

**ACTIVE→ARCHIVED direct transition** was not selected. Skipping deprecation or revocation would allow profiles to be archived while still active, losing the governance invariant that active profiles must be deprecated or revoked before archival.

**REGISTERED→ACTIVE without approval** was not selected. Bypassing approval would remove the governance gate between registration and operational use. The approval state is required for separation of duties.

**Git tree diffs instead of JSON lines event envelopes** was not selected. Tree diffs are Git-native but lack structured event semantics, version numbering, and easy parsing without Git tooling. JSON lines envelopes are parseable by any JSON library, carry explicit version numbers, and are independent of Git tree representation.

## Implementation phasing

These decisions are implemented as part of ADR 0015 phase 3 (Introduce PKI roots). Implementation status note: steps 1–2 are `implementation-informed` (partial) — `ProfileLifecycleId` and the reconciled uppercase `CertificateProfileLifecycleState` enum exist in `trust-engine-x509-domain`; the remaining steps (3–9) remain `@planned`. The recommended implementation order:

1. Define `ProfileLifecycleId` as an immutable record in `trust-engine-x509-domain`. *(Implemented — see status note.)*
2. Update `CertificateProfileLifecycleState` enum: add APPROVED, replace lowercase wire tokens with uppercase.
3. Update `CertificateProfileLifecycleEventType` enum: add all event types from Decision 5.
4. Define domain event records for each event type (`ProfileRegistered`, `ProfileApproved`, `ProfileActivated`, `ProfileDeprecated`, `ProfileRevoked`, `ProfileEmergencyRevoked`, `ProfileArchived`).
5. Implement the pure `CertificateProfileLifecycle` aggregate root (final immutable class) with fold, decision functions, and `IllegalLifecycleTransition` error type.
6. Implement JavaSpec tests for identity, state machine transitions, emergency path, illegal transitions, and fold invariants.
7. Define application ports for profile lifecycle commands and event-store repository.
8. Update Gherkin feature file for vocabulary alignment and new transition scenarios.
9. Implement serialization delegation for `CertificateProfile.canonicalJson()` (phase 7).

## Related ADRs

- [ADR 0001](0001-use-content-addressed-yaml-for-certificate-profiles.md) — Defines content-addressed `CertificateProfileId`. This ADR separates it from `ProfileLifecycleId`.
- [ADR 0002](0002-use-git-backed-governed-event-store-for-certificate-profile-lifecycle.md) — Defines Git event-store guardrails and envelope format. This ADR refines the stream layout and expected-head CAS semantics.
- [ADR 0015](0015-adopt-explicit-aggregate-boundaries-and-selective-event-sourcing.md) — Selects `CertificateProfileLifecycle` as event-sourced aggregate root. This ADR refines the identity, state machine, events, and serialization rules that ADR 0015 left unspecified.
- [ADR 0016](0016-refine-certification-authority-lifecycle-and-identity.md) — Refines `CertificationAuthority` identity and lifecycle. The identity separation pattern (`CaId`/`CaKeyGenerationId`) is analogous to the `ProfileLifecycleId`/`CertificateProfileId` separation here.

## Evidence

### Snapshot

> **Status: `stale`.** This snapshot is commit-pinned `6e065280` (2026-08-02) and predates the initial lifecycle scaffolding. It is retained as historical baseline evidence; the current-tree reconciliation note below supersedes it for lifecycle-state facts.

Evidence was gathered on 2026-08-02 at commit `6e065280f09f6d46181f80019635aed720eed367`:

- `CertificateProfileLifecycleState` enum has lowercase wire tokens (draft, active, deprecated, revoked, archived) and no APPROVED. No REGISTERED uppercase token exists.
- `CertificateProfileLifecycleEventType` enum has only `CERTIFICATE_PROFILE_REGISTERED`.
- No `ProfileLifecycleId`, aggregate root, fold, or `IllegalLifecycleTransition` type exists.
- `CertificateProfile.canonicalJson()` performs hand-coded JSON byte manipulation, violating the serialization-delegation policy.
- `REQ-X509-PROFILE-LIFECYCLE-001` Gherkin scenario uses `draft` lifecycle state.
- KMS acceptance tests fail to compile; X.509 acceptance tests report 8 failures and 17 errors.

**Current-tree reconciliation (implementation-informed, partial).** In `trust-engine-x509-domain` (`com.magrathea.trustengine.x509.profile.lifecycle`) the initial lifecycle scaffolding now exists: `ProfileLifecycleId`, uppercase `CertificateProfileLifecycleState` (REGISTERED, APPROVED, ACTIVE, DEPRECATED, REVOKED, ARCHIVED), `CertificateProfileLifecycle` with static `fold(state,event)` and `decide(RegisterCertificateProfile)`, sealed `CertificateProfileLifecycleEvent` permitting only `CertificateProfileRegistered`, `CertificateProfileRegistered`, `RegisterCertificateProfile`, package-private `ProfileRevisionState`, and `ProfileLifecycleVersion` (≥ 1). The fold admits only `CertificateProfileRegistered` → REGISTERED. The distinct lowercase `profile.CertificateProfileLifecycleState` remains the legacy approved-manifest vocabulary; its scalar token parsing has moved to the application `CertificateProfileLifecycleStateTokenParserPort` and infrastructure `StrictCertificateProfileLifecycleStateTokenParserAdapter` (baseline `BL-PKI-M2-X509-PROFILE-LIFECYCLE-TOKEN-ADAPTER-BOUNDARY-20261024-001`), but the two vocabularies remain unreconciled. `IllegalLifecycleTransition` remains absent; the structured registration `CertificateProfileLifecycleEventEnvelope`, `CertificateProfileRegisteredPayload`, and `CertificateProfileLifecycleEventType` token enum are application-owned protocol documents. The separate aggregate event `CertificateProfileRegistered` remains a semantic domain event. `RegisterCertificateProfileLifecycleChangeUseCase` creates the application envelope but does not persist or publish it (baseline `BL-PKI-M2-X509-PROFILE-LIFECYCLE-ENVELOPE-APPLICATION-OWNERSHIP-20261024-001`). Event-sourced persistence (CAS append, monotonic versioning, replay, projections), remaining aggregate event types/transitions, security-governance placeholders, and Git stream layout remain `@planned`.

### Domain-expert audit

The identity, state machine, event, serialization, and Gherkin decisions in this ADR were informed by a domain-expert audit of the planned `CertificateProfileLifecycle` aggregate. The audit identified the nine gaps resolved here. Partial implementation evidence now exists for the lifecycle scaffolding (identity, reconciled state vocabulary, registration-only fold) as of the current tree, but the full aggregate and event-sourcing decisions remain planned.

## Related Requirements

This ADR marks no requirement complete. The following executable requirements are relevant inputs to phase 3 implementation:

- [Certificate-profile lifecycle](../../features/x509/certificate-profile-lifecycle.feature)
- [Certificate-profile integrity](../../features/x509/certificate-profile-integrity.feature)
