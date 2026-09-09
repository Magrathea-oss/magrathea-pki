# ADR 0016 — Refine Certification Authority lifecycle and identity semantics

## Status

Accepted.

Decision lifecycle status: `Accepted` on 2026-08-01.

Implementation status: `@planned`. No domain types implementing these decisions exist at the current snapshot. The existing `CaHierarchy`, `CaEntry`, `IssuedCertificate`, and `IssuanceService` records do not establish the identities, lifecycle states, or event sourcing selected here. ADR 0015 phase 3 gates this ADR's implementation.

## Context

ADR 0015 selected `CertificationAuthority` as a PKI aggregate root with event sourcing, a stable `CaId`, and an ACL-owned opaque Key Management key reference. However, ADR 0015 left the detailed identity semantics, lifecycle state machine, event types, and provisioning workflow unspecified. The domain-expert audit of the planned aggregate identified five blockers that must be resolved before implementation begins:

1. **Identity ambiguity.** `CaId` currently implies a single CA identity tied to one key-generation event. In practice a Certification Authority persists across key renewals, rollovers, compromise events, and parent-CA rotations. `CaId` must identify the *logical* CA, not a single cryptographic key-pair generation. Each key pair within a CA lifecycle is a distinct generation requiring its own stable identity.

2. **Lifecycle state gaps.** The planned `CaStatus` enumerated ACTIVE, SUSPENDED, and RETIRED. Production CA lifecycles require PROVISIONING (CA created but not yet operational) and RETIRING (CA in the process of being wound down before RETIRED). Without these states the event-sourced fold cannot express the provisioning-to-operational boundary or the gradual retirement workflow.

3. **Event sourcing incompleteness.** `CaCreated` currently transitions directly to ACTIVE. Provisioning requires that `CaCreated` produce PROVISIONING state and that a separate `CaActivated` event transition to ACTIVE after provisioning completes (initial certificate attached, Proof of Possession verified, revocation service ready). `CaInitialCertificateAttached` is needed as the event that binds the first CA certificate to the aggregate.

4. **Missing Proof of Possession (POP) requirement.** No CA certificate may be issued without verified POP of the corresponding private key. The POP event must be a prerequisite for `CaActivated`. Without this, the architecture cannot express the security invariant that an activated CA has proven control of its key material.

5. **Serialization delegation.** TBS DER building and CSR parsing remain in domain code, violating ADR 0014/0015 domain purity. These must move to infrastructure adapters behind application ports.

These decisions refine ADR 0015 phase 3 without altering ADR 0015's aggregate boundary, event-sourcing scope, ACL rule, or two-bounded-context model.

## Decision

### 1. Identity semantics: CaId and CaKeyGenerationId

`CaId` identifies the **logical Certification Authority** across its entire lifecycle, including key renewals, rollovers, compromise events, parent-CA rotations, and name changes. A `CaId` is assigned at creation and never changes. It is a stable, globally unique identifier. The aggregate event stream is keyed by `(CertificationAuthority, CaId)`.

`CaKeyGenerationId` identifies each **cryptographic key-pair generation** within a CA's lifecycle. A new `CaKeyGenerationId` is assigned each time the CA generates or imports a key pair. Key generations are entities inside the `CertificationAuthority` aggregate root, not separate aggregate roots. They have their own lifecycle (bound, active, compromised, retired) and carry the ACL-owned opaque Key Management key reference for that generation.

This separation means:

- `CaId` persists; `CaKeyGenerationId` is scoped to one key pair.
- A CA renewal or rollover creates a new `CaKeyGenerationId` under the same `CaId`.
- The aggregate fold tracks which key generation is current, which are historical, and which are compromised.
- External references (issued certificates, CRL entries) bind to `CaId` + `CaKeyGenerationId` so that key-compromise events can be traced precisely.

### 2. Lifecycle states

`CaStatus` is an enumerated type on the aggregate root with the following states:

| State | Meaning | Entry event | Exit event |
|---|---|---|---|
| `PROVISIONING` | CA record exists but is not operational. No certificate issued, no revocation service active. | `CaCreated` | `CaActivated` |
| `ACTIVE` | CA is operational. Certificate issuance, revocation, and status publication proceed. | `CaActivated` | `CaSuspended`, `CaRetiring` |
| `SUSPENDED` | CA is temporarily halted. Issuance and revocation are suspended. | `CaSuspended` | `CaActivated` (resume) |
| `RETIRING` | CA is winding down. No new certificates issued; existing certificates remain valid and revocation continues. | `CaRetiring` | `CaRetired` |
| `RETIRED` | CA is permanently retired. No issuance, no revocation. CA certificate may remain in trust stores. | `CaRetired` | Terminal |

Legal transitions:

```
PROVISIONING -> ACTIVE       (via CaActivated)
ACTIVE        -> SUSPENDED    (via CaSuspended)
SUSPENDED     -> ACTIVE       (via CaActivated, resume)
ACTIVE        -> RETIRING     (via CaRetiring)
RETIRING      -> RETIRED      (via CaRetired)
```

All other transitions are illegal and produce a typed domain error.

**Orthogonal rollover dimension.** Key-generation rollover is an orthogonal status tracked at the `CaKeyGenerationId` entity level, not at the aggregate `CaStatus` level. A CA in `ACTIVE` may have multiple key generations (current, previous, compromised) simultaneously. Rollover events (`CaKeyGenerationRolledOver`, `CaKeyGenerationCompromised`) affect only the key-generation entity, not the aggregate status. This prevents the CA lifecycle from being blocked by key-generation events that do not change the CA's operational status.

### 3. Event sourcing refinement

The following domain events govern the `CertificationAuthority` aggregate:

**Creation and provisioning:**

| Event | Effect on aggregate state | Precondition |
|---|---|---|
| `CaCreated` | Creates aggregate in `PROVISIONING` state. Records `CaId`, initial attributes (name, parent `CaId`, policy constraints). No key generation is bound yet. | No prior events for this `CaId`. |
| `CaKeyGenerationBound` | Binds a `CaKeyGenerationId` with its ACL-owned opaque key reference to the CA. Marks the key generation as `BOUND` (not yet active). | Aggregate exists in `PROVISIONING` or `ACTIVE` state. Key generation ID is unique within this aggregate. |
| `CaInitialCertificateAttached` | Records the self-signed or parent-signed CA certificate document reference. The certificate is the first CA certificate bound to this aggregate. | Aggregate exists in `PROVISIONING` state. At least one key generation is bound. No prior initial certificate exists. |
| `CaActivated` | Transitions aggregate from `PROVISIONING` to `ACTIVE`. Marks the current key generation as `ACTIVE`. | POP verified, initial certificate attached, revocation service ready. |

**Operational events:**

| Event | Effect on aggregate state | Precondition |
|---|---|---|
| `CaSuspended` | Transitions from `ACTIVE` to `SUSPENDED`. | Aggregate is `ACTIVE`. |
| `CaResumed` | Transitions from `SUSPENDED` to `ACTIVE`. | Aggregate is `SUSPENDED`. |
| `CaRetiring` | Transitions from `ACTIVE` to `RETIRING`. | Aggregate is `ACTIVE`. |
| `CaRetired` | Transitions from `RETIRING` to `RETIRED`. | Aggregate is `RETIRING`. |

**Key-generation events (orthogonal):**

| Event | Effect on key-generation entity | Precondition |
|---|---|---|
| `CaKeyGenerationActivated` | Marks the key generation as `ACTIVE` and usable for issuance. | Key generation is `BOUND`. Aggregate is `ACTIVE`. |
| `CaKeyGenerationRolledOver` | Marks the previous key generation as `RETIRED` (no longer used for new issuance). A new key generation becomes current. | New key generation is `BOUND` and `ACTIVE`. |
| `CaKeyGenerationCompromised` | Marks the key generation as `COMPROMISED`. Triggers revocation of all certificates issued under that generation. | Key generation is `ACTIVE` or `RETIRED`. |

**Event fold invariants:**

- `CaCreated` is always the first event in the stream. It is emitted exactly once.
- `CaActivated` requires that `CaInitialCertificateAttached` exists in the stream *and* that POP verification succeeded.
- `CaKeyGenerationBound` may appear multiple times (once per generation).
- A key generation is never `ACTIVE` if the aggregate is `SUSPENDED`, `RETIRING`, or `RETIRED`.
- `CaKeyGenerationCompromised` sets the key generation to `COMPROMISED`; certificates referencing that `CaKeyGenerationId` are invalid thereafter.

### 4. Proof of Possession (POP) requirement

No CA certificate may be issued without verified Proof of Possession of the corresponding private key. The architecture enforces this as a prerequisite for `CaActivated`:

- POP verification occurs as an application-layer operation before `CaActivated` is admitted to the event stream.
- The `CaKeyGenerationBound` event records only the key reference and generation identity; it does not assert possession.
- A separate `CaKeyGenerationPOPVerified` domain event (or an explicit POP assertion carried by the application command that produces `CaActivated`) must exist in the stream before `CaActivated` can be valid.
- The aggregate fold rejects `CaActivated` when no POP evidence exists for the key generation being activated.
- POP verification is delegated to an infrastructure adapter through an application port. The domain fold does not perform cryptographic verification; it admits only the proven fact.

This invariant is expressed in the pure fold:

```
CaActivated allowed iff aggregate.status == PROVISIONING
  AND initialCertificateAttached == true
  AND for the current key generation, POP_VERIFIED == true
```

### 5. Serialization delegation

TBS DER building and CSR parsing are infrastructure concerns and must move to specialized adapters behind application ports:

- **TBS DER building.** The domain defines the structured TBS certificate data as an immutable record/value object. The application use case delegates DER encoding to a `TbsDerEncoderPort`. The adapter uses BouncyCastle or an equivalent maintained library for DER tag writing. Hand-coded DER tag construction is forbidden in domain and application code.

- **CSR parsing.** The domain defines the structured CSR intent as an immutable record/value object. An infrastructure `CsrParserPort` adapter receives raw DER/PEM bytes and returns the parsed domain intent. The domain never touches raw CSR wire format.

- **CA certificate document production.** The signed certificate artifact is produced by a `CertificateDocumentEncoderPort` adapter. The domain fold never produces DER/PEM bytes.

Existing `TbsCertificateDerBuilder` and `CsrParser` sites in `trust-engine-x509-domain` are identified as phase-7 migration targets and are not evidence of a compliant serialization boundary.

> **Note (superseded by ADR 0020):** `TbsCertificateDerBuilder` was removed; issuance TBS DER is delegated to infrastructure adapters per ADR 0020.

## Consequences

Positive consequences:

* `CaId` and `CaKeyGenerationId` provide unambiguous identity for both the logical CA and each key generation, enabling precise tracing of issued certificates to their generating key and correct handling of compromise events.
* The five-state lifecycle (PROVISIONING, ACTIVE, SUSPENDED, RETIRING, RETIRED) covers production CA workflows including provisioning gates, gradual retirement, and suspension without forcing a terminal RETIRED state prematurely.
* Orthogonal rollover status at the key-generation level prevents key-generation events from blocking the aggregate-level lifecycle.
* POP as a prerequisite for activation enforces the security invariant that an activated CA has proven control of its key material, without requiring the domain fold to perform cryptographic verification.
* Serialization delegation to infrastructure adapters aligns with ADR 0014/0015 domain purity and the repository serialization-delegation policy.

Negative consequences and trade-offs:

* Adding PROVISIONING and RETIRING increases the number of aggregate states and events. The fold is more complex than a simple ACTIVE/SUSPENDED/RETIRED model.
* `CaKeyGenerationId` as an entity inside the aggregate adds per-generation lifecycle logic to the fold. This is justified by the traceability requirement but adds implementation cost.
* POP verification requires an application-layer orchestration step before activation. The aggregate cannot be activated in a single command; provisioning must be a multi-step process.
* Serialization delegation requires migrating existing `TbsCertificateDerBuilder` and `CsrParser` code to infrastructure adapters, which is a non-trivial refactoring (ADR 0015 phase 7).

> **Note (superseded by ADR 0020):** `TbsCertificateDerBuilder` was removed; issuance TBS DER is delegated to infrastructure adapters per ADR 0020.

## Alternatives Considered

**Single identity without generation separation** was not selected. Without `CaKeyGenerationId`, a key compromise would require reissuing all CA certificates and losing the ability to trace which certificates were signed with the compromised key. The traceability benefit justifies the entity cost.

**Three-state lifecycle (ACTIVE, SUSPENDED, RETIRED)** was not selected. Production CA provisioning requires a distinct state before operational readiness, and retirement often requires a gradual wind-down phase. Without PROVISIONING, the fold cannot express the gate between creation and activation. Without RETIRING, the fold forces either abrupt retirement or continued issuance during wind-down.

**POP verification in the domain fold** was not selected. Cryptographic verification is infrastructure behavior. The domain fold admits the proven fact; the application layer performs the verification through a port. This preserves domain purity and testability.

**Rollover as aggregate-level status change** was not selected. Key-generation rollover is frequent and does not change the CA's operational status. Modeling it as orthogonal at the entity level prevents unnecessary aggregate state transitions and keeps the lifecycle state machine simple.

## Implementation phasing

These decisions are implemented as part of ADR 0015 phase 3 (Introduce PKI roots). The recommended implementation order:

1. Define `CaId` and `CaKeyGenerationId` as immutable records in `trust-engine-pki-domain`.
2. Define `CaStatus` enum with all five states and the orthogonal key-generation status enum.
3. Define the domain event records (`CaCreated`, `CaKeyGenerationBound`, `CaInitialCertificateAttached`, `CaActivated`, `CaSuspended`, `CaResumed`, `CaRetiring`, `CaRetired`, `CaKeyGenerationActivated`, `CaKeyGenerationRolledOver`, `CaKeyGenerationCompromised`).
4. Implement the pure `CertificationAuthority` aggregate root (final immutable class) with fold, decision functions, and invariant checks.
5. Implement JavaSpec tests for identity, lifecycle transitions, POP prerequisite, and serialization purity.
6. Define application ports for TBS DER encoding, CSR parsing, and POP verification.
7. Implement infrastructure adapters for serialization and POP verification (phase 7).

## Related ADRs

* [ADR 0015](0015-adopt-explicit-aggregate-boundaries-and-selective-event-sourcing.md) — Selects `CertificationAuthority` as aggregate root with event sourcing and defines the ACL boundary. This ADR refines the identity, lifecycle, events, and POP rules that ADR 0015 left unspecified.
* [ADR 0014](0014-domain-purity-and-infrastructure-restructuring.md) — Domain purity intent. This ADR strengthens it by mandating serialization delegation for TBS DER and CSR parsing.
* [ADR 0006](0006-separate-kms-and-certificate-contexts-from-product-deployment.md) — Remains authoritative for upstream Key Management direction and independent deployability. This ADR's `CaKeyGenerationId` carries an ACL-owned opaque key reference consistent with ADR 0015's ACL rule.

## Related Requirements

This ADR marks no requirement complete. The following executable requirements are relevant inputs to phase 3 implementation:

* [CA hierarchy](../../features/x509/ca-hierarchy.feature)
* [Certificate issuance](../../features/x509/certificate-issuance.feature)
* [Certificate revocation](../../features/x509/certificate-revocation.feature)

## Evidence

### Snapshot

Evidence was gathered on 2026-08-01 at commit `6e065280f09f6d46181f80019635aed720eed367`:

* No `CaId`, `CaKeyGenerationId`, `CaStatus`, `CaCreated`, `CaActivated`, `CaInitialCertificateAttached`, or `CertificationAuthority` types exist in the codebase.
* The existing `CaHierarchy` record, `CaEntry` record, `IssuedCertificate` record, and `IssuanceService` class do not implement the identity, lifecycle, events, or POP rules selected here.
* `TbsCertificateDerBuilder` and `CsrParser` remain in domain code with hand-coded DER byte manipulation, violating serialization delegation.

> **Note (superseded by ADR 0020):** `TbsCertificateDerBuilder` was removed; issuance TBS DER is delegated to infrastructure adapters per ADR 0020.
* `trust-engine-x509-domain/pom.xml:20-24` depends directly on KMS domain, violating ADR 0015's ACL rule. This is an ADR 0015 phase-2 blocker that must be resolved before phase 3 implementation.

### Domain-expert audit

The identity, lifecycle, event, POP, and serialization decisions in this ADR were informed by a domain-expert audit of the planned `CertificationAuthority` aggregate. The audit identified the five blockers resolved here. No current implementation evidence exists for any of these decisions.
