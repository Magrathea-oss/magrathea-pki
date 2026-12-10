# ADR 0015 — Adopt explicit aggregate boundaries and selective event sourcing

## Status

Accepted.

Decision lifecycle status: `Accepted` on 2026-08-01.

Implementation and recovery status (checked 2026-08-01 at repository snapshot `6e065280f09f6d46181f80019635aed720eed367`): `@partial` and not semantically validated. Existing code supplies useful domain types and historical behavior, but the aggregate roots and persistence boundaries selected here are not present. The current KMS acceptance-test source does not compile, and the current X.509 acceptance run is red. None of the phased recovery gates in this ADR is claimed complete. Historical validation recorded by earlier ADRs remains historical evidence at its stated commit; it is not current validation for this snapshot.

Current implementation reconciliation (2026-10-24): ADR 0015 remains accepted, but its implementation is still `@partial`. The source-dependency criterion in phase 2 now passes: production Key Management modules do not import PKI/X.509 types, the X.509 domain has no KMS dependency or KMS type imports, and `pki_domain_acl`/`kms_domain_acl` plus PKI command-reference checks pass (`ArchitectureRulesTest` 95/95 in the latest full root run; see receipts `BL-PKI-M2-ADR0015-CONTEXT-DEPENDENCY-RECONCILIATION-20261024-001` and `BL-PKI-M2-X509-ISSUANCE-APPLICATION-PORTS-20261024-001`). This does not complete phase 2 as a whole or prove an operational PKI-owned ACL: `trust-engine-x509-application/pom.xml` still declares a KMS-application dependency with no production-source imports, and actual opaque-key resolution/provider integration remain absent. Aggregate roots, event-store contracts, durable migrations, and the other phased recovery gates remain incomplete; no event-sourcing or production-readiness claim follows.

## Context

The repository has domain types for certificate profiles, CA hierarchy operations, certificate issuance and revocation, key metadata, signing recovery, and audit records. It does not yet express the command-side model through stable aggregate roots. Several artifacts currently called repositories, journals, events, or hierarchies also serve materially different purposes without an explicit classification of their authority and replay semantics.

This matters for both consistency and recovery. Event sourcing can preserve governance-heavy lifecycle history and rebuild deterministic read models, but it does not make external cryptographic side effects atomic. A write-ahead log can make one operation recoverable and idempotent, but it is not the source of truth for an aggregate. Audit evidence supports review and assurance, but must not be replayed as commands. A transactional outbox supports reliable delivery, but is not the business state authority.

The logical context model also needs one stable vocabulary. [ADR 0006](0006-separate-kms-and-certificate-contexts-from-product-deployment.md) established the correct upstream dependency direction and kept product deployment separate from domain boundaries, but classified X.509, SSH, and CVC as three downstream bounded contexts. This decision retains protocol specialization while defining one downstream PKI bounded context.

The current baseline cannot support an implementation-complete claim. Fresh retained Maven output at the snapshot above reports:

* KMS acceptance-test compilation stops at [`KmsAuditedSignContentSteps.java`](../../trust-engine-kms-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/kms/KmsAuditedSignContentSteps.java), line 264, with `')' or ',' expected`;
* the X.509 acceptance module reports 73 tests, 8 failures, 17 errors, and 4 skipped; and
* the KMS and X.509 domain test runs are green at 98/98 and 190/190 respectively, which does not establish a green acceptance baseline or validate the architecture selected here.

## Decision

### Exactly two bounded contexts and one explicit ACL

The logical architecture has exactly two bounded contexts:

1. **Key Management** is the upstream context. It owns `ManagedKey`, provider-neutral key lifecycle and capability semantics, custody integration, and cryptographic-operation boundaries. HSM, PKCS #11, TPM, software custody, and provider-specific mechanisms remain internal Key Management concerns.
2. **PKI** is the downstream context. It owns certification authorities, certificate profiles, certificate issuance and revocation semantics, protocol documents, publication, and status projections. X.509, SSH, and CVC are protocol-specific subdomains/modules inside PKI, not additional bounded contexts.

PKI depends on Key Management only through an explicit **PKI-to-Key-Management anti-corruption layer (ACL)** owned by PKI. The ACL translates PKI intent, identities, errors, and results to and from provider-neutral Key Management contracts. Key Management must not import PKI types or protocol vocabulary, and PKI must not bypass the ACL to invoke a custody device or provider adapter.

A PKI aggregate stores only an ACL-owned opaque Key Management key reference. It stores no Key Management domain object, provider handle, slot/session/mechanism identity, key material, or custody-specific data. The ACL resolves that opaque reference when a PKI use case requests a Key Management capability.

This decision **partially supersedes ADR 0006** only for bounded-context count and classification: its separate X.509, SSH, and CVC downstream contexts are replaced by one downstream PKI context containing those protocol subdomains. ADR 0006 remains authoritative for the upstream Key Management dependency direction, independent deployability, KMS-only access to custody devices, and the rule that co-location or product packaging does not redefine logical boundaries.

### Aggregate roots, immutable documents, and projections

Aggregate roots are final immutable classes with final state, defensive copies where needed, and behavior that returns a new state and domain events rather than exposing mutation. Aggregate roots are not Java records.

Java records are reserved for IDs, value objects, events, commands, snapshots, and projections. A record must still protect array and collection state; record syntax alone does not establish immutability.

The command-side boundaries are:

| Context | Boundary | Classification and ownership |
|---|---|---|
| PKI | `CertificationAuthority` | Aggregate root and final immutable class. It owns a stable `CaId`, parent relationship where applicable, CA lifecycle and policy-relevant state, the active CA certificate-document reference, and only the ACL-owned opaque Key Management key reference. |
| PKI | `Certificate` | Aggregate root and final immutable class. Its stable identity is the issuer `CaId` plus certificate serial number. It owns immutable issuance facts and, when required, its revocation lifecycle; it references but is not the signed-certificate artifact. |
| PKI | `CertificateProfileLifecycle` | Aggregate root and final immutable class for the governed profile-registry lifecycle around immutable profile revisions. The immutable certificate-profile document is not the lifecycle aggregate. |
| Key Management | `ManagedKey` | Aggregate root and final immutable class. It owns a stable `ManagedKeyId` and provider-neutral metadata lifecycle. It never contains key material. |

The following classifications are normative:

* `CaHierarchy` is a rebuildable projection over `CertificationAuthority` state, not an aggregate root and not an aggregate state store.
* CRL and OCSP state are rebuildable projections over certificate and CA facts. Their signed wire artifacts are generated by specialized infrastructure adapters; neither CRL nor OCSP is an event-sourced aggregate.
* A CSR is a final immutable protocol-document class, not a record. A specialized infrastructure adapter parses its wire format; application/domain behavior admits and validates the resulting structured intent. It is not an aggregate, event stream, or mutable request entity.
* The signed-certificate artifact is a final immutable protocol-document class, not a record. It is distinct from the `Certificate` aggregate, and its DER/PEM representation is produced and consumed outside the domain.
* Deployment-policy snapshots remain immutable snapshots/documents. They are not aggregate event streams.

### Selective event-sourcing scope

Event sourcing is selected only where event history is the justified state authority.

**Strongest fit — use event sourcing:**

* `CertificationAuthority`, because CA creation, parent relationships, activation, renewal, rollover, suspension, retirement, and governance history require ordered lifecycle evidence and projection rebuilding.
* `CertificateProfileLifecycle`, because governed registration, approval, activation, deprecation, revocation, archival, alias movement, and publication history are low-throughput, versioned, and projection-oriented. Immutable profile content remains content-addressed and separate.

**Conditional fit — use event sourcing only when accepted lifecycle, history, or replay requirements justify it:**

* the `Certificate` revocation lifecycle, when requirements include such behavior as hold, release, reason changes, supersession, time-travel queries, or deterministic replay. A signed certificate artifact remains immutable regardless of this choice;
* `ManagedKey` metadata lifecycle, when requirements need authoritative transition history and replay beyond a current-state model. External custody/provider side effects still require explicit orchestration and an outbox or WAL as appropriate; event sourcing does not make those effects atomic.

**Explicitly excluded from event sourcing:**

* key material;
* signing operations;
* encryption or decryption operations;
* nonce allocation;
* audit evidence;
* CRL or OCSP projections and wire artifacts;
* CSR documents;
* signed-certificate artifact bytes; and
* deployment snapshots.

Those exclusions do not prohibit durable records. They require the record to use the persistence pattern matching its authority and recovery purpose.

### Distinct persistence patterns

A type name ending in `Event`, an append-only file, or a replay API does not by itself make a store an aggregate event store.

| Pattern | Authority | Purpose | Replay semantics |
|---|---|---|---|
| **Aggregate event store** | Source of truth for one aggregate's lifecycle state | Persist immutable domain facts in a versioned per-aggregate stream and enforce optimistic concurrency | Replays the ordered stream through a pure domain fold to reconstruct the aggregate; it can rebuild projections without invoking external operations |
| **Write-ahead log (WAL)** | Source of truth for the recorded progress and exact result of one operation protocol, not for aggregate state | Establish crash recovery, idempotency, at-most-once provider admission, and exact terminal-result retention | Reconciles incomplete protocol stages or returns the exact retained result; it must not be folded into `ManagedKey`, `Certificate`, or `CertificationAuthority` state |
| **Audit-evidence store** | Authoritative evidence for the assertions it records, but never the business-state authority | Retain reviewable security, actor, intent, outcome, and integrity evidence under evidence-specific access and retention rules | Supports verification, review, export, and evidence delivery; replay must not re-execute commands or rebuild aggregate state |
| **Transactional outbox** | Authoritative backlog of messages awaiting acknowledged delivery; the originating aggregate/store remains the business authority | Atomically record publication intent with a state change, then deliver at least once to another boundary | Redelivers idempotently until acknowledged and may advance delivery checkpoints; it does not reconstruct the originating aggregate |

An audit outbox can combine a local audit-evidence record with pending delivery state, but those responsibilities remain explicit. The external audit-evidence destination, not a delivery cursor alone, governs long-term evidence authority and retention.

### ADR 0011 signing journal classification

The encrypted signing result journal selected by [ADR 0011](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md) is an **encrypted WAL, idempotency store, and exact-result replay store**. It is not event sourcing.

Its `SigningOperationId` identifies an operation protocol, not an aggregate. Reservation, intent binding, provider-admission boundary, exact terminal result, uncertainty recovery, and exact response replay remain valid specialist requirements from ADR 0011. The separate audit store retains reviewable intent and outcome evidence. Neither store reconstructs `ManagedKey` state, and signing operations remain outside the event-sourcing scope.

Current class and module names containing `EventSourcingSigningResultJournal` or `journal-es` do not alter this classification. Recovery must preserve existing ciphertext and exact-result semantics as WAL data; it must not reinterpret those frames as aggregate domain events.

### Event-sourced aggregate contract

Every selected event-sourced aggregate follows these rules:

* Domain behavior is expressed as a pure decision function and a pure fold. Given the same identity, initial state, and ordered domain events, the fold returns the same immutable aggregate state or the same typed domain error.
* A fold performs no I/O, clock access, random generation, provider access, publication, serialization, or subscription. Event IDs, time, and other nondeterministic inputs are admitted through commands or application services before events are created.
* Domain events and persisted event envelopes are distinct contracts. Domain events express business facts; an infrastructure serializer owns envelope encoding, schema versioning, storage metadata, and upcasting.
* Each aggregate has its own stream, identified by aggregate type and stable aggregate ID. Events from different aggregate instances are not interleaved into one aggregate stream merely to obtain global order.
* Each loaded aggregate carries a stream version. Append requires the caller's expected version and uses compare-and-swap semantics. A concurrent append with a different current version fails with a typed concurrency result; it is never silently overwritten or merged.
* A Git-backed adapter under ADR 0002 must map aggregate expected-version semantics explicitly. An expected Git head is an infrastructure concurrency token and does not replace the domain-visible aggregate version.
* Projections are deterministic, idempotent, disposable, and rebuildable from authoritative streams. Projection checkpoints and caches are not aggregate authority.
* Event-store snapshots, if later justified strictly as performance caches, are validated against stream identity/version and can be discarded. They do not turn deployment snapshots into event sourcing.
* Cross-aggregate and external-provider workflows use application orchestration, process managers, WALs, and transactional outboxes as appropriate. A local event-store transaction must not be presented as atomicity with an HSM, filesystem, network, or external audit destination.

### Reactive cardinality and domain purity

Repository and gateway ports live in the application boundary and expose natural cardinality:

* `Mono<T>` represents zero or one result, including a single append acknowledgement, lookup, or command outcome;
* `Flux<T>` represents zero to many results, including an aggregate event stream or projection query; and
* a blanket `Flux` return rule is not used for operations whose contract is naturally zero or one. Both `Mono` and `Flux` participate in Reactive Streams demand and cancellation.

Application chains must compose publishers end to end. They must not call `block()`, `blockLast()`, `subscribe()`, `Future.get()`, or an equivalent blocking bridge. Infrastructure adapters must expose completion through the returned publisher rather than starting an internal subscription. Spring WebFlux or another explicit inbound runtime boundary is the subscriber.

The domain contains no `byte[]`, `ByteBuffer`, `DataBuffer`, Reactor type, serializer, parser, cryptographic provider API, file API, or wire-format construction. Domain IDs, value objects, commands, events, and aggregate state remain structured and serialization-free. DER/BER, JSON, YAML, PEM, HTML, and other serialized forms are delegated through application ports to specialized infrastructure adapters using an appropriate maintained library. This strengthens the purity direction in [ADR 0014](0014-domain-purity-and-infrastructure-restructuring.md).

The blanket reactive repository rule currently written in [`AGENTS.md`](../../AGENTS.md) is superseded by this ADR where it requires `Flux` for every cardinality or states that `Mono` lacks backpressure. Updating that policy is a later owned documentation task and is not implementation evidence for this ADR.

## Phased Recovery Plan

The phases are ordered. Existing code may overlap a later phase, but no phase is complete until its stated gate has current evidence, and a later phase is not promoted while an earlier gate remains red.

| Phase | Scope | Gate and required evidence |
|---|---|---|
| **1. Restore a green baseline and honest declared statuses** | Repair the KMS acceptance-test compilation failure; classify every current X.509 failure/error; either supply the required production behavior and semantic validation or change unsupported Gherkin status tags to an honest declared status. Preserve meaningful RED requirements rather than weakening assertions. | A pinned commit, clean worktree, successful `mvn test-compile -DskipTests`, successful affected domain and acceptance suites, and a status audit showing that every `@implemented-and-validated` declaration has current semantic evidence. The full reactor result and any remaining typed stops are recorded. |
| **2. Establish ubiquitous language and the context map** | Define the two contexts, PKI protocol subdomains, ownership of IDs and terms, upstream/downstream direction, ACL translations, and external-system boundaries. Remove ambiguous use of journal, event, audit, snapshot, certificate, and key-handle terminology from target designs. | Reviewed glossary/context-map evidence; architecture tests or dependency scans showing Key Management imports no PKI type and PKI aggregate source imports no Key Management domain type; linked Gherkin and ADR traceability for each proposed aggregate behavior. |
| **3. Introduce PKI roots** | Admit one pure-domain behavior slice at a time for final immutable `CertificationAuthority` and `Certificate` roots, stable IDs, invariants, lifecycle decisions, and pure folds. Establish `CertificateProfileLifecycle` as the governed lifecycle boundary. Reclassify `CaHierarchy`, CRL, and OCSP as projections and CSR/signed certificate as immutable documents. | Meaningful JavaSpec RED-to-GREEN evidence traced to approved requirements; deterministic fold/replay tests including invalid order/version cases; no persistence, serialization, Reactor, key material, or ACL implementation in the domain. No acceptance completion claim until use cases and adapters exist. |
| **4. Introduce Key Management roots** | Admit `ManagedKey` as a final immutable provider-neutral root with stable identity and metadata lifecycle. Define the ACL-facing opaque reference mapping without exposing material or provider details. Decide through requirements whether metadata event sourcing is justified. | JavaSpec RED-to-GREEN evidence for identity, lifecycle, capability, and invalid transitions; dependency checks showing no PKI vocabulary and no key material/serialization/reactive types in the root; explicit evidence that conditional event sourcing was either justified or declined. |
| **5. Define application and repository ports** | Add use cases and separate ports for aggregate event stores, WAL, audit evidence, outbox delivery, projections, documents, and the PKI-to-Key-Management ACL. Use expected-version append and natural Reactor cardinality. | Port contract tests and architecture checks distinguish all four persistence patterns; `Mono` is used for 0..1 and `Flux` for 0..N; application source contains no `block()`, `subscribe()`, `Future.get()`, filesystem/provider access, or serialization. Gherkin scenarios validate one coherent application behavior per slice. |
| **6. Implement infrastructure adapters** | Implement event-store adapters, the encrypted signing WAL, audit-evidence/outbox adapters, projection stores, and ACL/provider adapters behind the ports. Enforce bounds, complete writes, force ordering, exclusive ownership/locking where required, expected-version CAS, corruption fail-closed behavior, and idempotent projection updates. | Concurrency, crash-window, torn-write, force-failure, lock-contention, capacity, corruption, retained-key, and exact-result replay tests pass at the appropriate adapter boundary. Projection rebuilds match live projections. No adapter is promoted on an in-memory-only acceptance substitute where durable behavior is claimed. |
| **7. Extract serialization** | Remove byte arrays, manual DER/BER tags, hand-built JSON/YAML/PEM, parsers, hashes, and wire encoders from domain/application code. Introduce specialized serializer/parser adapters and document models/references at explicit ports. | Source/architecture scans show no `byte[]`, Reactor, parser, serializer, `ByteBuffer`, `DataBuffer`, or provider API in domain source; every serialized-output path delegates to an adapter using the approved library; domain and acceptance suites remain green. Any temporary manual site is explicitly identified under the repository serialization-delegation policy and is not promoted. |
| **8. Establish the end-to-end reactive chain** | Compose inbound adapter → application use case → ACL/repository/outbox adapters → response without manual subscriptions or blocking bridges. Preserve cancellation, errors, backpressure, transaction boundaries, and exact response-release rules. | Step-level integration and Cucumber evidence traverse real application and infrastructure boundaries; BlockHound or equivalent checks and source scans find no `block()`, `blockLast()`, internal `subscribe()`, `Future.get()`, or hidden whole-file bridge in production chains; only the runtime boundary subscribes. |
| **9. Complete migration and evidence gates** | Define versioned migration from current state stores and WAL files, projection rebuild/cutover, backup and rollback, compatibility, retention, and observability. Preserve ADR 0011 WAL ciphertext/result semantics; do not relabel it as aggregate history. Refresh mutable ADR/ARC42 implementation evidence and requirement statuses only after validation. | Rehearsed migration on representative non-production data; before/after identity and stream-version reconciliation; byte-exact WAL replay checks; deterministic projection comparison; rollback rehearsal; security review for keys/evidence; full semantic validation at a pinned commit. Production or completion status is not declared without these artifacts. |

## Consequences

Positive consequences:

* Aggregate invariants and ownership become explicit before persistence technology is selected.
* PKI protocol specialization remains available without multiplying bounded-context translations.
* Event sourcing is concentrated on governance-heavy lifecycle state with clear replay value.
* Signing recovery, audit evidence, and message delivery retain their specialist semantics instead of being treated as interchangeable event logs.
* Pure folds, per-aggregate streams, expected-version append, and rebuildable projections provide deterministic recovery and explicit concurrency failure.
* Natural Reactor cardinality makes port contracts clearer and removes artificial list/`Flux` conversions for single results.

Negative consequences and trade-offs:

* ADR 0006 terminology, context diagrams, module descriptions, repository policy, and the ARC42 index require later updates by their owning agents; this ADR does not perform those updates.
* Introducing roots and ACL-owned references requires migration from current `CaHierarchy`, `IssuedCertificate`, `KeyMetadata`, and direct cross-context key-handle usage.
* Event schemas, upcasters, stream migrations, projection rebuilds, optimistic-concurrency handling, and operational tooling add cost for the two strongest-fit lifecycle areas.
* Conditional candidates require an explicit requirement decision; teams cannot infer event sourcing from an append-only implementation or an `Event` suffix.
* The current red baseline and journal defects block any present-tense production or recovery-complete claim.

## Alternatives Considered

**Retain X.509, SSH, and CVC as separate downstream bounded contexts** was not selected. Their protocol models remain separate PKI subdomains/modules, while one PKI context owns certificate/credential semantics and one ACL translates to upstream Key Management.

**Use event sourcing for every durable fact** was not selected. Key material, cryptographic operations, nonce allocation, audit evidence, protocol documents, status artifacts, and deployment snapshots have different authority, confidentiality, throughput, or replay semantics.

**Treat the ADR 0011 signing journal as an event store** was not selected. It records recoverable operation protocol stages and exact encrypted terminal results; it cannot fold an aggregate and must never re-execute signing during replay.

**Use `CaHierarchy` as the CA aggregate root** was not selected. A hierarchy is a query shape spanning multiple independently versioned certification authorities and is therefore a projection.

**Use records for aggregate roots and wire documents** was not selected. Records remain useful for the constrained categories named above, while final immutable classes make aggregate and document boundaries explicit and prevent record syntax from being mistaken for aggregate semantics.

**Require `Flux` from every repository operation** was not selected. Cardinality is part of the contract: zero-or-one operations use `Mono`, and zero-to-many operations use `Flux`.

## Evidence

### Snapshot and validation evidence

Evidence was re-read on 2026-08-01 at commit `6e065280f09f6d46181f80019635aed720eed367`:

* `mvn test-compile -DskipTests` — `BUILD FAILURE` in the KMS acceptance module with one compilation error at [`KmsAuditedSignContentSteps.java`](../../trust-engine-kms-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/kms/KmsAuditedSignContentSteps.java), line 264. The retained output finished at `2026-08-01T03:50:02+02:00`.
* `mvn -pl trust-engine-x509-acceptance-tests -am test` — `BUILD FAILURE`, 73 tests, 8 failures, 17 errors, and 4 skipped. The retained output finished at `2026-08-01T03:52:39+02:00`. Relevant stable sources include the [X.509 acceptance POM](../../trust-engine-x509-acceptance-tests/pom.xml), [profile-integrity runner](../../trust-engine-x509-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/x509/X509CertificateProfileIntegrityCucumberTest.java), [subject-profile taxonomy runner](../../trust-engine-x509-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/x509/X509SubjectPublicKeyProfileTaxonomyCucumberTest.java), and [deployment-policy runner](../../trust-engine-x509-acceptance-tests/src/test/java/com/magrathea/trustengine/apiadapter/x509/deployment/policy/X509DeploymentPolicySnapshotsCucumberTest.java).
* `mvn -pl trust-engine-kms-domain test` — 98/98 tests passed.
* `mvn -pl trust-engine-x509-domain test` — 190/190 tests passed.

The retained logs and Maven `target` reports are local ignored build outputs, not durable repository evidence. These results therefore establish the observed snapshot only and must be rerun and retained through the phase gates.

Current target roots are absent by exact source-name scan. Existing nearby types demonstrate the migration boundary: [`CaHierarchy`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/ca/hierarchy/CaHierarchy.java) is currently a record, [`CertificateSigningRequest`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/certificate/csr/CertificateSigningRequest.java) and [`IssuedCertificate`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/certificate/issuance/IssuedCertificate.java) are records, and [`KeyMetadata`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/key/KeyMetadata.java) is not a `ManagedKey` root. This is implementation inventory, not evidence that the target aggregate model exists.

### Current signing-journal defects

The following observations are factual at the checked snapshot:

* [`SigningResultJournalRepository`](../../trust-engine-kms-repository/src/main/java/com/magrathea/trustengine/application/kms/signing/journal/SigningResultJournalRepository.java) and [`EventSourcingSigningResultJournal`](../../trust-engine-kms-journal-es/src/main/java/com/magrathea/trustengine/infrastructure/kms/journal/EventSourcingSigningResultJournal.java) have no aggregate fold, stream version, or expected-version/compare-and-swap append contract.
* [`JournalOpReserve`](../../trust-engine-kms-journal-es/src/main/java/com/magrathea/trustengine/infrastructure/kms/journal/ops/JournalOpReserve.java), [`JournalOpCommit`](../../trust-engine-kms-journal-es/src/main/java/com/magrathea/trustengine/infrastructure/kms/journal/ops/JournalOpCommit.java), and [`JournalOpQuery`](../../trust-engine-kms-journal-es/src/main/java/com/magrathea/trustengine/infrastructure/kms/journal/ops/JournalOpQuery.java) call `Future.get()` on `AsynchronousFileChannel` operations. Scheduling that blocking call on `boundedElastic` does not make the file operation non-blocking.
* [`JournalOpInit`](../../trust-engine-kms-journal-es/src/main/java/com/magrathea/trustengine/infrastructure/kms/journal/ops/JournalOpInit.java) starts an internal `subscribe()` for directory force instead of composing its completion into initialization.
* [`EventSourcingSigningResultJournalAdapter`](../../trust-engine-kms-journal-es/src/main/java/com/magrathea/trustengine/infrastructure/kms/journal/EventSourcingSigningResultJournalAdapter.java) uses `blockLast()`, `collectList()`, and `block()` as production blocking bridges.
* `JournalOpQuery` repeatedly allocates a buffer for the complete file size and reads the whole journal before answering a query.
* `JournalOpQuery` catches `Exception` and silently skips malformed or authentication-failing frames, permitting scan-forward behavior instead of failing closed on corruption.
* A [`FileChannelDurability`](../../trust-engine-kms-journal-es/src/main/java/com/magrathea/trustengine/infrastructure/kms/journal/durability/FileChannelDurability.java) utility exists, but reserve and commit append paths do not force their frames. The supplied `maxJournalBytes` is retained by initialization but not enforced by reserve/commit, and the module has no exclusive process-lock/CAS append boundary. Force, lock, and capacity controls are therefore missing from the operative append protocol.
* `EventSourcingSigningResultJournal` and `JournalOpQuery` synthesize event-shaped return values rather than replaying an authoritative domain stream: they attempt reserved events with a null binding, substitute `Instant.now()`, and reuse terminal commitments as reservation or intent commitments. [`SigningJournalEvent`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/signing/journal/SigningJournalEvent.java) itself rejects a null binding, exposing the inconsistency.

Representative current domain serialization and byte-array sites, already within ADR 0014's purity scope, include [`AuditEnvelope`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/encryption/AuditEnvelope.java), [`CsrParser`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/certificate/csr/CsrParser.java), and [`TbsCertificateDerBuilder`](../../trust-engine-x509-domain/src/main/java/com/magrathea/trustengine/x509/certificate/issuance/TbsCertificateDerBuilder.java). Their presence is evidence that the phase-7 gate is open, not an implementation-complete serialization boundary.

> **Note (superseded by ADR 0020):** `TbsCertificateDerBuilder` was removed; issuance TBS DER is delegated to infrastructure adapters per ADR 0020.

[ARC42 chapter 9](../arc42/09-architecture-decisions.adoc) was re-read for this decision. Its implementation summaries cite earlier commits and are `needs-review` against the current red snapshot. Updating that index belongs to the ARC42 owner and is deliberately outside this ADR artifact.

## Related Requirements

This ADR marks no requirement complete. The following executable requirements are relevant inputs to later slices, and their declared implementation statuses must be revalidated during phase 1:

* [Certificate-profile lifecycle](../../features/x509/certificate-profile-lifecycle.feature)
* [CA hierarchy](../../features/x509/ca-hierarchy.feature)
* [CSR handling](../../features/x509/csr-handling.feature)
* [Certificate issuance](../../features/x509/certificate-issuance.feature)
* [Certificate revocation](../../features/x509/certificate-revocation.feature)
* [Deployment-policy snapshots](../../features/x509/deployment-policy-snapshots.feature)
* [KMS key lifecycle](../../features/kms/key-lifecycle.feature)
* [KMS key signing](../../features/kms/key-signing.feature)
* [KMS key audit](../../features/kms/key-audit.feature)

## Related ADRs

* [ADR 0002 — Use a Git-backed governed event store for certificate profile registry lifecycle](0002-use-git-backed-governed-event-store-for-certificate-profile-lifecycle.md) remains authoritative for a governed, replaceable, low-throughput Git infrastructure option and immutable publication. This ADR refines it by selecting `CertificateProfileLifecycle` as a strongest-fit event-sourced boundary and supersedes any interpretation that an event envelope, Git expected head, or append-only history is sufficient without a pure fold, aggregate stream version, and expected-version append.
* [ADR 0006 — Separate KMS and certificate bounded contexts from product deployment](0006-separate-kms-and-certificate-contexts-from-product-deployment.md) is partially superseded for bounded-context count as described above. Its upstream direction, custody-device boundary, independent deployment, and deployment-versus-domain distinction remain in force.
* [ADR 0011 — Establish durable audited KMS content signing and exact result replay](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md) retains its accepted protocol semantics. This ADR classifies its encrypted result journal as a WAL/idempotency/exact-result replay store and keeps its audit evidence separate; current implementation evidence requires revalidation after recovery.
* [ADR 0014 — Enforce domain purity and restructure infrastructure](0014-domain-purity-and-infrastructure-restructuring.md) remains accepted for its purity intent. This ADR adds the missing aggregate and persistence boundaries, strengthens the domain prohibition on bytes/Reactor/serialization, and supplies the controlling recovery order where sequencing overlaps. ADR 0014's statement that no implementation work had begun is `needs-review` because later restructuring commits exist, while its success gates are not established at the checked snapshot.
