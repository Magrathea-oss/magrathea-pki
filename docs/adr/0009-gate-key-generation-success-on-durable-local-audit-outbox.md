# ADR 0009 — Gate key-generation success on a durable local audit outbox

## Status

Accepted as an architectural decision.

Implementation status (checked 2026-07-14 at `ca6f67dc7123498bdd1cd8b5e2ce59abf786394f`): implemented and semantically validated for the currently supported restricted plaintext custody and restricted local-outbox slice, but not production-complete. `REQ-KMS-PLAINTEXT-CUSTODY-009` through `REQ-KMS-PLAINTEXT-CUSTODY-012` validate recovery, the three ordered durable admission commits, fail-closed `PENDING_AUDIT`, durable `ENABLED` activation, restart behavior, and read-only reconciliation. Operator disposition and repair commands remain absent.

`REQ-KMS-KEY-AUDIT-001` is `@implemented-and-validated` for the distinct creation-audit evidence contract: one non-secret durable local `KEY_CREATED` event is bound to the returned opaque handle, trusted caller input, and exact generation timestamp; its commit order and exact reopen are observed. It reuses the real ordered generation flow as evidence, but does not itself define or validate the provider-neutral generation result, lifecycle model, private-key custody, or recovery contract. Those remain the distinct responsibility of `REQ-KMS-KEY-LIFECYCLE-001` and `REQ-KMS-PLAINTEXT-CUSTODY-009` through `REQ-KMS-PLAINTEXT-CUSTODY-012`.

`REQ-KMS-KEY-AUDIT-005` is `@implemented-and-validated` only for this narrow mediated append verdict: `InternalKeyAuditPublisher` → `KeyDestructionAuditPort` → `RestrictedLocalKeyAuditOutboxAdapter` rejects reuse of a committed stable destruction-event identity with different content before selecting or setting the append position, writing, or forcing the outbox; it returns typed `AUDIT_EVENT_IDENTITY_CONFLICT`. Identical replay is a no-op, and the original bytes and event survive reopen. This is not evidence of filesystem tamper resistance, WORM behavior, external archival, or delivery assurance.

**Unresolved high-priority security-relevant PKI technical debt — status: `actionable`:** The caller identity is input supplied by a trusted inbound application context; this is not authentication, and no authentication adapter is validated. Key generation has no stable request/event identity or exact replay/result-lookup contract. The restricted local outbox is not WORM and lacks authenticated tamper evidence or cryptographic anchoring, protection against privileged filesystem mutation/deletion/truncation/rollback, external archival or delivery acknowledgement, retention/export, and compliance evidence. This debt remains unresolved; `REQ-KMS-KEY-AUDIT-001`, `REQ-KMS-KEY-AUDIT-005`, and local append behavior imply none of those assurances.

## Context

ADR 0007 keeps key generation behind provider-neutral KMS contracts and permits `PlainFileKeyStoreAdapter` only for explicitly selected development and bootstrap custody. ADR 0008 gives that adapter a separate recovery-index commit: after durable private-key publication, a checksummed custody-index record preserves the handle, public-key identity, and metadata across restart. That recovery index answers whether custody can reconstruct a key; it does not record the authenticated caller and is not security audit evidence.

The application emits `KEY_CREATED` through `KeyAuditPort`. The current implementation follows the three ordered durable admission commits validated by `REQ-KMS-PLAINTEXT-CUSTODY-010`: it commits custody and the recovery-index record as `PENDING_AUDIT`, commits the matching local outbox event for the same generated handle and caller, and then commits the lifecycle transition to `ENABLED` before releasing success. `REQ-KMS-PLAINTEXT-CUSTODY-011` and `REQ-KMS-PLAINTEXT-CUSTODY-012` validate that commit failures and restarts preserve a stranded key fail-closed as `PENDING_AUDIT`, visible only through read-only internal reconciliation.

Custody generation and local audit persistence are separate resources without one atomic transaction. Their order must therefore be explicit. A failure after custody and recovery-index commit can leave a recoverable key for which application success was never released. Human review approved a fail-closed admission state for this case: `PENDING_AUDIT` is distinct from `QUARANTINED`, remains unusable, and can be inspected only by internal reconciliation.

## Decision

### Ordered fail-closed admission and success boundary

The key-generation application flow uses three ordered durable commits and releases success only afterward:

1. Delegate provider-neutral generation to the selected custody port. After durable key-file publication, custody commits the recovery-index record with lifecycle state `PENDING_AUDIT` and forces it to durable storage.
2. Construct the corresponding `KEY_CREATED` event and commit it to the separate durable local audit outbox through the audit port.
3. After the matching outbox event is durably committed, append the recovery-index lifecycle transition for the same handle from `PENDING_AUDIT` to `ENABLED` and force it to durable storage.
4. Only after all three commits are established may the application release the successful generation result.

The application must not invoke the audit append before the `PENDING_AUDIT` custody/index result is committed, must not request the `ENABLED` transition before the matching outbox commit, and must not return, publish, cache, or otherwise expose a successful generation result before the `ENABLED` transition commits. An index, audit, lock, write, force, format, capacity, or transition refusal that prevents establishment of the required commit returns no application success.

This ordering does not make the resources atomic and does not roll back an earlier durable commit. It instead ensures that every key stranded before admission remains fail-closed. `QUARANTINED` is not used as a transactional intermediate state; it remains a future explicit operator or security disposition.

### Separate local outbox infrastructure

The local audit outbox is KMS infrastructure behind the provider-neutral audit port. It is physically and logically separate from private-key files and from the ADR 0008 custody metadata/recovery index. Neither store substitutes for the other, shares a record as a joint commit, or derives its commit status from the other store.

The initial local outbox is a versioned, append-only file of self-delimiting, checksummed frames. A file header or equivalent framing identifies the format and supported schema version. Each frame has an explicit bounded length, a versioned payload, and a SHA-256 checksum covering the stored framing, version, and payload while excluding only the checksum field itself. Variable-width fields are length-delimited and bounded. Unsupported versions, malformed lengths, checksum failures, or out-of-bound fields are rejected rather than guessed, skipped, or implicitly migrated.

The implementation must set and enforce finite maxima for the file header, frame, caller identity, correlation identity, and total local outbox capacity before allocating or appending. Reaching a bound refuses the append and therefore releases no application success. The concrete limits are implementation choices fixed by tests before the format is written.

A `KEY_CREATED` frame records at least:

* the stable event type `KEY_CREATED`;
* the exact provider-neutral opaque key handle returned by the committed custody stage;
* the authenticated caller identity supplied to the application command; and
* an event timestamp with lossless instant precision, using the operation timestamp already obtained from the injected application clock.

When an inbound correlation identity is already available to the application, the same frame also records it losslessly. This ADR does not require the application to fabricate a correlation identity or define a new authentication or tracing mechanism. The event never contains PKCS#8, a private key, seed material, secret provider state, or any other private-key material. Public-key bytes and complete custody metadata are not required in this initial event because the handle is the audit reference and the recovery index has a different purpose.

The checksum detects torn writes and accidental corruption. It is not a MAC, signature, hash-chain anchor, non-repudiation mechanism, or proof that an external audit system accepted the event.

For this protocol, a matching outbox event is a complete, checksum-valid, durably committed `KEY_CREATED` frame for the exact opaque handle returned by the `PENDING_AUDIT` custody commit and the authenticated caller and operation timestamp used by that generation attempt. When an inbound correlation identity exists, it must also match. This is sufficient to bind the current local commits, but it does not make ambiguous key-generation retries idempotent; stable generation request and event identifiers remain required future contracts. Destruction events separately use the stable destruction operation/event identity defined by ADR 0010; the implemented mediated append boundary treats identical content as a no-op and rejects different content under that identity without changing the durable outbox.

### Serialization and durable append

All initialization, validation, append-position selection, complete-frame write, and force operations are serialized by both an in-process lock and an exclusive operating-system file lock. The in-process lock prevents overlapping access within one runtime, including file-lock overlap behavior that is not a sufficient thread-level mutex. The file lock prevents cooperating processes from selecting the same append position or interleaving frames. The exclusive file lock is held from validation of the current append boundary through the complete frame write and successful file force.

A new outbox is created without replacement as a restricted owner-only regular file, without following symbolic links. Its complete versioned header is written and the file is forced, including metadata required for durability. The containing directory is then forced so the new directory entry is durable before the outbox is considered available. An existing outbox is opened without following symbolic links and validated before append.

Each event is assembled and bounded before the exclusive append section. Under both locks, infrastructure verifies the current valid append boundary, writes the entire frame, and forces the outbox file before reporting the event committed. A short write is completed explicitly or treated as failure; it is never a commit. Appending to an already durable file does not require a directory force because no directory entry changes. Any future implementation that creates, renames, replaces, rotates, or publishes an outbox artifact must force the affected file and then force the containing directory after the directory operation before treating that artifact as durable.

A final EOF inside the last declared frame is a possible torn append and is not a committed event; earlier complete checksum-valid frames remain readable. Malformed framing, unsupported schema, an invalid checksum on a complete frame, or corruption before a trailing incomplete frame causes fail-closed validation rather than scanning forward for plausible events. Ordinary append does not silently repair or truncate a torn tail. Repair and rotation require separately specified behavior.

### Pending-admission visibility and reconciliation

`PENDING_AUDIT` is durable and preserved across restart. A key in that state is omitted from ordinary key lists, denied to every direct client read, and denied to every cryptographic operation regardless of usage or caller. It is visible only through an internal reconciliation view. That view reports the pending key identity and whether a complete matching outbox event exists; it is not a client key-read path and exposes no private material.

Recovery and reconciliation do not infer or perform a state change. In particular, the system does not automatically activate a pending key when an event is found, automatically append or retry a missing event, move the key to `QUARANTINED`, or delete it. Operator workflows, authorization, idempotent retry, activation, quarantine, and deletion require later requirements and decisions. `QUARANTINED` remains reserved for a future operator or security disposition.

### Scope of audit assurance

A committed local frame establishes that the application placed the event durably in its local outbox before releasing success. The file remains mutable by a sufficiently privileged local actor and its checksum is unauthenticated. The local outbox is therefore not an external immutable or WORM audit archive, non-repudiation evidence, regulatory retention evidence, or compliance proof.

Delivery to an audit consumer, retry and acknowledgement semantics, deduplication, ordering across hosts, remote immutability, cryptographic anchoring, authenticated integrity, rollback detection, retention, rotation, backup, export, monitoring, and deletion policy are separate future concerns. This ADR makes no claim that local durability satisfies the broader scenarios in `features/kms/key-audit.feature`.

## Consequences

A caller cannot receive key-generation success unless the `PENDING_AUDIT` recovery-index record, matching local `KEY_CREATED` outbox event, and `ENABLED` recovery-index transition have crossed their ordered durability boundaries. The event identifies the committed key handle and caller without copying private material into audit infrastructure.

Generation incurs a serialized outbox write and force plus a later lifecycle-transition write and force. Lock contention and storage latency are part of the success path. Capacity, lock, filesystem, or force failures become application failures even though custody may already contain a durable, inaccessible key.

The crash windows have these outcomes:

* Before durable final key publication, no committed key exists and no success is released. A pending file or a final-path entry not yet made durable remains an incomplete, unusable publication artifact.
* After durable final key publication but before the initial index commit, the file is an unusable internal orphan with no reconstructed key identity; no success is released.
* After the `PENDING_AUDIT` index commit but before a matching outbox commit, including a refused or torn outbox append, recovery preserves `PENDING_AUDIT`; internal reconciliation reports that no matching event exists.
* After the matching outbox commit but before the `ENABLED` transition commit, including a refused or torn transition append, recovery preserves `PENDING_AUDIT`; internal reconciliation reports that the matching event exists.
* After the `ENABLED` transition commit but before response release or delivery, the key is durably admitted and the event is committed, but the caller may not know whether generation succeeded. This is an ambiguous outcome, not grounds for automatic quarantine, deletion, or a second generation. Future stable request IDs, stable event IDs, and idempotent retry/result lookup semantics are required to resolve it safely.
* After response delivery, all three durable commits exist and the caller has observed success.

At every boundary, only complete, valid, forced records count as committed; restart reproduces the last established state rather than inferring progress. The local outbox can survive process restart and safely distinguish complete frames from a trailing torn append. Its versioning and bounds make parsing deterministic, but future schema migration, repair, rotation, delivery, and retention policies remain necessary.

Local checksums and append-only application behavior improve failure detection but do not prevent privileged modification, truncation, rollback, or deletion. Operators and downstream documentation must not present this outbox as an immutable archive or compliance evidence.

## Alternatives Considered

Using the ADR 0008 custody recovery index as the `KEY_CREATED` audit record was rejected because it lacks caller attribution and has different recovery, access, integrity, and retention semantics.

Writing the audit event before custody generation was rejected because a failed or collided generation could leave a durable `KEY_CREATED` event for a handle that was never committed to custody.

Returning success after an asynchronous or in-memory audit enqueue was rejected because a process or host failure could lose the event after the caller had observed success, violating `REQ-KMS-PLAINTEXT-CUSTODY-010`.

Committing new keys directly as `ENABLED` before the outbox commit was rejected because an audit failure or crash would leave a usable key without the required event. Treating the outbox commit itself as activation was rejected because custody recovery needs an explicit durable admission state and must not infer lifecycle changes across stores.

Using `QUARANTINED` as the pre-audit state was rejected because incomplete admission is a transactional condition, while quarantine is a future deliberate operator or security disposition.

Combining custody files, recovery metadata, and audit records into one local format was rejected because it couples provider-specific recovery infrastructure to application audit semantics and still would not provide an atomic commit with every future custody provider.

Using only an in-process mutex was rejected because it cannot serialize cooperating processes. Using only a file lock was rejected because runtime overlap behavior does not provide the required thread-level critical section by itself. Both are required.

Treating a checksum-protected local append-only file as an immutable compliance archive was rejected because an unauthenticated local file cannot establish WORM retention, external custody, non-repudiation, rollback resistance, or regulatory compliance.

Blocking this local success boundary until an external audit archive exists was rejected because a durable local outbox can establish the required application commit point while delivery and stronger assurance are specified separately, without overstating what the local file proves.

## Unresolved Implementation Choices

The reserved outbox directory and filename, exact binary widths and magic value, schema version number, maximum frame/field/file sizes, file-lock acquisition timeout, file permission details beyond the required safe local boundary, and whether writing uses gathering I/O or a preassembled frame remain implementation choices. They must be fixed by tests before persistent data is written.

The correlation identity source and shape remain conditional on an existing inbound application context. Stable generation request identity, stable generation event identity, idempotent generation retry, and result lookup are unresolved and are required to handle a crash after `ENABLED` commits but before the caller observes the response. The stable destruction operation/event identity is implemented for the narrow ADR 0010 destruction path and does not supply these missing generation contracts.

Outbox repair, rotation, compaction, delivery, acknowledgements, deduplication, external anchoring, authenticated integrity, rollback detection, retention, backup, and compliance evidence need future requirements and decisions.

Internal reconciliation is read-only under this decision. Authorization and commands for event retry, activation, quarantine, deletion, orphan disposition, or repair remain unresolved. No automatic action is authorized. `QUARANTINED` remains a future explicit operator/security disposition.

## Evidence

Creation-audit implementation and semantic evidence was checked 2026-07-14 at repository HEAD `ca6f67dc7123498bdd1cd8b5e2ce59abf786394f`. Commit `3d057dd` bounds `REQ-KMS-KEY-AUDIT-001` to the local creation-evidence contract, commit `51aa412` adds its acceptance glue to the generalized `KmsKeyAuditCucumberTest` runner, and commit `ca6f67d` marks the requirement `@implemented-and-validated`. The glue exercises the real `GenerateKeyUseCase` with explicitly selected restricted `PlainFileKeyStoreAdapter` custody, `RestrictedLocalKeyAuditOutboxAdapter`, a fixed application clock, and durability observers that delegate to the real force boundary before recording observations.

The scenario validates the required evidence schema and binding: exactly one `KEY_CREATED` identifies the returned opaque `KeyHandle` and trusted caller input `certificate-service`, and `occurredAt` equals `KeyMetadata.createdAt` exactly. Freshly reopened custody snapshots and delegate-first durability observations establish durable key file plus `PENDING_AUDIT` index before the event, the event before durable `ENABLED`, and success afterward. The event record has no private/secret field, and neither textual private-key markers nor the generated PKCS#8 bytes occur in the raw outbox. A fresh outbox adapter yields the same event and byte-identical outbox. This is audit-evidence validation; the scenario observes the generation/lifecycle/custody stages but does not replace their separate requirements.

Fresh semantic replay at that HEAD used:

```text
mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsKeyAuditCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test
mvn -pl trust-engine-kms-acceptance-tests -am verify
```

The generalized audit runner passed 3/3 implemented scenarios and 48/48 hook-inclusive steps for `REQ-KMS-KEY-AUDIT-001`, `003`, and `005`. The five-project KMS reactor passed 44/44 Cucumber scenarios and 588/588 hook-inclusive steps, plus 21/21 JavaSpec examples. These counts were recalculated from the cited commands. The evidence does not validate caller authentication, a stable generation replay identity, direct or privileged filesystem tamper resistance, WORM behavior, authenticated tamper evidence, external archival/delivery, retention, or compliance.

Earlier audit-identity implementation remains attributable to commit `b2dabf69fac976f90e60bb3cb9baafb5dee2ee50`, which implements the mediated destruction-event identity check, typed conflict, identical-replay no-op, and reopen preservation; commit `10b058acb098250db8cbcbfe60fbc4df8b32211f` marks `REQ-KMS-KEY-AUDIT-005` `@implemented-and-validated`.

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md) establishes provider-neutral KMS custody and the restricted assurance scope of `PlainFileKeyStoreAdapter`.
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md) establishes the key-file-then-index recovery commit and explicitly separates that index from audit/outbox storage.
* [`REQ-KMS-PLAINTEXT-CUSTODY-010`](../../features/kms/restricted-plaintext-custody.feature) validates the three ordered durable admission commits: `PENDING_AUDIT` custody/index, matching `KEY_CREATED` outbox event, and durable `ENABLED` transition before success.
* [`REQ-KMS-PLAINTEXT-CUSTODY-011`](../../features/kms/restricted-plaintext-custody.feature) validates fail-closed `PENDING_AUDIT` behavior when either the matching outbox commit or later `ENABLED` transition fails.
* [`REQ-KMS-PLAINTEXT-CUSTODY-012`](../../features/kms/restricted-plaintext-custody.feature) validates fail-closed restart recovery and read-only reconciliation across the specified admission crash windows.
* [`REQ-KMS-KEY-LIFECYCLE-001`](../../features/kms/key-lifecycle.feature) validates the provider-neutral generation result and an in-memory audit-port call, but that evidence alone does not establish durable audit infrastructure.
* [`REQ-KMS-KEY-AUDIT-001`](../../features/kms/key-audit.feature) validates the creation-event schema, returned-handle/caller/timestamp binding, durable order, secrecy, and exact fresh reopen; it does not independently establish the generation, lifecycle, or custody contract.
* [`REQ-KMS-KEY-AUDIT-003`](../../features/kms/key-audit.feature) validates one durable local completed-destruction event with the required ordering and fields.
* [`REQ-KMS-KEY-AUDIT-005`](../../features/kms/key-audit.feature) validates only conflict rejection and identical-replay idempotency at the mediated local destruction-event append boundary, with byte and event preservation across reopen. Other KMS audit scenarios and all external/WORM assurance remain future concerns.

## Related Requirements

* `REQ-KMS-PLAINTEXT-CUSTODY-009` — restart recovery of completely published key identity; `@implemented-and-validated`.
* `REQ-KMS-PLAINTEXT-CUSTODY-010` — three-phase ordered durable key admission and success boundary; `@implemented-and-validated`.
* `REQ-KMS-PLAINTEXT-CUSTODY-011` — fail-closed `PENDING_AUDIT` behavior on required-commit failure; `@implemented-and-validated`.
* `REQ-KMS-PLAINTEXT-CUSTODY-012` — fail-closed crash recovery and read-only reconciliation during ordered admission; `@implemented-and-validated`.
* `REQ-KMS-KEY-LIFECYCLE-001` — provider-neutral key generation and non-durable audit-port behavior; `@implemented-and-validated`.
* `REQ-KMS-KEY-AUDIT-001` — narrow durable local `KEY_CREATED` evidence schema, binding, ordering, secrecy, and exact reopen; `@implemented-and-validated`. The trusted caller input is not authentication, and this requirement does not replace lifecycle or custody requirements.
* `REQ-KMS-KEY-AUDIT-003` — narrow durable local `KEY_DESTROYED` ordering and content; `@implemented-and-validated`.
* `REQ-KMS-KEY-AUDIT-005` — mediated conflicting destruction-event identity rejection, identical-replay no-op, and original byte/event preservation across reopen; `@implemented-and-validated`. No filesystem/WORM/external assurance is implied.

## Related ADRs

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md)
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md)
