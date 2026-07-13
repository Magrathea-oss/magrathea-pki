# ADR 0009 — Gate key-generation success on a durable local audit outbox

## Status

Accepted as an architectural decision.

Implementation status: not implemented. `REQ-KMS-PLAINTEXT-CUSTODY-010` remains `@not-implemented`. This ADR defines the local durability boundary required before the application releases key-generation success; it does not claim that durable audit delivery, an immutable audit archive, or reconciliation behavior exists.

## Context

ADR 0007 keeps key generation behind provider-neutral KMS contracts and permits `PlainFileKeyStoreAdapter` only for explicitly selected development and bootstrap custody. ADR 0008 gives that adapter a separate recovery-index commit: after durable private-key publication, a checksummed custody-index record preserves the handle, public-key identity, and metadata across restart. That recovery index answers whether custody can reconstruct a key; it does not record the authenticated caller and is not security audit evidence.

The existing application contract emits `KEY_CREATED` through `KeyAuditPort`, but its acceptance-test recording adapter is not durable. `REQ-KMS-PLAINTEXT-CUSTODY-010` requires the success response to be released only after the same generated handle and caller are durably recorded. A process crash, concurrent append, or filesystem write failure must not allow an in-memory audit call to be treated as that durable outcome.

Custody generation and local audit persistence are separate resources without one atomic transaction. Their order must therefore be explicit. A failure after custody and recovery-index commit can leave a recoverable key for which application success was never released. The proposed lifecycle, quarantine, usability, and reconciliation semantics for that state belong to `REQ-KMS-PLAINTEXT-CUSTODY-011`, which remains unresolved.

## Decision

### Ordered application success boundary

The key-generation application flow uses two ordered durable stages:

1. Delegate provider-neutral generation to the selected custody port and require that custody's own publication and recovery-index commit have completed. For restricted plaintext custody, this is the ADR 0008 key-file-then-index durability boundary.
2. Construct the corresponding `KEY_CREATED` event and commit it to a separate durable local audit outbox through the audit port.
3. Release the application success result only after the audit outbox append has been forced to durable storage and reported committed.

The application must not invoke the audit append before custody returns its committed provider-neutral result. It must not return, publish, cache, or otherwise expose a successful generation result between the two commits. An audit append refusal, lock failure, short or failed write, force failure, format/capacity refusal, or any other outcome that cannot establish the outbox commit returns no application success.

This ordering does not make the two resources atomic and does not erase a custody commit when the later audit commit fails. It defines only the externally observable success boundary required by `REQ-KMS-PLAINTEXT-CUSTODY-010`. Classification and handling of a key left after the second stage fails are deliberately not decided here.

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

### Serialization and durable append

All initialization, validation, append-position selection, complete-frame write, and force operations are serialized by both an in-process lock and an exclusive operating-system file lock. The in-process lock prevents overlapping access within one runtime, including file-lock overlap behavior that is not a sufficient thread-level mutex. The file lock prevents cooperating processes from selecting the same append position or interleaving frames. The exclusive file lock is held from validation of the current append boundary through the complete frame write and successful file force.

A new outbox is created without replacement as a restricted owner-only regular file, without following symbolic links. Its complete versioned header is written and the file is forced, including metadata required for durability. The containing directory is then forced so the new directory entry is durable before the outbox is considered available. An existing outbox is opened without following symbolic links and validated before append.

Each event is assembled and bounded before the exclusive append section. Under both locks, infrastructure verifies the current valid append boundary, writes the entire frame, and forces the outbox file before reporting the event committed. A short write is completed explicitly or treated as failure; it is never a commit. Appending to an already durable file does not require a directory force because no directory entry changes. Any future implementation that creates, renames, replaces, rotates, or publishes an outbox artifact must force the affected file and then force the containing directory after the directory operation before treating that artifact as durable.

A final EOF inside the last declared frame is a possible torn append and is not a committed event; earlier complete checksum-valid frames remain readable. Malformed framing, unsupported schema, an invalid checksum on a complete frame, or corruption before a trailing incomplete frame causes fail-closed validation rather than scanning forward for plausible events. Ordinary append does not silently repair or truncate a torn tail. Repair and rotation require separately specified behavior.

### Scope of audit assurance

A committed local frame establishes that the application placed the event durably in its local outbox before releasing success. The file remains mutable by a sufficiently privileged local actor and its checksum is unauthenticated. The local outbox is therefore not an external immutable or WORM audit archive, non-repudiation evidence, regulatory retention evidence, or compliance proof.

Delivery to an audit consumer, retry and acknowledgement semantics, deduplication, ordering across hosts, remote immutability, cryptographic anchoring, authenticated integrity, rollback detection, retention, rotation, backup, export, monitoring, and deletion policy are separate future concerns. This ADR makes no claim that local durability satisfies the broader scenarios in `features/kms/key-audit.feature`.

## Consequences

A caller cannot receive key-generation success unless both custody recovery and the matching local `KEY_CREATED` outbox event have crossed their ordered durability boundaries. The event identifies the committed key handle and caller without copying private material into audit infrastructure.

Generation incurs another serialized write and file force after the custody/index force operations. Lock contention and storage latency are part of the success path. Capacity, lock, filesystem, or force failures become application failures even though custody may already contain a durable key.

The local outbox can survive process restart and safely distinguish complete frames from a trailing torn append. Its versioning and bounds make parsing deterministic, but future schema migration, repair, rotation, delivery, and retention policies remain necessary.

A crash or failure between the custody-index commit and outbox commit can leave a recoverable key with no application success. A crash after durable outbox commit but before response delivery can also leave a committed event although the caller did not observe success. Idempotent request handling and controlled reconciliation may need correlation identity and event identity, but their behavior is not established by this ADR.

Local checksums and append-only application behavior improve failure detection but do not prevent privileged modification, truncation, rollback, or deletion. Operators and downstream documentation must not present this outbox as an immutable archive or compliance evidence.

## Alternatives Considered

Using the ADR 0008 custody recovery index as the `KEY_CREATED` audit record was rejected because it lacks caller attribution and has different recovery, access, integrity, and retention semantics.

Writing the audit event before custody generation was rejected because a failed or collided generation could leave a durable `KEY_CREATED` event for a handle that was never committed to custody.

Returning success after an asynchronous or in-memory audit enqueue was rejected because a process or host failure could lose the event after the caller had observed success, violating `REQ-KMS-PLAINTEXT-CUSTODY-010`.

Combining custody files, recovery metadata, and audit records into one local format was rejected because it couples provider-specific recovery infrastructure to application audit semantics and still would not provide an atomic commit with every future custody provider.

Using only an in-process mutex was rejected because it cannot serialize cooperating processes. Using only a file lock was rejected because runtime overlap behavior does not provide the required thread-level critical section by itself. Both are required.

Treating a checksum-protected local append-only file as an immutable compliance archive was rejected because an unauthenticated local file cannot establish WORM retention, external custody, non-repudiation, rollback resistance, or regulatory compliance.

Blocking this local success boundary until an external audit archive exists was rejected because a durable local outbox can establish the required application commit point while delivery and stronger assurance are specified separately, without overstating what the local file proves.

## Unresolved Implementation Choices

The reserved outbox directory and filename, exact binary widths and magic value, schema version number, maximum frame/field/file sizes, file-lock acquisition timeout, file permission details beyond the required safe local boundary, and whether writing uses gathering I/O or a preassembled frame remain implementation choices. They must be fixed by tests before persistent data is written.

The correlation identity source and shape remain conditional on an existing inbound application context. A future event identity and idempotency policy may be needed for delivery and ambiguous caller retries; this ADR does not invent those contracts.

Outbox repair, rotation, compaction, delivery, acknowledgements, deduplication, external anchoring, authenticated integrity, rollback detection, retention, backup, and compliance evidence need future requirements and decisions.

The lifecycle state, visibility, cryptographic usability, quarantine, operator workflow, deletion, retry, and reconciliation of a custody-committed key after audit append failure remain unresolved under `REQ-KMS-PLAINTEXT-CUSTODY-011`. No `QUARANTINED` behavior is accepted or implied by this ADR.

## Evidence

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md) establishes provider-neutral KMS custody and the restricted assurance scope of `PlainFileKeyStoreAdapter`.
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md) establishes the key-file-then-index recovery commit and explicitly separates that index from audit/outbox storage.
* [`REQ-KMS-PLAINTEXT-CUSTODY-010`](../../features/kms/restricted-plaintext-custody.feature) requires the same handle and authenticated caller in a durable `KEY_CREATED` audit/outbox record and permits success only after custody and audit outcomes are committed. It remains `@not-implemented` at the time of this decision.
* [`REQ-KMS-KEY-LIFECYCLE-001`](../../features/kms/key-lifecycle.feature) validates the provider-neutral generation result and an in-memory audit-port call, but that evidence does not establish durable audit infrastructure.
* [KMS audit requirements](../../features/kms/key-audit.feature) describe broader append-only audit behavior; those scenarios remain future concerns and are not claimed as implemented by this ADR.

## Related Requirements

* `REQ-KMS-PLAINTEXT-CUSTODY-009` — durable restricted-custody recovery index; `@implemented-and-validated` and the first commit stage used by this decision.
* `REQ-KMS-PLAINTEXT-CUSTODY-010` — durable local `KEY_CREATED` outbox before application success; `@not-implemented`.
* `REQ-KMS-PLAINTEXT-CUSTODY-011` — proposed controlled state after audit failure; unresolved, `@not-implemented`, and `@needs-review`.
* `REQ-KMS-KEY-LIFECYCLE-001` — provider-neutral key generation and non-durable audit-port behavior; `@implemented-and-validated`.

## Related ADRs

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md)
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md)
