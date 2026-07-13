# ADR 0010 — Establish terminal provider-neutral KMS key destruction

## Status

Accepted as an architectural decision.

Implementation status: not implemented. This ADR defines the design required before implementation of `REQ-KMS-KEY-LIFECYCLE-007`, `REQ-KMS-KEY-AUDIT-003`, provider-specific destruction, reconciliation, and retry behavior. Existing generation, read, list, disable, recovery-index, and local audit-outbox evidence does not establish any destruction behavior.

## Context

KMS consumers identify keys through provider-neutral opaque handles while custody providers control the material that makes those handles cryptographically useful. Destruction therefore needs one provider-neutral lifecycle meaning even though a plaintext file adapter, encrypted software store, PKCS#11 device, or later provider performs different deletion or zeroization mechanisms.

The existing lifecycle requirement says that destruction removes metadata access and invalidates the handle, but it does not define the durable intent, concurrency boundary, provider completion, terminal record, audit ordering, retries, or crash recovery needed to prevent use or resurrection. The existing audit requirement similarly does not establish when `KEY_DESTROYED` is true or how duplicate events are prevented.

This decision uses **logical cryptographic destruction**: terminal KMS non-usability plus completion of the selected provider's declared logical destruction scope. It does not use “destruction” as a claim that every physical or electronic trace has been sanitized. NIST SP 800-57 Part 1 Revision 5 uses the stronger meaning of removing all traces of secret or private key material and warns that ordinary deletion may not achieve it. NIST SP 800-88 Revision 2 separately explains why file deletion, host overwrite, storage abstraction, flash remapping and overprovisioning, and unmanaged copies do not prove media sanitization.

`PENDING_AUDIT` has an existing, distinct meaning: custody has a recoverable key whose ordered generation admission is incomplete. Recovery and read-only reconciliation are not authorized to activate, quarantine, or delete it. Destruction must preserve that boundary rather than turning incomplete admission into automatic cleanup.

## Decision

### Provider-neutral meaning and lifecycle

A successful destruction is terminal logical cryptographic destruction within the selected custody provider's explicitly declared scope. It establishes all of the following:

* the opaque handle can never again identify a live key or be admitted to a cryptographic operation;
* the provider has made every key-material object addressable within its declared logical custody scope permanently unavailable through its destruction contract;
* a durable `DESTROYED` tombstone permanently occupies the handle;
* exactly one durable `KEY_DESTROYED` event follows that tombstone; and
* the caller receives success only after the tombstone and event are durable.

This meaning is not physical media sanitization and does not imply that every historical or unmanaged copy is irrecoverable.

KMS uses internal `DESTROYING` and `DESTROYED` lifecycle records:

* `DESTROYING` is durable, irreversible destruction intent. Its commit is the linearization boundary after which no new read or cryptographic use may be admitted. It can advance only toward completion; it never returns to `ENABLED`, `DISABLED`, `PENDING_AUDIT`, or another live state.
* `DESTROYED` is a durable terminal tombstone, not ordinary live `KeyMetadata`. It permanently reserves the opaque handle and prevents handle allocation, recovery, replay, reconciliation, migration, or provider rediscovery from restoring a live key.

The stable destruction identity is allocated once for the accepted operation and durably recorded with `DESTROYING`. The same identity identifies every provider retry, the terminal result, and the `KEY_DESTROYED` event. It is never regenerated after a crash.

A tombstone retains only non-secret data needed for safety and accountability: the opaque handle, stable destruction operation/event identity, authorized caller and available request correlation, request and completion times, prior lifecycle state, provider identity or class, declared destruction scope, non-secret provider receipt/evidence, and result needed for idempotent replay. It contains no private key, secret key, seed, plaintext PKCS#8 value, provider secret, or credential.

A destroyed handle is permanently occupied even if tombstone retention outlives or differs from other metadata retention. Tombstone compaction, migration, backup, or restoration must preserve that permanent non-reuse property.

### Admission closure and operations already in flight

Destruction and every operation that can admit key use are coordinated per handle. Authorization and destructive serialization occur before committing intent. Under the same per-handle admission protocol, committing `DESTROYING` closes the new-use gate so that no read or cryptographic operation can be newly admitted after that durable boundary.

An operation admitted before the boundary may have acquired a descriptor, provider session, private-key object, lease, or other capability. Destruction must account for every such admission and either:

* wait until it has completed and released every usable capability; or
* cancel it through a provider mechanism that is proven to revoke the capability safely.

Provider destruction cannot begin while an earlier admitted operation can still use the private or secret key. Timeout, interruption, uncertain cancellation, or incomplete drain leaves the key in `DESTROYING`, returns no destruction success, and does not reopen admission.

The required concurrency invariant is fixed by this ADR. The concrete lock hierarchy, admission token or lease representation, drain ownership, cancellation capability, timeout policy, and behavior across multiple processes remain unresolved implementation choices and require executable concurrency and crash tests.

### Ordered destruction protocol

Normal client destruction may begin only for an authenticated and authorized request against a permitted live source state, initially `ENABLED` or `DISABLED`. The ordered protocol is:

1. Authenticate and authorize the caller, serialize destruction for the handle, allocate or recover its stable destruction operation/event identity, and durably commit `DESTROYING` with that identity.
2. At the same commit boundary, close new read and cryptographic-use admission; then drain or safely cancel every operation admitted before intent and close every remaining usable provider capability.
3. Invoke the selected custody provider's idempotent destruction operation with the handle and the same stable identity. The provider must return a non-secret receipt declaring what logical custody scope it made unavailable. A retry with the same identity must continue or recognize the same operation rather than create a second effect.
4. Only after provider-scoped destruction is established, durably commit one `DESTROYED` tombstone with the stable identity and provider receipt.
5. Only after the tombstone commit, durably append exactly one `KEY_DESTROYED` local audit/outbox event with that same identity. The event records at least the opaque handle, authorized caller, completion time, achieved provider-scoped assurance, and successful terminal outcome, and contains no private or secret material.
6. Release a successful destruction result only after both the tombstone and matching `KEY_DESTROYED` event are durably committed.

A request or intent event, if introduced later, is distinct from `KEY_DESTROYED`. No event may report `KEY_DESTROYED` before provider completion and the tombstone.

The durable event's uniqueness is by the stable destruction operation/event identity. Reconciliation and retry must find or append the one matching event idempotently; they must not append a second logical event. Later delivery infrastructure may require its own deduplication, but a duplicate delivery does not authorize a duplicate durable KMS event.

Failure after provider deletion cannot restore the key. Failure after the tombstone but before the outbox commit leaves a terminally destroyed key for which no success is returned; authorized reconciliation must finish the missing event with the original identity. Failure after the event commit but before response delivery is replayed as the original completed outcome and never repeats provider deletion, tombstone creation, or event append.

### Restricted plaintext custody

For `PlainFileKeyStoreAdapter`, provider-scoped completion is durable logical namespace removal of the one final PKCS#8 custody object bound to the handle. It occurs only after `DESTROYING` is durable and after earlier admitted uses have drained or been safely cancelled.

The adapter must:

1. resolve and validate the expected final handle path against the committed custody record without following symbolic links;
2. require the path to be the expected configured-owner regular file containing the final PKCS#8 object, using the existing custody identity and integrity checks rather than accepting a substituted path;
3. close every descriptor, parsed private-key object, and provider capability under its control and establish that no admitted private-key use remains;
4. unlink the final path without following or replacing a link; and
5. fsync the containing custody directory before reporting provider completion or permitting the `DESTROYED` tombstone to commit.

On an idempotent retry after unlink, an already absent expected path can establish the same completed provider effect only when durable `DESTROYING` with the same stable identity and the custody history bind that absence to the operation. Absence by itself is not proof of authorized destruction.

The append-only custody journal may retain earlier non-secret metadata and digest history. Its latest durable lifecycle record must nevertheless be the tombstone, and replay must exclude `DESTROYING` and `DESTROYED` handles from every live projection. Recovery must not accept `DESTROYED` while the expected private-key pathname remains present.

No overwrite pass is required. Unlink plus directory fsync proves only crash-durable namespace removal. This adapter makes no claim of overwrite effectiveness, SSD-cell erasure, filesystem-journal or copy-on-write removal, snapshot or backup deletion, media sanitization, NIST SP 800-88 clear/purge/destroy or cryptographic erase, NIST SP 800-57 removal of all traces, FIPS 140-3 validated zeroization, ETSI conformity, or forensic irrecoverability.

### Crash, restart, retry, and reconciliation

Only complete, valid, durably forced records establish progress. Recovery follows these outcomes:

* Before `DESTROYING` commits, the previous durable lifecycle state remains authoritative; no destruction event or success exists.
* After `DESTROYING` but before drain or provider completion, restart keeps the use gate closed and resumes drain and provider destruction with the same stable identity.
* During unlink before custody-directory fsync, restart may find the final path present or absent. The key remains `DESTROYING`; restricted custody idempotently re-establishes and verifies durable absence before a tombstone.
* After provider completion but before the tombstone commit, restart keeps the key `DESTROYING`, recognizes or repeats the provider operation with the same identity, and commits no event yet.
* After the tombstone but before `KEY_DESTROYED`, restart preserves terminal non-usability and authorized reconciliation appends the one missing event with the same identity. No success is reported until that commit exists.
* After `KEY_DESTROYED` but before response delivery, a retry associated with the same operation returns the original completed result and causes no additional provider effect, tombstone, or event.

Concurrent destroy requests serialize per handle. A request associated with the established stable operation observes its durable progress or original result. The external request identity, authorization rules for a different request that encounters `DESTROYING` or `DESTROYED`, and durable result-lookup contract remain to be specified; the system must not guess that two ambiguous requests are the same operation.

Recovery may resume a previously authorized, irreversible `DESTROYING` operation; this is completion of existing intent, not a new disposition. The exact reconciliation principal, authorization grant, command surface, ownership/lease model, and rules for appending a missing event remain unresolved. Until specified and validated, reconciliation must not expose private material or perform unrelated lifecycle changes.

### Visibility, retained material, and `PENDING_AUDIT`

Ordinary key lists omit `DESTROYING` and `DESTROYED`. Ordinary metadata reads and every cryptographic operation treat either state as unavailable. Restart preserves that behavior. Internal authorized lifecycle and reconciliation views may distinguish `DESTROYING`, `DESTROYED`, and unknown handles for recovery, audit, idempotency, and incident response.

Whether an external API deliberately collapses unknown and destroyed handles into one non-enumerating response or returns distinct typed results is a security and compatibility decision not made here. Either choice must preserve terminal non-usability and must not expose tombstone metadata through ordinary reads.

Non-secret historical metadata, audit records, the tombstone, public keys, and certificates may remain after destruction. Their retention does not make the destroyed private or secret key usable and must not reserve live-key APIs. Secret material must not be copied into these retained records.

A `PENDING_AUDIT` key is never automatically destroyed by recovery, startup cleanup, timeout, ordinary reconciliation, missing-event handling, or this protocol. Its future activation, quarantine, or destruction requires an explicit disposition command with specifically defined operator or security authorization. That future decision must also define how a stable destruction identity is admitted. Ordinary client destruction does not silently supply that disposition.

### Provider and operational scope

Every custody provider must declare the key-material objects and managed copies inside its destruction boundary, expose an idempotent destruction operation, and return evidence limited to the assurance actually achieved. KMS does not translate a provider receipt into a stronger physical-erasure, module-validation, regulatory, or conformity claim.

Snapshots, replicas, exports, escrow, archives, backups, crash dumps, swap, JVM heap remnants, storage journals, remapped cells, and other copies outside the declared provider scope remain governed by provider-specific and organizational disposition and media-sanitization policy. The inventory, ownership, retention, restoration controls, and destruction evidence for those copies remain unresolved; operators must not infer their deletion from KMS success.

## Consequences

The provider-neutral lifecycle has a stable terminal meaning across custody technologies while allowing each provider to state its actual assurance scope. A permanent tombstone protects against handle reuse, restart resurrection, stale provider rediscovery, and duplicate completion effects.

Destruction is an ordered multi-stage operation rather than a single delete call. Per-handle admission coordination, drain latency, provider calls, tombstone force, and outbox force are on the completion path. Failures after durable intent leave an unavailable `DESTROYING` key that requires safe forward reconciliation; they never reactivate it.

The tombstone-before-event ordering prevents a false completed-destruction event, but the lifecycle store and local outbox remain separate resources. They do not form an atomic transaction. A crash can leave a tombstone without its event, so idempotent authorized reconciliation is mandatory before success can be established.

The local outbox described by ADR 0009 is only a mutable, unauthenticated, checksummed local durability boundary. Exactly one local `KEY_DESTROYED` event is required, but this decision does not make the outbox WORM storage, establish delivery exactly once, prevent privileged rollback or deletion, or provide external audit acceptance, retention, non-repudiation, or compliance proof.

Restricted plaintext custody gains crash-durable path removal without an unsupported sanitization claim. Physical media and managed-copy disposition remain separate operational responsibilities.

## Alternatives Considered

Treating deletion of the provider object as the complete lifecycle decision was rejected because crashes, concurrent use, handle reuse, and stale recovery could make a deleted handle usable or resurrected without durable intent and a terminal tombstone.

Emitting `KEY_DESTROYED` before provider completion or before the tombstone was rejected because audit could assert a terminal outcome that had not occurred.

Returning success after the tombstone but before durable audit was rejected because the required completed lifecycle event could be lost after the caller observed success.

Rolling back to a live state after durable intent was rejected because provider deletion may already be partial or complete and cannot be safely reversed.

Automatically deleting `PENDING_AUDIT` keys was rejected because incomplete admission has no approved destruction disposition and existing recovery policy explicitly preserves it for future authorized handling.

Overwriting the restricted plaintext file before unlink was rejected as a required guarantee because journaling, copy-on-write, snapshots, virtual storage, SSD remapping, and overprovisioning prevent a reliable physical-erasure claim. Media sanitization belongs to a separate provider/device and operational policy.

Removing all metadata, audit history, public material, and the opaque handle was rejected because terminal non-reuse, idempotency, accountability, and later incident analysis require non-secret retained evidence.

Treating unknown and destroyed handles as necessarily identical or necessarily distinct external responses was deferred because enumeration resistance and client compatibility must be decided at the external API boundary without weakening internal lifecycle distinctions.

## Unresolved Implementation Gaps

All items below are `actionable` and remain not implemented unless another status is stated explicitly:

* **Concurrency lock and drain semantics:** define and validate the per-handle lock hierarchy, cross-process coordination, admission lease/token, in-flight operation census, safe cancellation capabilities, timeout behavior, crash ownership, and deadlock avoidance while preserving the durable-intent linearization boundary.
* **Stable request identity and result replay:** define the inbound idempotency key, its authorization and caller binding, operation-ID allocation/recovery, conflict behavior, durable result lookup, retention, and response after loss between event commit and delivery.
* **Cross-store tombstone/outbox gap:** implement idempotent event uniqueness and recovery across the separate lifecycle journal and local outbox without claiming an atomic transaction; test every force and crash window.
* **Reconciliation authorization:** define the exact principal, role, command, policy decision, lease/ownership, startup behavior, audit, and limits that authorize resuming `DESTROYING` or appending its missing event. No rule may authorize automatic destruction of `PENDING_AUDIT`.
* **Provider receipt and evidence schema:** define versioned bounded fields, provider and scope identities, completion evidence, error/unknown states, secrecy constraints, persistence, migration, and provider-specific assurance vocabulary without upgrading claims.
* **Unknown-versus-destroyed external response:** decide whether each external API collapses these outcomes to prevent handle enumeration or exposes distinct typed results; define status codes, retryability, authorization, and compatibility behavior.
* **Managed copies and backups:** inventory provider-managed and operator-managed replicas, exports, snapshots, escrow, archives, and backups; define restoration guards, disposition authority, media-specific sanitization, retention, and evidence. This is partly `out-of-scope` for the restricted adapter but remains required for any stronger destruction claim.
* **Outbox limitations:** add stable event identity and idempotent lookup/append for `KEY_DESTROYED`; define repair, rotation, rollback detection, authenticated integrity, delivery, consumer deduplication, acknowledgement, retention, backup, external immutability, and monitoring. ADR 0009's current local checksummed file does not provide these properties.
* **Persistent lifecycle format:** define the versioned `DESTROYING` and tombstone frames, bounds, checksums or stronger integrity, sequence validation, force points, migration, compaction that preserves handle non-reuse, and recovery from corrupt or torn records.
* **Restricted-provider deletion details:** define race-resistant path APIs, validation against the committed PKCS#8 digest and identity, descriptor/private-object tracking, absent-path retry proof, directory-handle lifetime, error mapping, and executable crash tests.

## Evidence

Research status: design research, reviewed 2026-07-13 against repository snapshot `cf46498` (`cf46498fae1547efeacb1a3a17b8e5f6b1e8a8cf`). The canonical research note is `/home/paperboy/.llm-wiki/wiki/analyses/kms-key-destruction-semantics-for-restricted-plaintext-custody.md`. It is decision input, not implementation or semantic-validation evidence.

Authoritative and technical sources reviewed through the cited research:

* [NIST SP 800-57 Part 1 Revision 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) defines key lifecycle and the stronger all-traces destruction meaning while allowing selected non-secret lifecycle metadata to remain for audit.
* [NIST SP 800-88 Revision 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final) defines media sanitization and the limits of deletion, overwrite, storage abstraction, flash handling, cryptographic erase, and incomplete copy scope.
* [NIST SP 800-57 Part 2 Revision 1](https://csrc.nist.gov/pubs/sp/800/57/pt2/r1/final) places authorization, copy inventory, backup, archive, audit, and organizational disposition in key-management policy and practice.
* [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final) applies zeroization assurance to a validated cryptographic module and evaluated configuration; it does not validate application file deletion.
* [Linux `unlink(2)`](https://man7.org/linux/man-pages/man2/unlink.2.html) establishes that removing a pathname does not end access through an existing open descriptor.
* [Linux `fsync(2)`](https://man7.org/linux/man-pages/man2/fsync.2.html) establishes that the containing directory must be fsynced for directory-entry durability.
* [ETSI EN 319 401 V3.2.1](https://www.etsi.org/deliver/etsi_en/319400_319499/319401/03.02.01_60/en_319401v030201p.pdf) addresses trust-service key destruction, copies, media, logging, and retained evidence; it does not confer conformity on restricted plaintext custody.
* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md) establishes provider-neutral KMS custody and the restricted development/bootstrap scope of `PlainFileKeyStoreAdapter`.
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md) establishes the append-only custody recovery journal and fail-closed lifecycle replay.
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md) establishes the separate local outbox durability boundary and its limitations.
* [`REQ-KMS-KEY-LIFECYCLE-007`](../../features/kms/key-lifecycle.feature) and [`REQ-KMS-KEY-AUDIT-003`](../../features/kms/key-audit.feature) remain `@not-implemented`; their current text does not yet express all invariants accepted here.
* [Restricted plaintext custody requirements](../../features/kms/restricted-plaintext-custody.feature) establish durable custody, `PENDING_AUDIT`, and read-only reconciliation behavior but contain no implemented destruction scenario.

## Related Requirements

* `REQ-KMS-KEY-LIFECYCLE-007` — terminal key destruction; `@not-implemented` and under-specified relative to this decision.
* `REQ-KMS-KEY-AUDIT-003` — completed destruction audit event; `@not-implemented` and under-specified relative to this decision.
* `REQ-KMS-PLAINTEXT-CUSTODY-009` through `REQ-KMS-PLAINTEXT-CUSTODY-012` — current recovery, ordered admission, and `PENDING_AUDIT` behavior; implemented evidence does not cover destruction.
* Future restricted-plaintext destruction, crash recovery, idempotency, and assurance non-claim requirements — not yet present and not implemented.

## Related ADRs

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md)
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md)
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md)
