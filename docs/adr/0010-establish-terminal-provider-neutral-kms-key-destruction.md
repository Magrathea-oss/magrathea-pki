# ADR 0010 — Establish terminal provider-neutral KMS key destruction

## Status

Accepted as an architectural decision.

Implementation status (destruction, destruction-audit, and audit-identity evidence checked 2026-07-14; KMS signing evidence checked 2026-07-14): terminal logical destruction is implemented and semantically validated for the restricted plaintext provider by `REQ-KMS-KEY-LIFECYCLE-007` and `REQ-KMS-PLAINTEXT-CUSTODY-013` through `REQ-KMS-PLAINTEXT-CUSTODY-016`. The supported slice includes durable `DESTROYING` and `DESTROYED` transitions; a stable typed `DestructionOperationId`; in-process per-handle admission closure and drain; validated no-follow unlink plus custody-directory fsync; permanent handle non-reuse; tombstone-before-one-local-`KEY_DESTROYED` ordering; authorized recovery across all five specified post-intent crash windows; exact completed-result replay bound to caller, handle, and operation identity with typed conflicts and fresh authorization for a fresh operation; durable non-secret replay data; and a typed bounded `DestructionAssuranceReport` with explicit standards, forensic, storage-copy, and memory non-claims plus operator guidance.

The validated destruction slice remains restricted rather than production-complete. Cross-process drain, external immutable audit, actual media sanitization and managed-copy lifecycle or disposition processes, API/server exposure and authentication or authorization adapters, and encrypted-software and HSM-backed custody remain absent. Provider-neutral signing requirements `REQ-KMS-SIGNING-001` through `007` are now separately `@implemented-and-validated` through 9/9 executable examples and 102/102 steps. Original-content `signContent`/`verifyContent` retain exactly-once SHA-256-with-ECDSA semantics, DER ECDSA-Sig-Value, typed usage/lifecycle denials before provider invocation, and `VALID`/`INVALID`; the lifecycle evidence includes `DESTROYING`. Separate `signPrehashed` binds SHA-256 to exactly 32 digest bytes, delegates unchanged to raw JCA `NONEwithECDSA` without rehashing, returns DER, and rejects wrong length with a typed error before provider access. Prehashed usage and lifecycle denial branches are not separately acceptance-validated. This signing evidence does not broaden destruction assurance. `REQ-KMS-KEY-AUDIT-003` is `@implemented-and-validated` for its narrow scenario: exactly one durable local `KEY_DESTROYED` event after provider-scoped destruction and the durable terminal tombstone, with the required non-secret handle, caller, operation identity, assurance, successful outcome, completion timestamp, and timestamp ordering. This local scenario does not establish the broader KMS audit feature, external immutable/WORM archival or delivery, production readiness, or compliance. No physical- or media-sanitization, standards-conformity, or forensic-irrecoverability claim is made.

`REQ-KMS-KEY-AUDIT-005` is separately `@implemented-and-validated` only for the mediated append path `InternalKeyAuditPublisher` → `KeyDestructionAuditPort` → `RestrictedLocalKeyAuditOutboxAdapter`. Reusing a committed stable destruction-event identity with different content is rejected before selecting or setting the append position, writing, or forcing the outbox and returns typed `AUDIT_EVENT_IDENTITY_CONFLICT`; identical replay is a no-op; and the original bytes and event survive reopen. This narrow result does not establish filesystem mutation resistance, WORM storage, external archival, or delivery assurance.

**Unresolved high-priority security-relevant PKI technical debt — status: `actionable`:** The restricted local outbox is not WORM and lacks authenticated tamper evidence/cryptographic anchoring, protection against privileged filesystem mutation/deletion/truncation/rollback, external archival/delivery acknowledgement, retention/export, and compliance evidence. This debt remains unresolved; neither `REQ-KMS-KEY-AUDIT-005` nor the local append behavior implies otherwise.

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

A tombstone retains only non-secret data needed for safety and accountability: the opaque handle, stable destruction operation/event identity, original authorized caller, request and completion times, prior and terminal lifecycle states, provider identity, declared assurance scope and bounded assurance report, and the metadata needed to reconstruct the completed result. The restricted implementation durably records the caller/handle/operation binding and exact result fields and reconstructs the typed result and report after restart; transport network request identities are deliberately excluded from that binding. The tombstone and replay result contain no private key, secret key, seed, plaintext PKCS#8 value, provider secret, credential, or other secret-key bytes.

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

Only complete, valid, durably forced records establish progress. Before `DESTROYING` commits, the previous durable lifecycle state remains authoritative and no destruction event or success exists. Once intent is durable, restart never reopens the key and authorized recovery continues with the same operation identity.

The restricted implementation supports and semantically validates these five post-intent recovery paths:

1. **Before private-key unlink:** recovery re-closes in-process admission, resumes provider destruction with the established identity, durably removes the path, then commits the tombstone and event.
2. **After unlink but before custody-directory fsync:** the durable `DESTROYING` identity and custody history authorize absent-path recognition; recovery re-fsyncs the directory before committing the tombstone.
3. **After directory fsync but before tombstone fsync:** recovery recognizes the absent path, re-establishes directory durability, commits the one tombstone, then commits the event.
4. **After tombstone fsync but before audit fsync:** recovery recognizes the terminal tombstone without repeating provider deletion or tombstone creation and appends the one missing matching `KEY_DESTROYED` event.
5. **After audit fsync but before response delivery:** recovery recognizes both durable terminal records and reconstructs the original completed result without another provider, tombstone, or event effect.

All five paths keep ordinary and cryptographic use closed after restart, preserve only `DESTROYING` or `DESTROYED`, establish durable path absence before the tombstone, and release no success before the tombstone and matching event exist. Recovery requires an authenticated recovery identity and an injected `KeyDestructionRecoveryAuthorizationPort`; the concrete external principal, policy, server command surface, and cross-process ownership or lease model remain outside the implemented slice.

Completed replay is looked up by `DestructionOperationId` and succeeds only when its durable caller and `KeyHandle` also match. It returns the exact original non-secret `DestroyKeyResult` reconstructed from the tombstone, independent of changing network request IDs. A handle mismatch raises typed `DestructionOperationBindingConflictException`; a caller mismatch raises its typed `DestructionCallerBindingConflictException` subtype. Missing matching durable `KEY_DESTROYED` evidence raises typed `DestructionReplayUnavailableException` and ordinary replay does not repair that evidence. A fresh operation identity is not treated as replay: the caller is freshly authorized before the destroyed handle is rejected with `KeyAlreadyDestroyedException`.

Concurrent destroy requests serialize per handle within one process. Recovery may resume a previously authorized, irreversible `DESTROYING` operation; this is completion of existing intent, not a new disposition. It does not authorize automatic destruction of `PENDING_AUDIT`, expose private material, or perform unrelated lifecycle changes.

### Visibility, retained material, and `PENDING_AUDIT`

Ordinary key lists omit `DESTROYING` and `DESTROYED`. Ordinary metadata reads and every cryptographic operation treat either state as unavailable. Restart preserves that behavior. Internal authorized lifecycle and reconciliation views may distinguish `DESTROYING`, `DESTROYED`, and unknown handles for recovery, audit, idempotency, and incident response.

Whether an external API deliberately collapses unknown and destroyed handles into one non-enumerating response or returns distinct typed results is a security and compatibility decision not made here. Either choice must preserve terminal non-usability and must not expose tombstone metadata through ordinary reads.

Non-secret historical metadata, audit records, the tombstone, public keys, and certificates may remain after destruction. Their retention does not make the destroyed private or secret key usable and must not reserve live-key APIs. Secret material must not be copied into these retained records.

A `PENDING_AUDIT` key is never automatically destroyed by recovery, startup cleanup, timeout, ordinary reconciliation, missing-event handling, or this protocol. Its future activation, quarantine, or destruction requires an explicit disposition command with specifically defined operator or security authorization. That future decision must also define how a stable destruction identity is admitted. Ordinary client destruction does not silently supply that disposition.

### Provider and operational scope

Every custody provider must declare the key-material objects and managed copies inside its destruction boundary, expose an idempotent destruction operation, and return evidence limited to the assurance actually achieved. KMS does not translate a provider receipt into a stronger physical-erasure, module-validation, regulatory, or conformity claim.

For completed restricted plaintext destruction, the provider receipt, terminal tombstone, and exact replay result carry a typed, non-secret `DestructionAssuranceReport`. Its achieved values are bounded to logical KMS destruction, unlink of the final restricted plaintext PKCS#8 provider pathname, and custody-directory fsync. Its explicit typed non-claims cover NIST SP 800-88 clear, purge, destroy, and cryptographic erase; NIST SP 800-57 removal of all physical or electronic traces; FIPS 140-3 validated zeroization; ETSI conformity; forensic irrecoverability; and removal from filesystem journals, remapped or overprovisioned cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory. Typed guidance directs operators to separate media-sanitization and managed-copy disposition policies while expressly not claiming that either policy or process exists.

Snapshots, replicas, exports, escrow, archives, backups, crash dumps, swap, JVM heap remnants, storage journals, remapped cells, and other copies outside the declared provider scope remain governed by provider-specific and organizational disposition and media-sanitization policy. The inventory, ownership, retention, restoration controls, actual sanitization, and destruction evidence for those copies remain unresolved; operators must not infer their deletion from KMS success.

## Consequences

The provider-neutral lifecycle has a stable terminal meaning across custody technologies while allowing each provider to state its actual assurance scope. A permanent tombstone protects against handle reuse, restart resurrection, stale provider rediscovery, and duplicate completion effects.

Destruction is an ordered multi-stage operation rather than a single delete call. Per-handle admission coordination, drain latency, provider calls, tombstone force, and outbox force are on the completion path. Failures after durable intent leave an unavailable `DESTROYING` key that requires safe forward reconciliation; they never reactivate it.

The tombstone-before-event ordering prevents a false completed-destruction event, but the lifecycle store and local outbox remain separate resources. They do not form an atomic transaction. A crash can leave a tombstone without its event, so idempotent authorized reconciliation is mandatory before success can be established.

The local outbox described by ADR 0009 is only a mutable, unauthenticated, checksummed local durability boundary. Exactly one local `KEY_DESTROYED` event is required. The implemented mediated append boundary makes identical destruction-event replay a no-op and rejects different content under the same stable identity without positioning, writing, forcing, or changing the original durable event, but this does not make the outbox WORM storage, establish delivery exactly once, prevent privileged filesystem mutation, deletion, truncation, or rollback, or provide external audit acceptance, retention, export, non-repudiation, or compliance proof.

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

`REQ-KMS-PLAINTEXT-CUSTODY-014`, `REQ-KMS-PLAINTEXT-CUSTODY-015`, and `REQ-KMS-PLAINTEXT-CUSTODY-016` are implemented and semantically validated for the restricted plaintext slice. Unless stated otherwise, the remaining gaps are `actionable`:

* **Concurrency beyond one process:** admission closure and draining remain in-process. Cross-process coordination, a durable admission lease/token and census, safe cancellation capabilities, timeout behavior, crash ownership, and deadlock avoidance remain unimplemented.
* **External authorization and API/server behavior:** recovery and fresh destruction expose authorization ports, but there is no external server, authenticated command adapter, concrete reconciliation principal or role policy, cross-process recovery ownership, status-code mapping, or validated unknown-versus-destroyed response contract. The supported application behavior does not establish a production authorization deployment.
* **Actual sanitization and managed-copy lifecycle:** unlink and directory fsync are not sanitization. Provider-managed and operator-managed replicas, exports, snapshots, escrow, archives, backups, journals, remapped cells, swap, dumps, and memory still need inventory, ownership, retention, restoration guards, disposition authority, actual media-specific sanitization, process execution, and independently retained evidence. The report supplies non-claims and guidance; it does not implement or prove those lifecycle and disposition processes.
* **External immutable audit — high-priority security-relevant PKI technical debt (`actionable`):** the local outbox supports one ordered event, authorized missing-event recovery, exact replay verification, and mediated stable-identity conflict rejection, but remains mutable, unauthenticated local storage. `REQ-KMS-KEY-AUDIT-003` and `REQ-KMS-KEY-AUDIT-005` validate only those narrow local scenarios. Authenticated tamper evidence and cryptographic anchoring, external immutable/WORM retention, protection against privileged filesystem mutation/deletion/truncation/rollback, archival and delivery acknowledgement, consumer deduplication, monitoring, retention/export, non-repudiation, broader KMS audit behavior, and compliance evidence or acceptance remain unimplemented.
* **Other custody providers and assurance profiles:** encrypted-software custody and HSM/PKCS#11-backed destruction are unimplemented. Their provider-specific idempotency, managed-copy boundaries, receipts, assurance vocabularies, evidence migration, and any validated zeroization or module claims remain undefined; HSM support must not be inferred from the restricted plaintext report.
* **Persistent lifecycle evolution:** bounded checksummed `DESTROYING` and `DESTROYED` frames and permanent journal reservation exist, including durable restricted replay fields. Format migration, compaction that preserves permanent non-reuse, stronger integrity, and a complete corrupt/torn-record operations policy remain open.
* **Signing beyond the validated slices:** `REQ-KMS-SIGNING-001` through `005` validate provider-neutral original-content signing and verification, including pre-provider lifecycle denial for `DESTROYING`; `006` and `007` validate SHA-256-bound exactly-32-byte prehashed success and typed wrong-length rejection before provider access. Broader malformed-signature/input coverage, separately acceptance-validated prehashed lifecycle or usage denial, PKCS#11/HSM signing, external API/authentication/authorization, signing audit, deployed end-to-end behavior, compliance, and production operation remain unimplemented or unvalidated.

## Evidence

Historical destruction-core implementation evidence was checked 2026-07-13 against repository snapshot `0da62fa` (`0da62fabadbea8fc543459db034a188a7db43500`). The ordered terminal core and restricted unlink durability are established by `cb55017`, `195995e`, `0f392e2`, and `be96e5e`. Commit `28fdd5f` implements authorized recovery across the five destruction crash windows and `66926e0` marks `REQ-KMS-PLAINTEXT-CUSTODY-014` validated. Commit `2080ad8` defines exact replay binding, `eb7da6a` implements durable caller/handle/operation-bound replay and typed conflicts, and `7fb529b` marks `REQ-KMS-PLAINTEXT-CUSTODY-015` validated. Commit `538e671` implements the typed bounded assurance report and `0da62fa` marks `REQ-KMS-PLAINTEXT-CUSTODY-016` validated.

Fresh semantic replay on 2026-07-13 used:

```text
mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=RestrictedPlaintextCustodyCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test
```

The reactor passed. The runner exercised the five `REQ-KMS-PLAINTEXT-CUSTODY-014` crash-window examples, the `015` exact replay/conflict/fresh-authorization scenario, and the `016` bounded assurance/non-claim scenario. Current feature status is authoritative for scope: restricted-custody `013` through `016` are `@implemented-and-validated`.

Destruction-audit evidence was checked 2026-07-14. Commit `2dba4c4f918f2c29c4f774c523c088e6bb671939` implements the dedicated `REQ-KMS-KEY-AUDIT-003` acceptance glue and the required durable outcome field; its semantic validation passed 1 scenario and 17 steps. Commit `df3afcff666e68fc8d0a84fa4f047925bc8677ba` marks the requirement `@implemented-and-validated`. The authoritative scenario validates exactly one durable local `KEY_DESTROYED` event identifying the opaque handle, authorized caller, stable destruction operation identity, achieved provider-scoped assurance, completion timestamp, and successful terminal outcome; absence of private or secret material; durable provider-destruction then tombstone then event ordering; and event time after `KEY_CREATED`. This evidence does not validate other scenarios in the KMS audit feature, external immutable/WORM archival or delivery, production operation, or compliance.

Audit-identity implementation evidence was checked 2026-07-14 at `10b058acb098250db8cbcbfe60fbc4df8b32211f`; C4-only commit `baad6ebdb2bc14e3faa768aa90132fa783623f1c` sits immediately above that implementation evidence and immediately below this ADR refresh. Commit `b2dabf69fac976f90e60bb3cb9baafb5dee2ee50` implements the mediated `InternalKeyAuditPublisher` → `KeyDestructionAuditPort` → `RestrictedLocalKeyAuditOutboxAdapter` path, typed `AUDIT_EVENT_IDENTITY_CONFLICT`, conflict-before-append behavior, identical-replay no-op, and reopen preservation. Commit `10b058acb098250db8cbcbfe60fbc4df8b32211f` marks `REQ-KMS-KEY-AUDIT-005` `@implemented-and-validated`.

Fresh generalized audit replay was checked 2026-07-14 at `ca6f67dc7123498bdd1cd8b5e2ce59abf786394f` with:

```text
mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsKeyAuditCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test
mvn -pl trust-engine-kms-acceptance-tests -am verify
```

The generalized runner passed 3/3 implemented key-audit scenarios and 48/48 hook-inclusive steps for `REQ-KMS-KEY-AUDIT-001`, `003`, and `005`. The five-project KMS reactor passed 44/44 Cucumber scenarios and 588/588 hook-inclusive steps, plus 21/21 JavaSpec examples. These recalculated counts replace the stale pre-generalization runner reference; they do not broaden the dedicated destruction and identity-conflict evidence. They prove no direct filesystem/WORM, authenticated tamper evidence, external delivery, archival, retention, export, or compliance assurance.

Separate signing evidence was refreshed on 2026-07-14 at implementation evidence HEAD `71e99ff69454d8ba0b3a7b0dfde45118aa39d0de`; C4 synchronization commit `2594ea96c00239a342479d92088d3a8302abad0d` changed only `docs/c4/workspace.dsl` above that implementation evidence. Fresh semantic replay used:

```text
mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsKeySigningCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test
```

The reactor passed 9/9 executable examples and 102/102 steps for `REQ-KMS-SIGNING-001` through `007`. Requirements `001` through `005` preserve provider-neutral `signContent`/`verifyContent`, original content exactly once with SHA-256-with-ECDSA, DER ECDSA-Sig-Value output, typed usage and lifecycle denials before provider invocation, and `VALID`/`INVALID` verification. Requirements `006` and `007` validate separate provider-neutral `signPrehashed`: the request is explicitly bound to SHA-256 and exactly 32 digest bytes, JCA infrastructure uses raw `NONEwithECDSA` without rehashing, DER ECDSA-Sig-Value remains the boundary, and a 31-byte digest raises typed `InvalidDigestLengthException` before provider access. Provider-specific names remain internal. This is no evidence for broader malformed-signature/input coverage, prehashed lifecycle/usage-denial acceptance branches, PKCS#11/HSM signing, external API/authentication/authorization, signing audit, deployed end-to-end operation, production, or compliance support.

Research status: design research, reviewed 2026-07-13 against repository snapshot `cf46498` (`cf46498fae1547efeacb1a3a17b8e5f6b1e8a8cf`). The canonical research note is `/home/paperboy/.llm-wiki/wiki/analyses/kms-key-destruction-semantics-for-restricted-plaintext-custody.md`. It remains decision input rather than implementation or semantic-validation evidence.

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
* [`REQ-KMS-KEY-LIFECYCLE-007`](../../features/kms/key-lifecycle.feature) and the narrow local destruction-event scenario [`REQ-KMS-KEY-AUDIT-003`](../../features/kms/key-audit.feature) are `@implemented-and-validated`.
* [Restricted plaintext custody requirements](../../features/kms/restricted-plaintext-custody.feature) mark the ordered unlink-and-fsync core in `REQ-KMS-PLAINTEXT-CUSTODY-013`, crash recovery `014`, exact replay `015`, and bounded assurance reporting `016` `@implemented-and-validated`.

## Related Requirements

* `REQ-KMS-KEY-LIFECYCLE-007` — terminal logical key destruction; `@implemented-and-validated` for the current provider-neutral use case and restricted plaintext provider core.
* `REQ-KMS-KEY-AUDIT-003` — exactly one durable local completed-destruction event with the required non-secret fields and ordering; `@implemented-and-validated`. It does not establish the broader KMS audit feature, external immutable/WORM audit, production operation, or compliance.
* `REQ-KMS-KEY-AUDIT-005` — mediated rejection of different destruction-event content under a committed stable identity before append positioning/write/force, typed `AUDIT_EVENT_IDENTITY_CONFLICT`, identical-replay no-op, and original bytes/event preserved across reopen; `@implemented-and-validated`. It does not establish filesystem/WORM/external evidence assurance.
* `REQ-KMS-PLAINTEXT-CUSTODY-009` through `REQ-KMS-PLAINTEXT-CUSTODY-012` — implemented recovery, ordered admission, and `PENDING_AUDIT` behavior; these do not establish destruction crash recovery.
* `REQ-KMS-PLAINTEXT-CUSTODY-013` — ordered restricted plaintext unlink, directory fsync, tombstone, event, and success boundary; `@implemented-and-validated`.
* `REQ-KMS-PLAINTEXT-CUSTODY-014` — authorized fail-closed recovery across all five specified destruction crash windows; `@implemented-and-validated` for restricted plaintext custody.
* `REQ-KMS-PLAINTEXT-CUSTODY-015` — exact completed-result replay bound to caller, handle, and operation identity, with typed conflicts and fresh authorization for a fresh operation; `@implemented-and-validated`.
* `REQ-KMS-PLAINTEXT-CUSTODY-016` — typed bounded assurance reporting, explicit standards/forensic/storage non-claims, and separate operator guidance; `@implemented-and-validated`. The report and this ADR make no physical- or media-sanitization claim.
* `REQ-KMS-SIGNING-001` through `005` — separate original-content signing and verification evidence; `@implemented-and-validated`. This does not broaden destruction assurance.
* `REQ-KMS-SIGNING-006` — separate SHA-256 prehashed signing without rehashing; `@implemented-and-validated`. This does not broaden destruction assurance.
* `REQ-KMS-SIGNING-007` — exact 32-byte digest binding and typed wrong-length rejection before provider access; `@implemented-and-validated`. This does not broaden destruction assurance.

## Related ADRs

* [ADR 0007 — Sequence KMS custody adapters by assurance profile](0007-sequence-kms-custody-adapters-by-assurance-profile.md)
* [ADR 0008 — Persist a restricted plaintext custody recovery index](0008-persist-restricted-plaintext-custody-recovery-index.md)
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md)
