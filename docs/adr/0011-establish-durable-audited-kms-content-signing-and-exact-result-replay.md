# ADR 0011 — Establish durable audited KMS content signing and exact result replay

## Status

Accepted as an architectural decision.

Historical implementation-status snapshot (checked 2026-07-15 at repository HEAD `cd72edd82274db0048466f5e6ba3e5d75057d80d`): `@implemented-and-validated` for the restricted-local audited `signContent` scope in `REQ-KMS-KEY-AUDIT-002` and `006` through `017`. These 13 requirement declarations expand to 28 unique cases (`1+1+9+1+4+1+1+1+1+2+1+4+1`). This implementation status does not change the Accepted decision lifecycle or establish production, deployed end-to-end, or broader audit completion.

Current declared Gherkin status (checked 2026-08-09 under baseline `BL-P0-SEMANTIC-20260808-001` after feature patch SHA-256 `f1c038d08913686a522017ebf8233fe9e23626a451ac0fb35dcbbbd6152ab313`): `@partial` for all 13 ADR-linked requirements, `REQ-KMS-KEY-AUDIT-002` and `006` through `017`, expanding to 28 cases. The behavior-backed proprietary signing-result v1 format remains manually serialized and therefore does not satisfy the repository's serialization-delegation gate. This current declaration does not alter the Accepted lifecycle, erase the dated green semantic evidence below, or establish P0 completion, serialization or compliance conformance, production readiness, WORM assurance, or broader assurance.

## Context

The existing KMS signing boundary distinguishes two provider-neutral input contracts. For `signContent`, the caller supplies original bytes and selected `SHA_256_WITH_ECDSA` applies SHA-256 exactly once inside KMS/JCA before ECDSA. For `signPrehashed`, the caller supplies exactly 32 bytes asserted to be a SHA-256 digest; KMS validates the selected signing algorithm, declared digest algorithm, and input shape but cannot prove digest provenance, and a no-digest mechanism prevents hashing the supplied value again. The signing-audit requirement originally predated that distinction and referred to signing a digest. Reusing that wording would collapse two different operations and could admit double hashing or incorrect audit semantics.

`SIGN_CONTENT` and `SIGN_PREHASHED` therefore name caller-input and trust-boundary contracts. They do not claim that elliptic-curve arithmetic directly processes arbitrary content.

Signing also has a response-loss problem that audit persistence alone cannot solve. ECDSA signatures are results, not reproducible identifiers: invoking the provider again after a successful invocation can produce different valid signature bytes and can create a second key-use effect. A stable audit identity can detect conflicting metadata, but an audit outbox that intentionally excludes signatures cannot reproduce the exact result.

The signing provider and local durable stores do not share an atomic transaction. A process can stop after provider invocation but before the provider result is durably committed. Without a provider transaction or an idempotent provider result-lookup contract, recovery cannot prove whether signing occurred. This gap must be represented honestly rather than hidden by a retry.

The approved initial scope is deliberately narrow: the audited `SIGN_CONTENT` input contract for an `EC_P256` key using provider-neutral `SHA_256_WITH_ECDSA`. `SIGN_PREHASHED` remains a separate input and trust-boundary contract and is outside this initial audited protocol.

## Decision

### Operation identity, scope, and request binding

Each admitted operation has one canonical `SigningOperationId`. It is an opaque operation identity with exact equality semantics and no aliases or normalization. It is supplied or allocated once before admission and is never derived from content, a digest, a signature, a key, provider data, a trace identifier, or any combination of those values.

The initial operation kind is `SIGN_CONTENT`. Its request is bound to the exact opaque `KeyHandle`, caller identity supplied by the inbound application context, `EC_P256`, `SHA_256_WITH_ECDSA`, and original content. A domain-separated, versioned request-binding HMAC covers those canonical values, including the original content bytes and length, but only the HMAC value is retained. The HMAC key comes from the external journal key provider and is distinct from the AES-GCM key. Neither content nor a content digest is persisted as journal or audit metadata.

Reusing a `SigningOperationId` with any different request binding returns the stable typed error `SIGNING_OPERATION_ID_CONFLICT` before provider invocation and without changing either durable store. Reusing it with the matching binding follows the durable state already recorded for that operation; it never authorizes another provider invocation after intent is committed.

`signPrehashed` is not an alias, mode, or input shortcut for this protocol. A later audited prehashed protocol must use the explicit `SIGN_PREHASHED` operation kind and preserve its digest-algorithm and exact digest-length contract without changing `SIGN_CONTENT` semantics.

### Strict durable protocol and response boundary

The application serializes one operation through this strict order:

1. Reserve and durably account for bounded capacity in the encrypted result journal sufficient for the maximum terminal result and its recovery uncertainty marker. Complete all request bounds, key availability, safe-file, and lock checks required for that reservation.
2. Append and fsync one matching `KEY_SIGNING_INTENT` event in the separate audit outbox.
3. Invoke the signing provider at most once.
4. Write the exact terminal result to the reserved encrypted journal capacity and fsync its complete frame.
5. Append and fsync the matching terminal audit event.
6. Only then release the response.

No signature, typed terminal failure, or uncertain response may be returned, published, cached for a caller, or otherwise released before the matching terminal result and terminal audit event are durable. A pre-provider refusal releases no signing result and does not emit a terminal event for a provider invocation that never became admissible.

The stable audit event catalogue for this protocol is:

* `KEY_SIGNING_INTENT` for committed intent;
* `KEY_USED_FOR_SIGN` with outcome `SUCCESS` for a durably recorded provider success;
* `KEY_SIGNING_FAILED` with outcome `FAILURE` for a durably recorded provider-neutral failure; and
* `KEY_SIGNING_OUTCOME_UNCERTAIN` with domain outcome `OUTCOME_UNCERTAIN` and stable result/error `SIGNING_OUTCOME_UNCERTAIN` when committed intent has no exact durably committed provider result.

A provider failure is terminal only when its stable provider-neutral failure result is durably committed. Provider exception text, stack traces, mechanism names, sessions, slots, native codes, and other provider-specific or trace data are not terminal result metadata or audit data.

### Separate result journal, audit outbox, and cross-store bindings

The result journal and audit outbox are physically and logically separate stores behind separate ports. The encrypted result journal exists to retain exact replay material. The audit outbox exists to retain reviewable intent and terminal evidence. Neither store is inferred from, embedded in, or used as a replacement for the other.

Cross-store records bind the same canonical `SigningOperationId`, exact request-binding HMAC, operation kind, key handle, caller, provider-neutral algorithm identities, and initial request time. In addition:

* the intent event carries a commitment to the durable journal reservation;
* the terminal result frame carries a commitment to the exact intent event;
* the terminal audit event carries a commitment to the complete encrypted terminal result frame; and
* every commitment is domain-separated and versioned.

A complete matching record is required; the application does not infer one store's progress from the other. A binding mismatch, duplicate terminal record, invalid commitment, or impossible state ordering fails closed.

Audit events contain no original content, digest, private-key material, signature bytes, result ciphertext, provider-specific data, credentials, network request identity, distributed trace identity, span data, exception text, or stack trace. Signature bytes and every other exact terminal-result payload are confined to ciphertext in the encrypted result journal. Result-journal cleartext metadata likewise excludes content, digests, private-key material, provider-specific data, and trace data.

### Exact terminal result and replay semantics

A successful terminal result contains the exact signature bytes returned by the one provider invocation. A failed terminal result contains the stable provider-neutral failure code and the bounded response fields needed to reproduce the same typed failure. An outcome-uncertain terminal result has domain outcome `OUTCOME_UNCERTAIN` and stable result/error `SIGNING_OUTCOME_UNCERTAIN`. All terminal payloads are encrypted in the result journal.

After response loss, a matching reuse or authorized lookup of a completed `SigningOperationId` verifies the request binding and both-store commitments, performs no provider invocation, and returns the exact original terminal result. For success this means byte-for-byte identical signature bytes. For failure or uncertainty it means the same stable typed outcome and bounded fields.

If an exact terminal result is durable but its terminal audit event is absent because of failure or a torn append, authorized recovery writes only the matching missing terminal audit event and then permits exact replay. It does not invoke the provider or replace the result.

If `KEY_SIGNING_INTENT` is durable but no complete exact terminal provider result is durably committed, including a torn terminal-result write, recovery classifies the domain outcome as `OUTCOME_UNCERTAIN`, durably records `SIGNING_OUTCOME_UNCERTAIN` using the pre-reserved recovery capacity, writes the matching `KEY_SIGNING_OUTCOME_UNCERTAIN` audit event, and never invokes the provider again. This rule applies even when the process may have stopped immediately before the call, because committed intent is the conservative no-re-sign boundary.

A reservation with no committed intent proves no provider admission. Recovery may abandon it or continue the original matching admission under the same identity, but it may not treat the reservation as a completed operation.

### Encrypted durable result-journal boundary

Version 1 result-journal records use bounded, self-delimiting frames and AES-256-GCM authenticated encryption. Each encrypted frame has a unique nonce under its key; format version, frame type, sequence, bounded lengths, key identifier, and operation binding are authenticated as additional data. Nonce allocation, frame construction, complete writes, commit marking, and file force are serialized. A frame counts as committed only when its complete authenticated representation and commit boundary have been forced.

An external key-provider port supplies the AES-256-GCM key and the distinct request-binding HMAC key. Keys are never stored in the journal or audit outbox. Key identifiers may be retained, but key material, provider credentials, and provider-specific key data may not. Historical keys needed to decrypt retained v1 results must remain available under separately governed custody.

Finite limits are required for the header, frame, operation identity, key handle, caller identity, signature, failure payload, file, record count, and total reserved capacity. Bounds are checked before allocation and before provider invocation. Capacity exhaustion returns `SIGNING_JOURNAL_CAPACITY_EXHAUSTED`; it never permits signing first and persistence later.

Only the least-privileged KMS service identity and explicitly authorized recovery path may access result plaintext. Generic audit readers and exporters cannot decrypt it. The journal directory and lock resources are owner-only; directories are created with permissions no broader than `0700` and files no broader than `0600`. Creation is without replacement. Existing and new paths must be expected owner-controlled regular files, opened without following symbolic links, and protected against path substitution through no-follow, parent-directory, ownership, link-count, and file-identity checks appropriate to the platform.

Version 1 retention is immutable: committed records and their encrypted result bytes are never deleted, replaced, truncated, compacted, or rewritten. No v1 capacity-reclamation path exists. Reaching the fixed bound fails closed. This v1 is the first unreleased layout, so there is no predecessor-layout migration or compatibility claim. A later format, archive, or migration decision may not weaken replay, operation-ID occupancy, or evidence retention for existing v1 records.

### Locking, crash recovery, and stable errors

One exclusive operating-system process lock protects the local signing result journal and its coordinated audit protocol. It is held by the active KMS process before journal admission or recovery; failure to acquire it returns `SIGNING_JOURNAL_LOCK_UNAVAILABLE`. An in-process lock additionally serializes threads. Lock acquisition, current-boundary validation, reservation, append-position selection, complete write, and force operations are ordered so cooperating execution cannot invoke the provider twice for one committed identity.

Startup scans both stores from their versioned headers, accepts only complete bounded and authenticated or checksum-valid records as applicable, and reconstructs each operation state from explicit bindings. A final incomplete frame is a torn write, never a commit. Corruption before a trailing incomplete frame, an invalid AES-GCM tag, unsupported version, malformed length, sequence gap, cross-store conflict, or complete-frame commitment mismatch fails closed; recovery does not scan forward for plausible data, truncate, compact, delete, or silently repair v1 evidence.

The stable application error catalogue introduced by this decision is:

* `SIGNING_OPERATION_ID_CONFLICT` — an operation identity is reused with a different request binding;
* `SIGNING_OUTCOME_UNCERTAIN` — intent is committed but no exact terminal provider result is durably committed;
* `SIGNING_PROVIDER_FAILURE` — the provider returned a bounded provider-neutral terminal failure that was durably recorded;
* `SIGNING_JOURNAL_CAPACITY_EXHAUSTED` — bounded capacity could not be reserved before provider admission;
* `SIGNING_JOURNAL_LOCK_UNAVAILABLE` — exclusive local ownership could not be established;
* `SIGNING_JOURNAL_KEY_UNAVAILABLE` — required external encryption or HMAC key material was unavailable before admission;
* `SIGNING_JOURNAL_INTEGRITY_FAILURE` — result framing, authentication, sequencing, or binding is invalid;
* `SIGNING_AUDIT_COMMIT_FAILURE` — a required intent or terminal audit commit could not be established; and
* `SIGNING_RESULT_REPLAY_UNAVAILABLE` — an otherwise completed lookup cannot decrypt or establish its exact result because required retained evidence or keys are unavailable.

`SIGNING_RESULT_REPLAY_UNAVAILABLE` is an integrity or operational failure, not the normal response-loss policy and not permission to re-sign. Implementations may refine failures into stable subcodes, but must not expose provider-specific data or collapse conflict, uncertainty, and replay unavailability into one ambiguous error.

### Restricted local assurance and high-priority debt

These guarantees are restricted to correctly operating local storage, the external key provider, and cooperating processes using the exclusive lock. AES-GCM and cross-store commitments provide confidentiality and authenticated local consistency checks, but they do not make either local file WORM and do not prevent a privileged actor from coordinating deletion, truncation, replacement, or rollback of the journal, outbox, keys, and lock state.

The following HIGH-PRIORITY security and governance debt remains `actionable`:

* authenticated tamper evidence and resistance to privileged or coordinated rollback;
* external monotonic anchoring and acknowledged immutable/WORM archive delivery;
* production custody, rotation, backup, recovery, revocation, and separation of duties for journal encryption and HMAC keys;
* concrete inbound authentication, authorization, recovery authorization, and audit-reader authorization;
* approved retention, legal hold, archive, export, migration, capacity, and end-of-life policy, including the operational consequence of immutable v1 retention; and
* independent security, privacy, records-management, PKI, regulatory, and compliance review and evidence.

No local checksum, AES-GCM tag, request HMAC, append-only API, owner-only permission, or no-follow check resolves this debt or supports a WORM, non-repudiation, production-readiness, or compliance claim.

## Consequences

A successful signing response is coupled to durable intent, exact encrypted result retention, and terminal audit evidence. Retrying after response loss returns the same signature bytes rather than producing another ECDSA signature. Stable operation-ID conflict semantics prevent accidental or malicious rebinding.

Signing latency now includes reservation, two audit forces, one encrypted result force, key-provider access, and serialized local locking. Capacity, key, lock, journal, and audit availability are part of the success boundary. The journal also retains sensitive signature results indefinitely in v1 ciphertext, increasing confidentiality, key-custody, backup, incident-response, and storage-capacity responsibilities.

The provider/result atomicity gap remains unavoidable for a non-transactional provider. Conservative uncertainty can therefore be returned even when the provider did not sign, but a second key-use effect is never risked after committed intent. This favors at-most-once provider invocation and honest evidence over availability.

The decision preserves ADR 0006's provider-neutral KMS boundary and distinct `signContent`/`signPrehashed` semantics. It extends ADR 0009's local audit model without treating that outbox as an exact-result store or WORM archive. It follows ADR 0010's stable identity, conflict, terminal evidence, and exact completed-replay principles, while deliberately differing from destruction recovery: destruction providers must be idempotently resumable, whereas signing is never re-invoked after committed intent because the exact provider result may be unknowable.

## Alternatives Considered

**Success-only post-provider audit** was rejected. It can omit every attempt that fails, crashes, or becomes ambiguous after provider admission and therefore cannot provide the approved durable intent plus terminal success/failure/uncertain evidence.

**Replay unavailable with no re-signing for every committed operation** was rejected as the normal response-loss contract. It avoids duplicate signing but unnecessarily withholds a result that can be replayed exactly from a separate encrypted journal. Replay-unavailable remains only a fail-closed integrity or key-availability error.

**Re-signing under the same `SigningOperationId`** was rejected. A second provider call is a second key-use effect and can produce different ECDSA bytes; neither a matching request nor a missing response proves that the first call did not occur.

**Mixing prehashed semantics into `signContent` or retaining digest-signing audit wording** was rejected. `signContent` accepts original bytes and applies SHA-256 exactly once inside KMS/JCA before ECDSA under selected `SHA_256_WITH_ECDSA`. `signPrehashed` accepts a caller-asserted, exactly-32-byte SHA-256 value through a no-digest mechanism that prevents a second hash; it remains a separate operation requiring its own future audited scope.

**Using only the audit outbox for exact replay** was rejected. Audit events intentionally exclude signature and result bytes, so an audit-only design cannot reproduce the exact response without either leaking sensitive result material into audit or invoking the provider again.

**Storing content, a digest, private-key material, provider data, trace data, plaintext results, signature bytes, or result ciphertext in audit events** was rejected. It expands exposure and access without improving the reviewable event contract. Exact terminal payloads belong only in encrypted result-journal ciphertext; content is not retained.

**Treating the local journal or outbox as WORM because it is append-only, encrypted, checksummed, owner-only, or opened without following links** was rejected. Those controls do not prevent privileged coordinated rollback, deletion, truncation, replacement, or rollback of external keys.

**Deriving `SigningOperationId` from content, a digest, a signature, key data, provider data, or trace data** was rejected. A derived identity leaks equality relationships, couples identity to sensitive or provider-specific material, and cannot serve as an independent canonical operation identity.

## Evidence

The architecture decision was explicitly approved by the user on 2026-07-14 as model 1B+2B: durable intent plus terminal success/failure/outcome-uncertain evidence, and exact response-loss replay from a separate encrypted durable result journal. That approval establishes this ADR's `Accepted` lifecycle status; implementation evidence is separate.

Implementation and semantic evidence was re-read and replayed on 2026-07-15 at repository HEAD `cd72edd82274db0048466f5e6ba3e5d75057d80d`:

* [`AuditedSignContentUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/signing/AuditedSignContentUseCase.java) coordinates authorization, restricted `EC_P256`/`SIGN_CONTENT` admission, the externally keyed request binding, durable reservation, `KEY_SIGNING_INTENT`, at-most-once provider entry, exact success or stable definite-failure commit, matching terminal audit, release gating, and exact terminal replay. [`RecoverAuditedSigningUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/signing/RecoverAuditedSigningUseCase.java) owns authorized reopen reconciliation without a signing-provider port: it identifies pre-intent state so the exact command may continue through the coordinator, commits conservative `SIGNING_OUTCOME_UNCERTAIN` after durable intent without an exact result, repairs missing terminal audit evidence, and establishes replay eligibility only after both stores agree.
* [`RestrictedLocalSigningResultJournalAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/signing/journal/RestrictedLocalSigningResultJournalAdapter.java) implements the bounded owner-only AES-256-GCM journal with immutable reservation and terminal-result primary/recovery slots, pre-reserved recovery capacity, authenticated cross-store commitments, and exact retained results. [`RestrictedLocalSigningAuditOutboxAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/audit/RestrictedLocalSigningAuditOutboxAdapter.java) implements separate fixed-capacity primary/recovery signing-event slots and commit markers. A complete write whose force acknowledgement failed is validated and re-forced unchanged; a physically torn primary is preserved and recovery uses its sibling slot. Commit-failure recovery either continues a pre-intent reservation after writing the missing intent or appends only the missing terminal event after an exact result. The v1 journal/outbox layout is the first unreleased layout; no migration was performed or validated.
* [`SigningResultJournalKeyProvider`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/signing/SigningResultJournalKeyProvider.java) is the external port for independent AES-256-GCM and request-binding HMAC keys. Acceptance fixtures implement this port, including missing-current-key and missing-historical-key behavior; there is no production external key-provider implementation or production key-custody evidence. [`RestrictedLocalAuditedSigningProtocolLockAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/signing/journal/RestrictedLocalAuditedSigningProtocolLockAdapter.java) holds a nonblocking owner-only OS file lock, with a JVM lock, across authorization, both durable stores, provider entry, recovery, response release, and lock release for cooperating local processes.
* The stable uncertainty vocabulary is domain outcome `OUTCOME_UNCERTAIN`, result/error `SIGNING_OUTCOME_UNCERTAIN`, and audit event `KEY_SIGNING_OUTCOME_UNCERTAIN`. The executable cases also validate `SIGNING_PROVIDER_FAILURE`, `SIGNING_OPERATION_ID_CONFLICT`, `SIGNING_JOURNAL_INTEGRITY_FAILURE`, `SIGNING_JOURNAL_CAPACITY_EXHAUSTED`, `SIGNING_JOURNAL_LOCK_UNAVAILABLE`, `SIGNING_JOURNAL_KEY_UNAVAILABLE`, `SIGNING_AUDIT_COMMIT_FAILURE`, and `SIGNING_RESULT_REPLAY_UNAVAILABLE` at their specified fail-closed boundaries.
* [`REQ-KMS-KEY-AUDIT-002` and `006` through `017`](../../features/kms/key-audit.feature) are all `@implemented-and-validated`: 13 declarations expanding to 28 unique cases (`1+1+9+1+4+1+1+1+1+2+1+4+1`). They cover successful ordered release, definite failure, nine restart windows, response-loss replay, four request-binding conflicts, encryption/integrity, capacity, the OS process lock, external-key refusal, two audit-commit repair boundaries, unavailable historical-key replay, four force-acknowledgement-versus-torn-write cases, and one immutable initial-request-time case.

Fresh validation used:

```text
mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsKeyAuditCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test
mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsSigningProcessLockCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test
mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsSigningInitialRequestTimeCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test
```

The generalized audit runner passed 29/29 unique scenarios and 483/483 steps. Its coverage comprises audit `001`, `003`, and `005`, plus all ADR 0011 cases except `REQ-KMS-KEY-AUDIT-012` and `017`. Those two requirements passed their isolated runners respectively at 1/1 scenario and 21/21 steps, and 1/1 scenario and 19/19 steps. The isolated executions are evidence for those requirements and are not added to the generalized runner as physical duplicate-runner totals.

This evidence remains deliberately restricted. The `REQ-KMS-KEY-AUDIT-009` operation-kind case validates conflicting binding admission only; it does not implement audited `signPrehashed`. The process lock coordinates cooperating processes on one local host, not hostile or cross-host owners. Validation invokes application/infrastructure components directly; no deployed API, server authentication, external authorization implementation, or deployed end-to-end path is claimed. There is no production signing-key or journal-key custody, journal-key rotation/recovery, or external key-provider implementation. The local files provide neither WORM semantics nor protection against privileged coordinated mutation, deletion, truncation, replacement, key theft, or rollback; no external anchor, immutable archive/delivery acknowledgement, retention/legal-hold/export process, authentication deployment, or compliance evidence exists. The enumerated crash, commit, corruption, and force cases are not an exhaustive storage-fault or multi-fault hardening matrix. Production custody, cross-host ownership, provider idempotency/result lookup, audited prehashed signing, rollback resistance, external evidence governance, and the other high-priority debt in this ADR remain actionable. At the 2026-07-15 evidence snapshot, `REQ-KMS-KEY-AUDIT-004` was absent (`@not-implemented`) and was not part of this evidence.

### Current status reconciliation (checked 2026-08-09)

Under baseline `BL-P0-SEMANTIC-20260808-001`, feature patch SHA-256 `f1c038d08913686a522017ebf8233fe9e23626a451ac0fb35dcbbbd6152ab313` yields 18 feature files, 167 unique requirement declarations, 177 scenario definitions, and 426 pickles. Declaration statuses are 78 `@implemented-and-validated`, 67 `@partial`, 8 `@not-implemented`, and 14 `@placeholder`; expanded-case statuses are 268, 136, 8, and 14 respectively. Within this ADR, all 13 linked declarations and all 28 expanded cases are `@partial` because the proprietary signing-result v1 format still uses manual serialization.

Clean semantic evidence remains separate from that compliance status. The post-tag Java 21 full Maven `test` run passed all 22 reactor modules: KMS reported 679 tests, 0 failures, 0 errors, and 418 skipped; X.509 reported 138 tests, 0 failures, 0 errors, and 46 skipped; web reported 3/3 passing. The log is `<tmp>/magrathea-pki-gherkin-status-postchange-jdk21-mvn-test.log`, SHA-256 `eeb20704dd3d8cc9854f18eaa8044baa232519ccb8ca14f2591655e08d033247`. This green run does not satisfy the serialization-delegation gate or promote P0, serialization/compliance, production, WORM, or assurance status.

## Related Requirements

The 13 ADR-linked requirement declarations below currently expand to 28 unique cases in the stated order (`1+1+9+1+4+1+1+1+1+2+1+4+1`); each is `@partial` under the shared signing-result v1 serialization blocker:

* [`REQ-KMS-KEY-AUDIT-002`](../../features/kms/key-audit.feature) — ordered successful audited `signContent`, exact encrypted result, matching terminal evidence, and release gate; `@partial`.
* [`REQ-KMS-KEY-AUDIT-006`](../../features/kms/key-audit.feature) — stable definite provider failure committed and audited before release, then exactly replayed; `@partial`.
* [`REQ-KMS-KEY-AUDIT-007`](../../features/kms/key-audit.feature) — nine restart windows with no recovery re-signing and conservative `SIGNING_OUTCOME_UNCERTAIN`; `@partial`.
* [`REQ-KMS-KEY-AUDIT-008`](../../features/kms/key-audit.feature) — byte-identical successful response-loss replay without provider invocation or store mutation; `@partial`.
* [`REQ-KMS-KEY-AUDIT-009`](../../features/kms/key-audit.feature) — four request-binding conflict cases, including operation-kind conflict admission; `@partial`, with no audited prehashed operation claim.
* [`REQ-KMS-KEY-AUDIT-010`](../../features/kms/key-audit.feature) — bounded encrypted/authenticated replay data, secrecy assertions, and typed integrity failure; `@partial`.
* [`REQ-KMS-KEY-AUDIT-011`](../../features/kms/key-audit.feature) — capacity exhaustion before intent or provider invocation; `@partial`.
* [`REQ-KMS-KEY-AUDIT-012`](../../features/kms/key-audit.feature) — one whole-protocol exclusive local OS process lock; `@partial`, with historical isolated-runner evidence limited to cooperating local processes.
* [`REQ-KMS-KEY-AUDIT-013`](../../features/kms/key-audit.feature) — missing independent journal key material blocks admission with a sanitized stable error; `@partial`, with historical evidence using a test external key-provider implementation only.
* [`REQ-KMS-KEY-AUDIT-014`](../../features/kms/key-audit.feature) — two intent/terminal audit-commit failure and repair boundaries; `@partial`.
* [`REQ-KMS-KEY-AUDIT-015`](../../features/kms/key-audit.feature) — unavailable historical decryption key fails replay closed without re-signing, then exact replay resumes when restored; `@partial`, with historical evidence using a test external key-provider implementation only.
* [`REQ-KMS-KEY-AUDIT-016`](../../features/kms/key-audit.feature) — four exact failed-force-acknowledgement versus physically torn reservation/result cases using immutable primary/recovery slots; `@partial`.
* [`REQ-KMS-KEY-AUDIT-017`](../../features/kms/key-audit.feature) — one initial request time bound before reservation and preserved independently of retry time; `@partial`, with historical isolated-runner evidence.
* [`REQ-KMS-KEY-AUDIT-004`](../../features/kms/key-audit.feature) — policy-denial audit is `@implemented-and-validated` and remains outside this decision's implementation evidence.
* [`REQ-KMS-SIGNING-001` through `005`](../../features/kms/key-signing.feature) — implemented-and-validated original-content `signContent` and verification behavior defining the initial signing semantics.
* [`REQ-KMS-SIGNING-006` and `007`](../../features/kms/key-signing.feature) — implemented-and-validated separate non-audited prehashed-signing behavior; not part of this ADR's audited operation.

## Related ADRs

* [ADR 0006 — Separate KMS and certificate bounded contexts from product deployment](0006-separate-kms-and-certificate-contexts-from-product-deployment.md)
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md)
* [ADR 0010 — Establish terminal provider-neutral KMS key destruction](0010-establish-terminal-provider-neutral-kms-key-destruction.md)
