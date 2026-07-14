# ADR 0011 — Establish durable audited KMS content signing and exact result replay

## Status

Accepted as an architectural decision.

Implementation status (checked 2026-07-14 at repository HEAD `682c110d89e314791052f9ac96af5adce42b3809`): not implemented. The current `REQ-KMS-KEY-AUDIT-002` scenario still describes digest signing and remains `@not-implemented @needs-review`; it is not evidence for this decision. This ADR records the explicitly approved 1B+2B model: durable intent plus durable terminal success, failure, or uncertain evidence, with exact response-loss replay from a separate encrypted durable result journal.

## Context

The existing KMS signing boundary distinguishes provider-neutral `signContent`, which accepts original content and applies `SHA_256_WITH_ECDSA` once, from `signPrehashed`, which accepts an explicitly SHA-256-bound digest. The current signing-audit scenario predates that distinction and refers to signing a digest. Reusing that wording would collapse two different operations and could admit double hashing or incorrect audit semantics.

Signing also has a response-loss problem that audit persistence alone cannot solve. ECDSA signatures are results, not reproducible identifiers: invoking the provider again after a successful invocation can produce different valid signature bytes and can create a second key-use effect. A stable audit identity can detect conflicting metadata, but an audit outbox that intentionally excludes signatures cannot reproduce the exact result.

The signing provider and local durable stores do not share an atomic transaction. A process can stop after provider invocation but before the provider result is durably committed. Without a provider transaction or an idempotent provider result-lookup contract, recovery cannot prove whether signing occurred. This gap must be represented honestly rather than hidden by a retry.

The approved initial scope is deliberately narrow: audited `signContent` for an `EC_P256` key using provider-neutral `SHA_256_WITH_ECDSA`. `signPrehashed` remains a separate operation with separate request semantics and is outside this initial audited protocol.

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
* `KEY_SIGNING_OUTCOME_UNCERTAIN` with outcome `UNCERTAIN` when committed intent has no exact durably committed provider result.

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

A successful terminal result contains the exact signature bytes returned by the one provider invocation. A failed terminal result contains the stable provider-neutral failure code and the bounded response fields needed to reproduce the same typed failure. An uncertain terminal result contains `SIGNING_OUTCOME_UNCERTAIN`. All terminal payloads are encrypted in the result journal.

After response loss, a matching reuse or authorized lookup of a completed `SigningOperationId` verifies the request binding and both-store commitments, performs no provider invocation, and returns the exact original terminal result. For success this means byte-for-byte identical signature bytes. For failure or uncertainty it means the same stable typed outcome and bounded fields.

If an exact terminal result is durable but its terminal audit event is absent because of failure or a torn append, authorized recovery writes only the matching missing terminal audit event and then permits exact replay. It does not invoke the provider or replace the result.

If `KEY_SIGNING_INTENT` is durable but no complete exact terminal provider result is durably committed, including a torn terminal-result write, recovery classifies and durably records `SIGNING_OUTCOME_UNCERTAIN` using the pre-reserved recovery capacity, writes the matching uncertain audit event, and never invokes the provider again. This rule applies even when the process may have stopped immediately before the call, because committed intent is the conservative no-re-sign boundary.

A reservation with no committed intent proves no provider admission. Recovery may abandon it or continue the original matching admission under the same identity, but it may not treat the reservation as a completed operation.

### Encrypted durable result-journal boundary

Version 1 result-journal records use bounded, self-delimiting frames and AES-256-GCM authenticated encryption. Each encrypted frame has a unique nonce under its key; format version, frame type, sequence, bounded lengths, key identifier, and operation binding are authenticated as additional data. Nonce allocation, frame construction, complete writes, commit marking, and file force are serialized. A frame counts as committed only when its complete authenticated representation and commit boundary have been forced.

An external key-provider port supplies the AES-256-GCM key and the distinct request-binding HMAC key. Keys are never stored in the journal or audit outbox. Key identifiers may be retained, but key material, provider credentials, and provider-specific key data may not. Historical keys needed to decrypt retained v1 results must remain available under separately governed custody.

Finite limits are required for the header, frame, operation identity, key handle, caller identity, signature, failure payload, file, record count, and total reserved capacity. Bounds are checked before allocation and before provider invocation. Capacity exhaustion returns `SIGNING_JOURNAL_CAPACITY_EXHAUSTED`; it never permits signing first and persistence later.

Only the least-privileged KMS service identity and explicitly authorized recovery path may access result plaintext. Generic audit readers and exporters cannot decrypt it. The journal directory and lock resources are owner-only; directories are created with permissions no broader than `0700` and files no broader than `0600`. Creation is without replacement. Existing and new paths must be expected owner-controlled regular files, opened without following symbolic links, and protected against path substitution through no-follow, parent-directory, ownership, link-count, and file-identity checks appropriate to the platform.

Version 1 retention is immutable: committed records and their encrypted result bytes are never deleted, replaced, truncated, compacted, or rewritten. No v1 capacity-reclamation path exists. Reaching the fixed bound fails closed. A later format, archive, or migration decision may not weaken replay, operation-ID occupancy, or evidence retention for existing v1 records.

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

**Mixing prehashed semantics into `signContent` or retaining digest-signing audit wording** was rejected. `signContent` consumes original content and hashes it once with `SHA_256_WITH_ECDSA`; `signPrehashed` is a separate explicit digest operation and requires its own future audited scope.

**Using only the audit outbox for exact replay** was rejected. Audit events intentionally exclude signature and result bytes, so an audit-only design cannot reproduce the exact response without either leaking sensitive result material into audit or invoking the provider again.

**Storing content, a digest, private-key material, provider data, trace data, plaintext results, signature bytes, or result ciphertext in audit events** was rejected. It expands exposure and access without improving the reviewable event contract. Exact terminal payloads belong only in encrypted result-journal ciphertext; content is not retained.

**Treating the local journal or outbox as WORM because it is append-only, encrypted, checksummed, owner-only, or opened without following links** was rejected. Those controls do not prevent privileged coordinated rollback, deletion, truncation, replacement, or rollback of external keys.

**Deriving `SigningOperationId` from content, a digest, a signature, key data, provider data, or trace data** was rejected. A derived identity leaks equality relationships, couples identity to sensitive or provider-specific material, and cannot serve as an independent canonical operation identity.

## Evidence

The architecture decision was explicitly approved by the user on 2026-07-14 as model 1B+2B: durable intent plus terminal success/failure/uncertain evidence, and exact response-loss replay from a separate encrypted durable result journal. That approval establishes this ADR's `Accepted` lifecycle status; it is not implementation-completion evidence.

Repository and domain-review evidence was re-read on 2026-07-14:

* [ADR 0006](0006-separate-kms-and-certificate-contexts-from-product-deployment.md) and [`REQ-KMS-SIGNING-001` through `007`](../../features/kms/key-signing.feature) establish the provider-neutral original-content/prehashed separation and the current initial algorithm behavior.
* [ADR 0009](0009-gate-key-generation-success-on-durable-local-audit-outbox.md) establishes the distinct restricted local audit outbox, stable mediated conflict behavior, and explicit non-WORM limitations; it does not establish signing audit or exact signature replay.
* [ADR 0010](0010-establish-terminal-provider-neutral-kms-key-destruction.md) establishes stable provider-neutral operation identity, conflict handling, ordered terminal evidence, exact completed-result replay, and honest local assurance limits for a different operation.
* [`REQ-KMS-KEY-AUDIT-002`](../../features/kms/key-audit.feature) remains stale, `@not-implemented`, and `@needs-review`. It must be rewritten before implementation and cannot be cited as validation of this ADR.

Checked with:

```text
git status --short --branch
find docs/adr -maxdepth 1 -type f -name '*.md' -printf '%f\n' | sort
rg -n 'REQ-KMS-KEY-AUDIT-002|signContent|signPrehashed|SHA_256_WITH_ECDSA' features docs/adr
```

No production behavior or semantic validation is claimed by this decision record.

## Related Requirements

* [`REQ-KMS-KEY-AUDIT-002`](../../features/kms/key-audit.feature) — stale and not implemented; downstream Gherkin must preserve this ADR's scope, ordering, replay, conflict, uncertainty, no-re-sign, security, and debt semantics.
* [`REQ-KMS-SIGNING-001` through `005`](../../features/kms/key-signing.feature) — implemented and validated original-content `signContent` and verification behavior that defines the initial signing semantics.
* [`REQ-KMS-SIGNING-006` and `007`](../../features/kms/key-signing.feature) — implemented and validated separate prehashed-signing behavior; not part of this ADR's initial audited operation.

## Related ADRs

* [ADR 0006 — Separate KMS and certificate bounded contexts from product deployment](0006-separate-kms-and-certificate-contexts-from-product-deployment.md)
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md)
* [ADR 0010 — Establish terminal provider-neutral KMS key destruction](0010-establish-terminal-provider-neutral-kms-key-destruction.md)
