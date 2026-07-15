# ADR 0012 — Enforce provider-neutral configured key policy with durable denial audit

## Status

Accepted.

Accepted on 2026-07-16. After reviewing ADR 0012 and the clarified `SIGN_CONTENT`/`SIGN_PREHASHED` terminology recorded below, the user explicitly responded “ok procedi.” That explicit acceptance establishes this ADR's decision lifecycle status; it does not establish implementation completion.

The related requirements remain `@not-implemented` and `@needs-review`. This ADR makes no production, test, semantic-validation, deployment, security-certification, or compliance claim.

## Context

ADR 0006 places provider-neutral key lifecycle and cryptographic-operation contracts inside KMS. ADR 0009 establishes a restricted durable local audit-outbox boundary while expressly making no external immutable/WORM or compliance claim. ADR 0011 preserves `signContent` and `signPrehashed` as different provider-neutral operations and establishes a separate durable protocol for the currently validated audited `signContent` slice.

`KeyMetadata` already carries `KeyUsage`, but intrinsic key capability intent is not the same concern as a configured operational policy. Combining them into one “effective usage” value would hide whether the key itself lacks a capability or an independently configured policy denied its use. It could also let a policy appear to grant a capability that was never admitted in metadata.

The current [`features/kms/key-policy.feature`](../../features/kms/key-policy.feature) describes policy in terms of `SIGN` and `ENCRYPT_DECRYPT`, and includes backend and approval constraints. Its five requirements, `REQ-KMS-KEY-POLICY-001` through `005`, remain `@not-implemented` and `@needs-review`. The current [`REQ-KMS-KEY-AUDIT-004`](../../features/kms/key-audit.feature) similarly remains `@not-implemented` and `@needs-review`. Their vocabulary predates the explicit `SIGN_CONTENT`/`SIGN_PREHASHED` distinction, stable evaluation identity, durable denial-release gate, and bounded event-secrecy contract decided here. They must not be treated as evidence that this decision is implemented.

A configured denial also creates a failure-ordering problem. Returning a denial before its required event is durable can permanently lose the evidence after the caller has observed the result. Calling the provider before all admission gates complete can perform a private-key operation that authorization, lifecycle, metadata, or configured policy should have prevented.

## Decision

### Intrinsic metadata capability and additional policy restriction

`KeyMetadata.KeyUsage` is the key's intrinsic, provider-neutral capability intent. It remains authoritative for whether the key was admitted for a class of use.

Configured key policy is a separate, additional restriction. It may reduce what metadata permits, but it can never add, restore, or imply a capability absent from `KeyMetadata`. In particular, both signing operations require intrinsic `SIGN` metadata before configured policy is evaluated. A configured allow result cannot convert a metadata usage denial into permission.

A metadata denial returns the existing key-usage denial semantics, represented by stable `KEY_USAGE_DENIED`. A configured-policy denial returns the distinct stable error `KEY_POLICY_DENIED`. These outcomes must not be collapsed, translated into one another, or reported as provider failures.

### Provider-neutral policy-operation vocabulary

The initial configured-policy operation vocabulary contains two distinct values:

* `SIGN_CONTENT` is the `signContent` input contract. The caller supplies the original content bytes. With selected provider-neutral algorithm `SHA_256_WITH_ECDSA`, KMS maps the request to a combined hash-and-sign operation so that SHA-256 is applied exactly once inside KMS/JCA before ECDSA.
* `SIGN_PREHASHED` is the `signPrehashed` input and trust-boundary contract. The caller supplies exactly 32 bytes asserted to be a SHA-256 digest. KMS validates the selected signing algorithm, the declared SHA-256 digest algorithm, and the exact input shape, but cannot prove that the caller actually derived those bytes by applying SHA-256 to any particular content. KMS maps an admitted request to a no-digest provider mechanism so that the supplied value is not hashed again.

`SIGN_CONTENT` and `SIGN_PREHASHED` are names for provider-neutral input/trust-boundary contracts: they describe what enters KMS and where responsibility for hashing and digest provenance lies. They do not claim that elliptic-curve arithmetic directly processes arbitrary content: `SIGN_CONTENT` hashes inside KMS before the ECDSA operation, while `SIGN_PREHASHED` trusts the caller's digest-provenance assertion and prevents double hashing through the no-digest mechanism.

A rule may distinguish these operations. An allow or denial for one does not imply the same result for the other. Neither operation may be represented by a generic `SIGN` policy operation at the domain or application boundary.

`ENCRYPT` and `DECRYPT` are reserved future provider-neutral policy-operation values. Reserving their names does not implement either operation, define their metadata mapping, or establish audited encryption/decryption behavior.

Policy-operation values, decisions, errors, and audit events expose no JCA, PKCS #11, HSM, software-provider, mechanism, slot, session, or vendor vocabulary. The internal mapping described above does not make a provider mechanism part of those contracts.

### Strict admission order

For each cryptographic key-use admission, the following relative order is mandatory:

1. authorization;
2. lifecycle eligibility;
3. intrinsic metadata usage;
4. configured policy; and
5. provider invocation.

A denial at any stage stops every later stage. Authorization denial prevents lifecycle, metadata-usage, configured-policy, and provider evaluation. Lifecycle denial prevents metadata-usage, configured-policy, and provider evaluation. Metadata-usage denial prevents configured-policy and provider evaluation. Configured-policy denial prevents provider invocation.

The durable `POLICY_DENIED_OPERATION` protocol below applies only when stage 4 actually denies. Earlier authorization, lifecycle, and metadata-usage denials retain their own errors and audit semantics; they do not emit `POLICY_DENIED_OPERATION` merely because policy evaluation would also have denied. The provider is never called for any denial in this sequence.

Operation-specific structural validation, locking, and durability protocols may impose additional preconditions, but they may not reorder these admission decisions or permit provider entry after a denial. When this decision is composed with ADR 0011, configured policy must allow the operation before the signing operation is admitted to its provider-effect protocol; ADR 0011's distinct operation identity, durable signing intent/result rules, and exact-result replay remain separate and are not replaced by `PolicyEvaluationId`.

### Immutable policy values and typed rules

The domain and application contracts use immutable, bounded, canonical values for:

* `PolicyId`;
* policy version;
* policy rule ID; and
* `PolicyEvaluationId`.

Each value has one canonical representation and exact equality semantics. Invalid, non-canonical, or out-of-bound values are rejected at the trusted configuration or inbound boundary before policy evaluation or audit serialization. Concrete encodings and finite maxima must be fixed by executable requirements before implementation; this ADR does not invent those values.

A policy snapshot contains its canonical `PolicyId`, immutable version, and a bounded set of typed rules identified by canonical rule IDs. Stable rule ordering is explicit and deterministic; it never depends on map, parser, provider, or filesystem iteration order. A denial reports only the canonical IDs of the denying rules in that stable order.

There is no free-form policy expression language in this decision. Raw configuration expressions, parser structures, source locations, scripts, provider conditions, or provider-native mechanisms must not cross the trusted configuration adapter into domain or application contracts. They must not appear in application errors or audit events. Backend constraints, approval artifacts, and quorum state are not typed rules in the initial scope.

### Active policy snapshot through an outbound port

The application obtains the active policy through an outbound port. The port returns one immutable, bounded, provider-neutral policy snapshot. One evaluation is pinned to exactly one `PolicyId` and version: rules, decision, denial error, and audit event for that evaluation all use that same snapshot. The application must not combine rules or identifiers from multiple reads or versions.

The initial outbound adapter is only a trusted configuration boundary. “Trusted” means that the application accepts the validated, canonical snapshot supplied at that boundary as its configured policy input. It does not mean that the adapter authenticates an administrator or proves configuration provenance.

This decision makes no claim of policy-management APIs, policy persistence, administrator authentication, authorization, approval workflow, distribution, signing, rollout coordination, or dynamic reload. If dynamic replacement is designed later, an in-flight evaluation must retain its original immutable snapshot and version. A retry that cannot recover or re-establish the original committed denial binding fails closed and cannot reach the provider; this ADR does not turn policy evaluation identity into provider-result replay.

### Caller-known policy evaluation identity

Every configured-policy evaluation carries one canonical `PolicyEvaluationId` that is known to and supplied by the caller before evaluation begins. It is the retry and policy-denial audit identity. It is never derived, wholly or partly, from a request, key handle, caller identity, content, digest, plaintext, ciphertext, signature, policy, rule, provider value, credential, approval artifact, network request, trace, or span.

The issuance mechanism and concrete encoding remain to be fixed by executable requirements, but they must preserve the non-derived, caller-known, bounded, canonical contract. `PolicyEvaluationId` does not replace ADR 0011's `SigningOperationId` and does not make an allowed provider operation idempotent or replayable.

After authorization, lifecycle, and metadata usage have allowed progress, the configured-policy stage reconciles `PolicyEvaluationId` with any already committed policy-denial event before provider entry. A matching committed denial is replayed as the same `KEY_POLICY_DENIED` result without another audit write. A committed identity bound to a different canonical event is a conflict: processing fails closed, no policy denial is released as though it were the requested result, and the provider remains uncalled. The exact stable conflict error name requires executable-requirement approval and is not invented by this ADR.

### Durable policy-denial event and release boundary

When configured-policy evaluation denies, the application constructs one canonical event of type `POLICY_DENIED_OPERATION`. Exactly one such event for the `PolicyEvaluationId` must be durably committed before `KEY_POLICY_DENIED` is released to the caller.

The append contract is identity-aware:

* the same `PolicyEvaluationId` plus the same canonical event is idempotent, performs no new write, and permits release or replay of the same `KEY_POLICY_DENIED` result;
* the same `PolicyEvaluationId` plus a different canonical event is an identity conflict and fails closed without changing the committed event; and
* no conflict, refusal, or uncertain commit permits provider invocation.

The first committed denial fixes the event's original timestamp and canonical field values. Matching replay preserves that event unchanged; it does not assign a new timestamp or append another event.

If the required event commit cannot be established, the application returns the stable error `POLICY_DENIAL_AUDIT_COMMIT_FAILURE`. It withholds `KEY_POLICY_DENIED`, releases no successful operation result, and never calls the provider. The local durability mechanism may reuse the restricted audit infrastructure governed by ADR 0009, but this decision neither selects a concrete storage format nor broadens that local outbox into immutable external evidence.

### Canonical event content and secrecy

`POLICY_DENIED_OPERATION` contains only the minimum bounded, non-secret fields needed to identify and review the denial:

* event type `POLICY_DENIED_OPERATION`;
* canonical `PolicyEvaluationId`;
* exact opaque provider-neutral `KeyHandle`;
* caller identity supplied as trusted inbound application input, explicitly not as proof of authentication;
* provider-neutral policy operation;
* canonical `PolicyId` and policy version from the single evaluation snapshot;
* canonical denying rule IDs in stable order;
* the original event timestamp; and
* stable outcome `DENIED`.

Every field and collection is finite and validated before serialization or append. Canonical serialization and equality include stable field and rule-ID ordering.

The event contains none of the following:

* content or digest data;
* plaintext, ciphertext, signature, or exact provider result;
* private or secret key material, seeds, or provider secrets;
* credentials, tokens, or approval artifacts;
* free-form policy expressions, rule text, parser diagnostics, or configuration source text;
* provider names, mechanisms, slots, sessions, native codes, backend details, or vendor data;
* exception messages or stack traces; or
* trace IDs, span IDs, network request IDs, addresses, headers, or other transport correlation data.

The corresponding application errors expose stable provider-neutral codes and bounded canonical identifiers only where later requirements explicitly approve them. They expose no prohibited event data, free-form expression, provider detail, exception text, or stack trace.

### Explicitly deferred scope

This decision does not decide or claim:

* HSM-versus-SOFTWARE backend constraints;
* approval, quorum, or multi-party authorization;
* policy administration, persistence, authentication, authorization, distribution, signing, provenance, rollout, or dynamic reload;
* configured-policy execution or denial audit for `ENCRYPT` or `DECRYPT`;
* external immutable/WORM audit delivery, acknowledgement, anchoring, retention, legal hold, export, or deletion policy; or
* production readiness, independent security assurance, regulatory conformity, or compliance certification.

Those concerns require separate requirements, security review, and architectural decisions. The current HSM and approval scenarios in `REQ-KMS-KEY-POLICY-003` and `004` remain review inputs, not behavior approved by this decision.

## Consequences

Metadata capability and configured policy remain independently observable. A caller can distinguish intrinsic `KEY_USAGE_DENIED` from configured `KEY_POLICY_DENIED`, while a configured allow can never widen the key's metadata capability.

The KMS gains one provider-neutral policy vocabulary that preserves the security-relevant difference between original-content and prehashed signing. Provider adapters receive a call only after authorization, lifecycle, metadata usage, and configured policy all allow it.

Policy-denial availability now depends on durable audit availability. A denied request receives `POLICY_DENIAL_AUDIT_COMMIT_FAILURE`, rather than `KEY_POLICY_DENIED`, when the event commit cannot be established. This fail-closed choice can reduce availability and makes audit capacity, locking, corruption handling, and durability latency part of the denial-response path.

Stable evaluation identity and canonical event equality make exact denial-event replay a no-op and prevent a reused identity from silently changing key, caller, operation, policy version, denying rules, timestamp, or outcome. The identity deliberately provides no provider-operation retry guarantee.

The event is useful for bounded local review without retaining cryptographic inputs, outputs, provider diagnostics, approval evidence, or transport telemetry. Rule IDs can still reveal policy structure, so audit-reader access remains security-sensitive even though the event contains no secret key material.

A compromised trusted configuration source could remove configured restrictions, although it still cannot grant beyond intrinsic metadata. Protecting configuration provenance and administration therefore remains essential and is not solved by the port abstraction.

## Security Implications and Actionable Debt

The following high-priority debt is `actionable` before implementation or production claims:

* Refresh `REQ-KMS-KEY-POLICY-001` through `005` and `REQ-KMS-KEY-AUDIT-004` to the operation vocabulary, strict ordering, stable errors, evaluation identity, snapshot/version binding, durable release gate, conflict behavior, and secrecy rules in this decision. Until then they remain `@not-implemented` and `@needs-review`.
* Define executable behavior for absent, malformed, unavailable, empty, ambiguous, or unsupported policy snapshots and for rule composition. No implicit allow/deny default is approved by this ADR.
* Fix and test canonical encodings, finite field/collection/event bounds, duplicate-rule handling, deterministic rule ordering, timestamp capture, and the stable identity-conflict error.
* Design the concrete trusted configuration source, least-privilege file or service boundary, provenance and integrity controls, deployment ownership, safe update/rollback procedure, and behavior across restart. No administration or dynamic-reload capability may be inferred meanwhile.
* Integrate this gate with ADR 0011 without weakening its authorization, durable intent, at-most-once provider invocation, exact-result replay, or secrecy guarantees; add explicit requirements for both `SIGN_CONTENT` and `SIGN_PREHASHED` policy decisions.
* Implement and semantically validate crash, failed-force-acknowledgement, torn-write, corruption, capacity, concurrency, restart, identical-replay, conflicting-reuse, and audit-unavailability cases at the durable audit port. A local append API alone is insufficient evidence.
* Provide and validate actual inbound authentication, authorization policy, caller-identity binding, evaluation-ID issuance/collision controls, administrative separation of duties, and audit-reader authorization. Trusted caller input is not authentication.
* Design acknowledged external immutable/WORM delivery, tamper evidence, rollback resistance, retention, legal hold, export, monitoring, and incident response if those assurances are required. ADR 0009's local outbox provides none of them.
* Obtain independent security, privacy, records-management, PKI, regulatory, and compliance review before making production or certification claims.

## Alternatives Considered

**Treat configured policy as a mutation of `KeyMetadata.KeyUsage`.** Rejected because it erases the distinction between intrinsic capability and an additional configured restriction, obscures denial semantics, and can make policy appear to grant absent capability.

**Use one generic `SIGN` policy operation.** Rejected because it collapses `signContent` and `signPrehashed`, contrary to ADR 0006 and ADR 0011, and prevents policy from restricting the two input contracts independently.

**Expose a free-form expression language or provider conditions through domain contracts.** Rejected because it leaks parser and provider semantics, makes canonical equality and audit secrecy unstable, and broadens the attack surface. Initial rules are bounded typed values with canonical IDs.

**Enforce policy only inside the selected cryptographic provider.** Rejected because it makes policy provider-specific, can expose prohibited backend details, and does not guarantee a uniform pre-provider denial or audit boundary.

**Evaluate configured policy before authorization, lifecycle, or metadata usage.** Rejected because it leaks later-stage policy decisions for requests that should already have stopped and misclassifies earlier denials as policy outcomes.

**Return `KEY_POLICY_DENIED` before audit commit or enqueue the event asynchronously.** Rejected because the process can lose required denial evidence after the caller has observed the denial.

**Emit `POLICY_DENIED_OPERATION` for authorization, lifecycle, or metadata-usage denials.** Rejected because those stages have distinct semantics and configured policy was not the deciding gate.

**Derive `PolicyEvaluationId` from request, key, caller, content, digest, policy, provider, or trace data.** Rejected because derivation couples identity to sensitive or mutable values, exposes equality relationships, and prevents an independent caller-known retry identity.

**Append another event for every identical retry.** Rejected because retries would inflate one logical denial into multiple audit events. Exact canonical replay is a no-op; conflicting reuse fails closed.

**Record content, digest, result data, provider diagnostics, expressions, exceptions, or transport telemetry for investigation.** Rejected because those values are unnecessary for the canonical denial record and materially increase secrecy, privacy, portability, and retention risk.

**Include backend constraints, approvals, encryption/decryption, policy administration, or external WORM delivery now.** Deferred because each requires behavior and trust boundaries not established by the current requirements or this decision.

## Evidence

The architecture decision was explicitly accepted by the user on 2026-07-16 with “ok procedi” after review of ADR 0012 and clarification that `SIGN_CONTENT` and `SIGN_PREHASHED` name caller-input and trust-boundary contracts rather than direct elliptic-curve processing of arbitrary content. That response establishes the `Accepted` lifecycle status; implementation evidence remains separate.

Documentation evidence was reviewed on 2026-07-16. It supports the decision context but is not configured-policy implementation evidence:

* [ADR 0006 — Separate KMS and certificate bounded contexts from product deployment](0006-separate-kms-and-certificate-contexts-from-product-deployment.md) establishes the provider-neutral KMS boundary and the distinct `signContent`/`signPrehashed` contracts.
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md) establishes a restricted local durable append boundary, identity-aware no-op/conflict behavior for its validated slice, and explicit non-WORM limitations.
* [ADR 0011 — Establish durable audited KMS content signing and exact result replay](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md) preserves `SIGN_CONTENT` and future `SIGN_PREHASHED` audit semantics and expressly records `REQ-KMS-KEY-AUDIT-004` as absent.
* [`features/kms/key-policy.feature`](../../features/kms/key-policy.feature) currently marks `REQ-KMS-KEY-POLICY-001` through `005` `@not-implemented` and `@needs-review`; its broad usage, backend, approval, encryption, error-message, and audit wording requires review against this decision.
* [`features/kms/key-audit.feature`](../../features/kms/key-audit.feature) currently marks `REQ-KMS-KEY-AUDIT-004` `@not-implemented` and `@needs-review`; it does not yet define `PolicyEvaluationId`, durable denial release, conflict, commit-failure, snapshot/version, or complete secrecy behavior.
* [`features/kms/key-signing.feature`](../../features/kms/key-signing.feature) provides the current distinct `signContent` and `signPrehashed` requirement vocabulary; it is not configured-policy implementation evidence.

No production code, tests, or Gherkin changed as part of this acceptance and terminology refresh. C4 and ARC42 were synchronized separately for accepted-decision status and terminology; that documentation synchronization is not configured-policy implementation evidence.

## Related Requirements

* [`REQ-KMS-KEY-POLICY-001`](../../features/kms/key-policy.feature) — current SIGN-only policy wording; `@not-implemented`, `@needs-review`.
* [`REQ-KMS-KEY-POLICY-002`](../../features/kms/key-policy.feature) — current ENCRYPT-denial wording; `@not-implemented`, `@needs-review`, with encryption execution and audit deferred by this decision.
* [`REQ-KMS-KEY-POLICY-003`](../../features/kms/key-policy.feature) — current HSM-backend wording; `@not-implemented`, `@needs-review`, and explicitly deferred.
* [`REQ-KMS-KEY-POLICY-004`](../../features/kms/key-policy.feature) — current approval wording; `@not-implemented`, `@needs-review`, and explicitly deferred.
* [`REQ-KMS-KEY-POLICY-005`](../../features/kms/key-policy.feature) — current policy-denial audit wording; `@not-implemented`, `@needs-review`.
* [`REQ-KMS-KEY-AUDIT-004`](../../features/kms/key-audit.feature) — current `POLICY_DENIED_OPERATION` wording; `@not-implemented`, `@needs-review`.
* [`REQ-KMS-SIGNING-001` through `005`](../../features/kms/key-signing.feature) — existing original-content signing vocabulary and metadata/lifecycle denial context; not configured-policy evidence.
* [`REQ-KMS-SIGNING-006` and `007`](../../features/kms/key-signing.feature) — existing separate prehashed-signing vocabulary; not configured-policy or policy-denial-audit evidence.

## Related ADRs

* [ADR 0006 — Separate KMS and certificate bounded contexts from product deployment](0006-separate-kms-and-certificate-contexts-from-product-deployment.md)
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md)
* [ADR 0011 — Establish durable audited KMS content signing and exact result replay](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md)
