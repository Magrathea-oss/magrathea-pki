# ADR 0012 — Enforce provider-neutral configured key policy with durable denial audit

## Status

Accepted.

Accepted on 2026-07-16. After reviewing ADR 0012 and the clarified `SIGN_CONTENT`/`SIGN_PREHASHED` terminology recorded below, the user explicitly responded “ok procedi.” That explicit acceptance establishes this ADR's decision lifecycle status; it does not by itself establish implementation completion.

Historical implementation-status snapshot (checked 2026-07-16 at repository HEAD `72f9bc8945d748ac0714eed5fe698f70181f985a`): `@implemented-and-validated` for the restricted-local audited `SIGN_CONTENT` scope in `REQ-KMS-KEY-POLICY-001`, `002`, `005`, and `REQ-KMS-KEY-AUDIT-004`. These four declarations expand to 87 unique cases (`1+8+7+71`). `REQ-KMS-KEY-POLICY-003` HSM-backend constraints and `004` approval constraints remain `@placeholder`; audited `SIGN_PREHASHED` remains absent. This status makes no deployed end-to-end, production-readiness, external immutable/WORM, hostile-rollback-resistance, security-certification, regulatory-conformity, or compliance claim.

Current declared Gherkin status (checked 2026-08-09 under baseline `BL-P0-SEMANTIC-20260808-001` after feature patch SHA-256 `f1c038d08913686a522017ebf8233fe9e23626a451ac0fb35dcbbbd6152ab313`): `REQ-KMS-KEY-POLICY-001` is `@partial` (one case) because its audited signing path uses the manually serialized proprietary signing-result v1 format. `REQ-KMS-KEY-POLICY-002`, `005`, and `REQ-KMS-KEY-AUDIT-004` remain `@implemented-and-validated` (86 cases total); `REQ-KMS-KEY-POLICY-003` and `004` remain `@placeholder`. This current declaration does not alter the Accepted lifecycle, erase the dated green semantic evidence below, or establish P0 completion, serialization or compliance conformance, production readiness, WORM assurance, or broader assurance.

## Context

ADR 0006 places provider-neutral key lifecycle and cryptographic-operation contracts inside KMS. ADR 0009 establishes a restricted durable local audit-outbox boundary while expressly making no external immutable/WORM or compliance claim. ADR 0011 preserves `signContent` and `signPrehashed` as different provider-neutral operations and establishes a separate durable protocol for the behavior-backed audited `signContent` slice; its current declaration is `@partial` under the serialization-delegation gate.

`KeyMetadata` already carries `KeyUsage`, but intrinsic key capability intent is not the same concern as a configured operational policy. Combining them into one “effective usage” value would hide whether the key itself lacks a capability or an independently configured policy denied its use. It could also let a policy appear to grant a capability that was never admitted in metadata.

At acceptance, [`features/kms/key-policy.feature`](../../features/kms/key-policy.feature) still used broad `SIGN` and `ENCRYPT_DECRYPT` wording, and [`REQ-KMS-KEY-AUDIT-004`](../../features/kms/key-audit.feature) lacked the evaluation-identity and durable-release protocol. The executable requirements were subsequently refined without changing this Accepted decision. The current files declare `REQ-KMS-KEY-POLICY-001` `@partial` because its audited signing path uses the noncompliant manually serialized signing-result v1 format; `REQ-KMS-KEY-POLICY-002`, `005`, and `REQ-KMS-KEY-AUDIT-004` remain `@implemented-and-validated`; and `REQ-KMS-KEY-POLICY-003` and `004` deliberately remain placeholders rather than implementation claims.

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

Operation-specific structural validation, locking, and durability protocols may impose additional preconditions, but they may not reorder these admission decisions or permit provider entry after a denial. In the implemented ADR 0011 composition, authorization, lifecycle, and intrinsic usage run before signing-operation binding reconciliation. An exact ADR 0011 terminal replay then bypasses current configured-policy evaluation: it returns the already committed exact result without reading `ActivePolicySnapshotPort`, reserving new journal capacity, writing a new signing intent, or invoking the provider. This is replay of a completed operation, not admission of a new cryptographic effect. If no exact terminal result exists, configured policy must allow `SIGN_CONTENT` before any new ADR 0011 journal reservation, signing intent, or provider invocation. ADR 0011's distinct operation identity and durable signing protocol remain separate and are not replaced by `PolicyEvaluationId`.

### Immutable policy values and typed rules

The domain and application contracts use immutable, bounded, canonical values for:

* `PolicyId`;
* policy version;
* policy rule ID; and
* `PolicyEvaluationId`.

Each value has one canonical representation and exact equality semantics. The implemented executable scope fixes `PolicyId`, `PolicyRuleId`, and `PolicyEvaluationId` as canonical 16-byte values encoded as exactly 22 unpadded base64url characters. `PolicyVersion` is 1 through `9223372036854775807` with a minimal unsigned base-10 wire form and no leading zero. Invalid, non-canonical, or out-of-bound values are rejected at the trusted configuration or inbound boundary before policy evaluation or audit serialization.

A policy snapshot contains its canonical `PolicyId`, immutable version, and 1 through 64 typed rules identified by unique canonical rule IDs. Duplicate IDs and empty snapshots are invalid. Rules are copied into immutable storage and sorted by the ASCII order of their canonical IDs, independent of map, parser, provider, or filesystem iteration order.

The implemented evaluator is deterministic for `SIGN_CONTENT`: every matching `DENY` takes precedence over every matching `ALLOW`; all matching denial IDs are returned in canonical order; an `ALLOW` is returned only when at least one matching allow exists and no matching denial exists; and no matching rule fails closed as `KEY_POLICY_DENIED` with an empty denial-ID list. A missing or unavailable snapshot returns `KEY_POLICY_SNAPSHOT_UNAVAILABLE`; invalid snapshot content returns `KEY_POLICY_SNAPSHOT_INVALID`. Neither snapshot failure is a policy decision, emits `POLICY_DENIED_OPERATION`, or reaches ADR 0011 admission.

There is no free-form policy expression language in this decision. Raw configuration expressions, parser structures, source locations, scripts, provider conditions, or provider-native mechanisms must not cross the trusted configuration adapter into domain or application contracts. They must not appear in application errors or audit events. Backend constraints, approval artifacts, and quorum state are not typed rules in the initial scope.

### Active policy snapshot through an outbound port

The application obtains the active policy through an outbound port. The port returns one immutable, bounded, provider-neutral policy snapshot. One evaluation is pinned to exactly one `PolicyId` and version: rules, decision, denial error, and audit event for that evaluation all use that same snapshot. The application must not combine rules or identifiers from multiple reads or versions.

The implemented `ActivePolicySnapshotPort` is only a trusted read boundary with one `readActiveSnapshot()` operation. “Trusted” means that the application accepts the validated, canonical snapshot supplied at that boundary as configured policy input. The port has no policy-administration, persistence, provenance, administrator-authentication, authorization, approval, distribution, signing, rollout, or dynamic-reload capability. Acceptance fixtures supply the port; there is no production active-snapshot adapter or policy-management implementation in this scope.

If dynamic replacement is designed later, an in-flight evaluation must retain its original immutable snapshot and version. A retry that cannot recover or re-establish the original committed denial binding fails closed and cannot reach the provider; this ADR does not turn policy evaluation identity into provider-result replay.

### Caller-known policy evaluation identity

Every configured-policy evaluation carries one canonical `PolicyEvaluationId` that is known to and supplied by the caller before evaluation begins. It is the retry and policy-denial audit identity. It is never derived, wholly or partly, from a request, key handle, caller identity, content, digest, plaintext, ciphertext, signature, policy, rule, provider value, credential, approval artifact, network request, trace, or span.

The issuance mechanism remains outside this scope. The executable requirement fixes the canonical encoding described above while preserving the non-derived, caller-known, bounded contract. `PolicyEvaluationId` does not replace ADR 0011's `SigningOperationId` and does not make an allowed provider operation idempotent or replayable.

After authorization, lifecycle, and metadata usage have allowed progress, the configured-policy stage reconciles `PolicyEvaluationId` with any already committed policy-denial event before provider entry. A matching committed denial is replayed as the same `KEY_POLICY_DENIED` result without another audit write, snapshot read, or clock read. A committed identity bound to a different canonical event fails closed as `POLICY_EVALUATION_ID_CONFLICT`: no requested denial is released, the original event remains unchanged, and the provider remains uncalled.

### Durable policy-denial event and release boundary

When configured-policy evaluation denies, the application constructs one canonical event of type `POLICY_DENIED_OPERATION`. Exactly one such event for the `PolicyEvaluationId` must be durably committed before `KEY_POLICY_DENIED` is released to the caller.

The append contract is identity-aware:

* the same `PolicyEvaluationId` plus the same canonical event is idempotent, performs no new write, and permits release or replay of the same `KEY_POLICY_DENIED` result;
* the same `PolicyEvaluationId` plus a different canonical event is an identity conflict and fails closed without changing the committed event; and
* no conflict, refusal, or uncertain commit permits provider invocation.

The first committed denial fixes the event's original timestamp and canonical field values. Matching replay preserves that event unchanged; it does not assign a new timestamp or append another event.

If the required event commit cannot be established, the application returns the stable error `POLICY_DENIAL_AUDIT_COMMIT_FAILURE`. It withholds `KEY_POLICY_DENIED`, releases no successful operation result, and never calls the provider.

The implemented local format is outbox format 2: an 8-byte header and a 16-MiB maximum, followed by one immutable 8576-byte extent per `PolicyEvaluationId`. Each extent contains a 128-byte allocation, 4096-byte primary event slot, 128-byte primary marker, 4096-byte recovery event slot, and 128-byte recovery marker. Capacity for the complete extent is checked before mutation. The identity- and canonical-event-hash-bound allocation is forced before an event; a complete event is forced before a bound selecting marker is written and forced. Only that forced marker establishes commitment.

Complete checksum-valid bytes whose force acknowledgement failed are preserved and re-forced unchanged. Physically torn primary event or marker bytes are preserved and recovery uses the immutable sibling path; recovery itself releases no audit-port acknowledgement, and only a later exact retry may acknowledge the established commitment. Complete non-prefix corruption, invalid marker bindings, illegal extent states, unsupported formats, exhaustion, or ambiguous duplicate identity fail closed without scanning past, rewriting, truncating, deleting, replacing, or reusing evidence. Canonical fields use strict UTF-8, malformed UTF-16 is rejected without replacement, and filesystem admission requires an owner process directory no broader than `0700`, an owner process regular file no broader than `0600` with link count one, no-follow stable identity checks, and exclusive locking. This is restricted local durability only; format 2 is not immutable external evidence or WORM storage.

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

Those concerns require separate requirements, security review, and architectural decisions. `REQ-KMS-KEY-POLICY-003` HSM-backend policy and `004` approval/quorum policy remain explicit `@placeholder` scenarios. Audited `SIGN_PREHASHED` likewise remains absent; implemented policy enforcement and denial audit cover only the audited `SIGN_CONTENT` path.

## Consequences

Metadata capability and configured policy remain independently observable. A caller can distinguish intrinsic `KEY_USAGE_DENIED` from configured `KEY_POLICY_DENIED`, while a configured allow can never widen the key's metadata capability.

The KMS gains one provider-neutral policy vocabulary that preserves the security-relevant difference between original-content and prehashed signing. Provider adapters receive a call only after authorization, lifecycle, metadata usage, and configured policy all allow it.

Policy-denial availability now depends on durable audit availability. A denied request receives `POLICY_DENIAL_AUDIT_COMMIT_FAILURE`, rather than `KEY_POLICY_DENIED`, when the event commit cannot be established. This fail-closed choice can reduce availability and makes audit capacity, locking, corruption handling, and durability latency part of the denial-response path.

Stable evaluation identity and canonical event equality make exact denial-event replay a no-op and prevent a reused identity from silently changing key, caller, operation, policy version, denying rules, timestamp, or outcome. The identity deliberately provides no provider-operation retry guarantee.

The event is useful for bounded local review without retaining cryptographic inputs, outputs, provider diagnostics, approval evidence, or transport telemetry. Rule IDs can still reveal policy structure, so audit-reader access remains security-sensitive even though the event contains no secret key material.

A compromised trusted configuration source could remove configured restrictions, although it still cannot grant beyond intrinsic metadata. Protecting configuration provenance and administration therefore remains essential and is not solved by the port abstraction.

## Security Implications and Remaining Actionable Debt

The implemented scope closes the original executable-definition debt for `REQ-KMS-KEY-POLICY-001`, `002`, `005`, and `REQ-KMS-KEY-AUDIT-004`. The following debt remains `actionable` before broader or production claims:

* Design a concrete least-privilege active-policy source and production adapter, including provenance and integrity controls, deployment ownership, safe update/rollback, restart behavior, and any separately approved administration or dynamic reload. `ActivePolicySnapshotPort` supplies none of those capabilities.
* Define and implement audited `SIGN_PREHASHED` policy admission without collapsing its caller-asserted digest-provenance boundary into `SIGN_CONTENT`.
* Keep `REQ-KMS-KEY-POLICY-003` HSM-backend constraints and `004` approval/quorum constraints as placeholders until separate decisions and executable semantics exist.
* Extend storage-fault, concurrency, restart, and multi-fault hardening beyond the validated format-2 matrix. The current force, tear, corruption, capacity, and filesystem cases are substantial but not exhaustive.
* Provide and validate actual inbound authentication, authorization policy, caller-identity binding, evaluation-ID issuance/collision controls, administrative separation of duties, and audit-reader authorization. Trusted caller input is not authentication.
* Design acknowledged external immutable/WORM delivery, tamper evidence, hostile rollback resistance, retention, legal hold, export, monitoring, and incident response if those assurances are required. The local outbox provides none of them.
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

The architecture decision was explicitly accepted by the user on 2026-07-16 with “ok procedi” after review of ADR 0012 and clarification that `SIGN_CONTENT` and `SIGN_PREHASHED` name caller-input and trust-boundary contracts rather than direct elliptic-curve processing of arbitrary content. That response establishes the `Accepted` lifecycle status; the implementation evidence below is separate.

Implementation, Gherkin, test, ADR 0011, and repository-history evidence was re-read and replayed on 2026-07-16 at repository HEAD `72f9bc8945d748ac0714eed5fe698f70181f985a`:

* [`PolicyEvaluator`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicyEvaluator.java) and [`PolicySnapshot`](../../trust-engine-kms-domain/src/main/java/com/magrathea/trustengine/kms/policy/PolicySnapshot.java) implement immutable canonical ordering, duplicate rejection, deterministic matching, deny precedence, explicit allow, and fail-closed no-match behavior. [`PolicyEnforcedAuditedSignContentUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/signing/PolicyEnforcedAuditedSignContentUseCase.java) integrates the trusted snapshot read, snapshot failure mapping, identity reconciliation, clock capture, denial commit, and new-operation `SIGN_CONTENT` admission before ADR 0011 reservation, intent, or provider entry.
* [`AuditedSignContentUseCase`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/signing/AuditedSignContentUseCase.java) performs authorization, lifecycle, intrinsic-usage, operation-binding conflict, and exact terminal replay before invoking the configured-policy callback for a new operation. Consequently, an exact committed ADR 0011 terminal replay bypasses current policy and reads no active snapshot; it does not re-admit or re-invoke the provider. The pre-existing unwrapped compatibility entry point also remains non-policy-enforcing and makes no configured-policy claim.
* [`ActivePolicySnapshotPort`](../../trust-engine-kms-application/src/main/java/com/magrathea/trustengine/application/kms/encryption/ActivePolicySnapshotPort.java) exposes only `readActiveSnapshot()`. Repository search found only acceptance-fixture suppliers, not a production adapter. It provides no administration, persistence, provenance, authentication, authorization, approval, distribution, or reload capability.
* [`RestrictedLocalPolicyDenialAuditOutboxAdapter`](../../trust-engine-kms-infrastructure/src/main/java/com/magrathea/trustengine/infrastructure/kms/audit/RestrictedLocalPolicyDenialAuditOutboxAdapter.java) implements format 2's immutable 8576-byte identity extents, forced allocation/event/marker ordering, primary/recovery selection, exact no-op replay, identity conflict, force-acknowledgement recovery, torn-frame preservation, complete-corruption rejection, 16-MiB capacity admission, owner-only no-follow filesystem checks and lock, strict UTF-8 admission, and bounded canonical event secrecy. It is a local file adapter, not WORM or hostile-rollback-resistant storage.
* Repository history records the main implementation and promotion sequence: explicit allowance in `ad09105`/`e12f87f`; durable denial storage and hardening from `743d3b8` through `0ec4a74`, promoted in `8104d30`; denial reconciliation in `c1b8685`, promoted in `0eb4fac`; and admission failures/order in `86689bf`, promoted in `72f9bc8`.
* [`REQ-KMS-KEY-POLICY-001`, `002`, and `005`](../../features/kms/key-policy.feature) are `@implemented-and-validated` and expand to 1, 8, and 7 cases. [`REQ-KMS-KEY-AUDIT-004`](../../features/kms/key-audit.feature) is `@implemented-and-validated` and expands to 71 cases: canonical commit and replay, seven conflicts, four failed-force paths, two torn-primary paths, twenty complete event corruptions, six marker-binding corruptions, seventeen illegal/corrupt extent states, capacity refusal, three malformed-UTF-16 inputs, and nine unsafe/unsupported filesystem boundaries. `REQ-KMS-KEY-POLICY-003` and `004` remain placeholders.
* [ADR 0011](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md) was checked for the separate operation identity and exact-result replay boundary. Its evidence was recorded at the earlier `cd72edd8` snapshot, when `REQ-KMS-KEY-AUDIT-004` was still absent; later repository history supplies the implementation evidence recorded here without changing ADR 0011's accepted signing decision.

Fresh semantic validation used:

```text
mvn -pl trust-engine-kms-acceptance-tests -am -Dtest=KmsKeyPolicyCucumberTest,KmsKeyPolicyGateCucumberTest,KmsKeyPolicyDenialCucumberTest,KmsPolicyDenialAuditCucumberTest -Dsurefire.failIfNoSpecifiedTests=false test
```

The build passed. The isolated requirement runners passed 1/1 scenario and 21/21 steps for policy `001`, 8/8 and 112/112 for policy `002`, 7/7 and 147/147 for policy `005`, and 71/71 and 889/889 for audit `004`: 87 unique scenarios and 1169 steps in total.

This evidence remains deliberately restricted. Policy execution is validated only for audited `SIGN_CONTENT`; there is no audited `SIGN_PREHASHED`, HSM-backend policy, approval/quorum policy, production active-snapshot adapter, policy-management plane, deployed authentication/authorization path, or deployed end-to-end validation. Caller identity remains trusted inbound input rather than authentication proof. Format 2 is local-only and provides no external immutable/WORM assurance or protection against privileged coordinated mutation, deletion, truncation, replacement, or rollback. The validated fault matrix is not exhaustive, and no production, certification, regulatory, or compliance claim is made.

### Current status reconciliation (checked 2026-08-09)

Under baseline `BL-P0-SEMANTIC-20260808-001`, feature patch SHA-256 `f1c038d08913686a522017ebf8233fe9e23626a451ac0fb35dcbbbd6152ab313` yields 18 feature files, 167 unique requirement declarations, 177 scenario definitions, and 426 pickles. Declaration statuses are 78 `@implemented-and-validated`, 67 `@partial`, 8 `@not-implemented`, and 14 `@placeholder`; expanded-case statuses are 268, 136, 8, and 14 respectively. Within this ADR, `REQ-KMS-KEY-POLICY-001` is `@partial` (one case); `REQ-KMS-KEY-POLICY-002`, `005`, and `REQ-KMS-KEY-AUDIT-004` remain `@implemented-and-validated` (86 cases total); and both placeholders are unchanged.

Clean semantic evidence remains separate from that compliance status. The post-tag Java 21 full Maven `test` run passed all 22 reactor modules: KMS reported 679 tests, 0 failures, 0 errors, and 418 skipped; X.509 reported 138 tests, 0 failures, 0 errors, and 46 skipped; web reported 3/3 passing. The log is `<tmp>/magrathea-pki-gherkin-status-postchange-jdk21-mvn-test.log`, SHA-256 `eeb20704dd3d8cc9854f18eaa8044baa232519ccb8ca14f2591655e08d033247`. This green run does not satisfy the serialization-delegation gate or promote P0, serialization/compliance, production, WORM, or assurance status.

## Related Requirements

* [`REQ-KMS-KEY-POLICY-001`](../../features/kms/key-policy.feature) — explicit `SIGN_CONTENT` allowance without implying `SIGN_PREHASHED`; `@partial` because the audited signing path uses the manually serialized proprietary signing-result v1 format.
* [`REQ-KMS-KEY-POLICY-002`](../../features/kms/key-policy.feature) — strict admission precedence, deny/no-match behavior, snapshot failures, and no provider effect after refusal; `@implemented-and-validated`.
* [`REQ-KMS-KEY-POLICY-003`](../../features/kms/key-policy.feature) — HSM-versus-software backend constraints; `@placeholder`, `@needs-adr`.
* [`REQ-KMS-KEY-POLICY-004`](../../features/kms/key-policy.feature) — approval/quorum constraints; `@placeholder`, `@needs-adr`.
* [`REQ-KMS-KEY-POLICY-005`](../../features/kms/key-policy.feature) — durable denial release, exact replay, conflict, and commit-failure semantics under `PolicyEvaluationId`; `@implemented-and-validated`.
* [`REQ-KMS-KEY-AUDIT-004`](../../features/kms/key-audit.feature) — canonical bounded format-2 `POLICY_DENIED_OPERATION` durability and recovery; `@implemented-and-validated`.
* [`REQ-KMS-SIGNING-001` through `005`](../../features/kms/key-signing.feature) — implemented original-content signing behavior defining `SIGN_CONTENT`; not by themselves configured-policy evidence.
* [`REQ-KMS-SIGNING-006` and `007`](../../features/kms/key-signing.feature) — implemented non-audited prehashed-signing behavior defining `SIGN_PREHASHED`; audited `SIGN_PREHASHED` remains absent.

## Related ADRs

* [ADR 0006 — Separate KMS and certificate bounded contexts from product deployment](0006-separate-kms-and-certificate-contexts-from-product-deployment.md)
* [ADR 0009 — Gate key-generation success on a durable local audit outbox](0009-gate-key-generation-success-on-durable-local-audit-outbox.md)
* [ADR 0011 — Establish durable audited KMS content signing and exact result replay](0011-establish-durable-audited-kms-content-signing-and-exact-result-replay.md)
