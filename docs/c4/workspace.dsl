workspace "Magrathea PKI - Trust Product Families" "Designed C4 architecture for the standalone KMS and PKI+KMS product families. Planned elements are not claims of implemented or deployed capability." {

  model {
    consumer = person "Trust Service Consumer" "Application or service that uses key management, signing, encryption, or certificate capabilities."
    raOperator = person "Registration Authority Operator" "Validates certificate requests and registration evidence before issuance."
    caOperator = person "Certificate Authority Operator" "Administers protocol-specific certificate authorities and their lifecycle."
    kmsOperator = person "KMS Operator" "Administers keys, custody policy, and permitted cryptographic operations."
    complianceOfficer = person "Compliance Officer" "Reviews policy conformance and audit evidence."

    magrathea = softwareSystem "Magrathea Trust Products" "Product-owned trust platform delivered as a standalone KMS product family or as a PKI+KMS product family. Delivery variants are server-api, server-web, client-gui, and desktop-gui." {
      tags "Designed"
      properties {
        "Architecture status" "Designed; implementation evidence is partial and deployment is planned"
        "Product families" "Standalone KMS; PKI+KMS"
        "Executable requirement inventory" "Gherkin as of e12f87f: 12 feature files, 105 unique requirement IDs, and 208 expanded cases. Inventory counts are not implementation evidence."
        "Requirement status inventory" "65 @implemented-and-validated IDs / 108 cases; 29 @not-implemented IDs / 89 cases; 11 @placeholder IDs / 11 cases."
      }

      serverApi = container "server-api" "Planned headless server delivery variant. Exposes product APIs and delegates to the selected local bounded contexts; it contains no domain rules." "Java 21 / Spring Boot 4 (planned)" {
        tags "DeliveryVariant", "Planned"
      }

      serverWeb = container "server-web" "Planned server delivery variant that serves the shared web UI. The browser-hosted UI calls server-api; server-web does not own trust-domain behavior." "Web server and shared web UI (planned)" {
        tags "DeliveryVariant", "Planned"
      }

      clientGui = container "client-gui" "Planned client delivery variant that embeds the shared web UI in a desktop shell and calls a remote server-api." "Desktop webview shell (planned)" {
        tags "DeliveryVariant", "Planned"
      }

      desktopGui = container "desktop-gui" "Planned self-contained desktop delivery variant that embeds the shared web UI, a local API, and selected local trust contexts. Intended for disconnected operation, root CA ceremonies, and CVC administration." "Desktop application with embedded local runtime (planned)" {
        tags "DeliveryVariant", "Planned"
      }

      kms = container "KMS" "Foundational upstream bounded context for provider-neutral key lifecycle, cryptographic operations, audit, policy, and custody selection." "Java 21 libraries; no server runtime" {
        tags "BoundedContext", "Foundational", "Partial"
        properties {
          "Product families" "Standalone KMS; PKI+KMS"
          "Dependency rule" "Must not depend on certificate protocol types"
          "Executable requirement inventory" "The six KMS feature files contain 56 unique requirement IDs expanding to 97 cases as of e12f87f. Inventory counts are not implementation evidence."
          "Implementation evidence" "Restricted EC P-256 generation, ordered admission, enabled-key access, disable, content and prehashed signing, explicit-ALLOW policy admission for audited SIGN_CONTENT, exact audited-result replay, conservative recovery, local signing protocol locking, and terminal logical destruction have acceptance evidence."
          "Policy-allow evidence" "REQ-KMS-KEY-POLICY-001 validates PolicyEnforcedAuditedSignContentUseCase with one pinned ActivePolicySnapshotPort read and deterministic explicit ALLOW for SIGN_CONTENT after authorization, lifecycle, and intrinsic SIGN eligibility but before a new ADR 0011 reservation, intent, or provider effect."
          "Policy-allow boundaries" "Exact committed terminal replay is resolved before current-policy evaluation. The legacy AuditedSignContentUseCase entry point remains explicitly policy-neutral. Stable denial and snapshot-failure mapping, denial audit/store/replay/conflict, administration, persistence, authentication, and provenance are not implemented."
          "Admission ordering" "Durable custody and recovery-index PENDING_AUDIT commit -> durable exact matching KEY_CREATED outbox commit -> durable recovery-index ENABLED transition -> release success."
          "Creation-audit evidence" "Evidence for REQ-KMS-KEY-AUDIT-001 establishes exactly one local KEY_CREATED event bound to the returned opaque KeyHandle, trusted caller input certificate-service, and occurredAt equal to KeyMetadata.createdAt. The event schema and raw outbox exclude private, secret, and PKCS#8 material; a fresh adapter reopen returns the exact event and unchanged bytes."
          "Creation-audit validation boundary" "The evidence exercises the real GenerateKeyUseCase, restricted PlainFileKeyStoreAdapter, RestrictedLocalKeyAuditOutboxAdapter, a fixed application Clock, and durability observers that delegate to the real force boundaries before recording order. It validates creation-evidence schema, binding, order, secrecy, and exact reopen; the generation result, lifecycle, custody, and recovery contracts remain owned by their separate requirements."
          "Creation-audit nonclaims" "Trusted caller input is not authentication. Key generation has no stable request or event identity and no exact replay/result lookup. The local evidence is not WORM, has no authenticated tamper evidence or cryptographic anchoring, does not protect against privileged filesystem mutation, deletion, truncation, or rollback, and provides no external archive or delivery acknowledgement, retention or export policy, or compliance evidence."
          "Lifecycle behavior" "PENDING_AUDIT, ENABLED, DISABLED, DESTROYING, and DESTROYED have stable wire identities. Only ENABLED permits cryptographic use. Normal destruction begins from ENABLED or DISABLED as irreversible DESTROYING and completes only from DESTROYING as DESTROYED; legal transitions create distinct immutable metadata snapshots while invalid sources fail with typed domain rejection."
          "Client access" "Ordinary listing returns opaque handles and complete metadata for latest committed ENABLED keys without an ordering guarantee. Metadata read by opaque handle succeeds for ENABLED keys. PENDING_AUDIT, DISABLED, DESTROYING, and DESTROYED are excluded from ordinary listing and receive typed direct-read and cryptographic-use denial."
          "Fail-closed pending state" "PENDING_AUDIT survives restart. Internal reconciliation reports lifecycle state and exact matching-event existence without writing either store."
          "Recovery and disposition" "Audit-persistence failure, activation-persistence failure, and the validated pre-audit, post-audit, and torn-activation crash windows leave the latest complete state PENDING_AUDIT and release no success. Recovery performs no automatic activation, quarantine, deletion, disposition, or torn-frame repair."
          "Destruction result replay" "Completed destruction is replayed exactly from durable tombstone data only when DestructionOperationId, KeyHandle, original caller, and matching committed KEY_DESTROYED evidence agree. Network request identity is not part of replay binding. Other use cases, including key generation, do not claim request/result replay."
          "Implemented terminal destruction" "A supplied DestructionOperationId binds durable irreversible DESTROYING intent, in-process per-handle admission closure and drain, restricted provider namespace removal, a permanent DESTROYED tombstone, and one later local KEY_DESTROYED append before success. Authorized restart recovery resumes or recognizes the established operation without reopening lifecycle state, and completed exact-match retries reconstruct the original non-secret result without repeating provider destruction or durable terminal writes."
          "Mediated destruction-audit identity" "For KEY_DESTROYED appends through KeyDestructionAuditPort, DestructionOperationId is resolved before append positioning, writing, or forcing. Equivalent content is an idempotent no-op; different content receives AUDIT_EVENT_IDENTITY_CONFLICT without changing the original durable event. This is only mediated local-outbox behavior, not protection from direct storage tampering."
          "Destruction gaps" "Not implemented: cross-process admission closure and drain; race-resistant directory-relative deletion; external immutable audit delivery or archival; actual media sanitization; managed-copy discovery, disposition, or lifecycle process; unknown-versus-destroyed API behavior; deployed API/server; encrypted software custody; or HSM and external-provider custody destruction."
          "Signing evidence" "Implemented provider-neutral signContent and verifyContent accept original bytes; selected SHA_256_WITH_ECDSA applies SHA-256 exactly once inside KMS/JCA before ECDSA. The separate implemented signPrehashed contract accepts exactly 32 bytes asserted by the caller to be SHA-256; KMS validates the selected algorithm and input shape but cannot prove digest provenance, and a no-digest mechanism prevents double hashing. ECDSA signatures cross the KMS boundary as DER ECDSA-Sig-Value, and completed content verification returns VALID or INVALID."
          "Signing authorization" "The implemented signing use cases check lifecycle eligibility before SIGN usage. Typed lifecycle or usage denial stops before their configured signing provider port; the signPrehashed denial branches are implemented but not separately acceptance-validated."
          "Signing limitations" "No deployed signing API or authentication adapter, production or external signing provider, production journal-key custody, PKCS #11 or HSM signing path, audited signPrehashed, external immutable archive, or compliance support is claimed."
          "Audited content-signing protocol" "The restricted-local coordinator orders durable reservation, KEY_SIGNING_INTENT, at-most-once provider invocation, exact encrypted terminal result, terminal audit, and response release."
          "Audited content-signing recovery" "Exact completed retries replay without provider invocation or store mutation. Missing terminal audit is appended before replay; committed intent without a complete result becomes durable uncertainty without re-signing."
          "Audited content-signing storage" "Immutable primary/recovery slots preserve reservation, terminal-result, and signing-event evidence across failed force acknowledgement and torn writes without rewriting possibly durable bytes."
          "Audited content-signing boundaries" "The result journal, signing audit outbox, and owner-only OS lock are restricted-local implementations. SigningResultJournalKeyProvider is only an implemented outbound port; external or production key custody is absent. Neither local store is WORM or an external immutable archive."
          "Destruction assurance boundary" "The typed restricted-plaintext report claims logical KMS destruction, final PKCS#8 namespace unlink, and custody-directory fsync. It explicitly disclaims NIST SP 800-88 clear, purge, destroy, and cryptographic erase; NIST SP 800-57 removal of all physical or electronic traces; FIPS 140-3 validated zeroization; ETSI conformity; forensic irrecoverability; and removal from filesystem journals, remapped or overprovisioned cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory. Guidance directs operators to separate media-sanitization and managed-copy disposition policies without claiming those policies or processes exist."
          "Absent capability" "No deployed inbound server/API or authentication adapter, automatic pending-key repair, external or production signing provider, production journal-key custody, external audit delivery, immutable/WORM archive, media sanitization, encrypted software custody, PKCS #11 or HSM integration, or compliance support."
        }

        keyService = component "GenerateKeyUseCase" "Implemented restricted key-generation entry point. It constructs immutable GENERATED metadata in PENDING_AUDIT, requests durable custody, delegates the remaining ordered admission phases, and releases only the resulting ENABLED handle, public key, and metadata after durable completion." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Boundary" "Caller identity is supplied to the use case; no inbound server/API or authentication adapter is claimed."
            "Replay limitation" "No request identity, idempotent retry, or prior-result replay contract is implemented; post-ENABLED/pre-response ambiguity remains."
          }
        }
        keyAdmissionCompletion = component "CompletePendingKeyAdmissionUseCase" "Implemented admission continuation for a durably custodied PENDING_AUDIT key. It durably records the exact matching KEY_CREATED event, creates the legal ENABLED metadata snapshot, durably appends that transition, and returns success only afterward. Audit or activation persistence failure propagates without a successful result." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
        }
        keyLifecycleModel = component "Key Lifecycle Model" "Implemented provider-neutral domain behavior for stable PENDING_AUDIT, ENABLED, DISABLED, DESTROYING, and DESTROYED identities; cryptographic usability only in ENABLED; normal terminal-destruction entry only from ENABLED or DISABLED; and terminal completion only from DESTROYING. Each legal transition preserves algorithm, usages, label, origin, and createdAt in a distinct immutable metadata snapshot; invalid sources receive a typed transition rejection." "Java 21 domain component (implemented)" {
          tags "Implemented"
        }
        keyClientAccess = component "KeyClientAccessUseCase" "Implemented provider-neutral client-access use case. It lists opaque handles with complete metadata for all latest committed ENABLED keys without promising order, reads complete metadata for one ENABLED key by opaque handle, and applies typed direct-read or cryptographic-use denial to non-usable lifecycle states, including DESTROYING and DESTROYED. Its explicit admission lease can share the in-process per-handle coordinator with destruction; the implemented content-signing use cases perform their own metadata-first eligibility checks and are not yet integrated with that lease." "Java 21 application component (implemented restricted-custody slice)" {
          tags "Restricted", "Implemented"
        }
        disableKey = component "DisableKeyUseCase" "Implemented provider-neutral lifecycle use case. It recovers the latest committed metadata, requests the immutable ENABLED-to-DISABLED domain transition, durably appends the resulting metadata through KeyCustodyPort, and returns the DISABLED metadata only after that commit. It implements no re-enable, destroy, or lifecycle audit event." "Java 21 application component (implemented restricted-custody slice)" {
          tags "Restricted", "Implemented"
        }
        keyAdmissionReconciler = component "ReconcilePendingKeyAdmissionUseCase" "Implemented internal-only, read-only recovery use case. For a supplied handle and caller identity it recovers the latest complete custody metadata and reports lifecycle state plus whether the exact KEY_CREATED event matches type, handle, caller, and creation time. It exposes no private material and performs no activation, quarantine, deletion, disposition, or repair." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
        }
        keyDestruction = component "DestroyKeyUseCase" "Implemented provider-neutral orchestration for fresh terminal logical destruction and completed-operation replay. A fresh operation authorizes the caller, durably closes and drains in-process use admission with irreversible DESTROYING, invokes restricted provider removal, commits the permanent DESTROYED tombstone and matching KEY_DESTROYED event, and releases success only after both terminal records are durable. A completed exact-match retry reconstructs the original result from durable evidence without fresh authorization or repeated effects." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Source states" "Normal destruction is implemented from ENABLED or DISABLED. PENDING_AUDIT is never deleted automatically and requires a future explicit authorized disposition."
            "Replay binding" "Replay requires the same DestructionOperationId, KeyHandle, and original caller plus exact committed KEY_DESTROYED evidence. Network request IDs may differ and are excluded from durable binding."
            "Conflict and authorization behavior" "A reused operation identity with a different handle or caller receives a typed binding conflict. A fresh operation identity for an already destroyed handle crosses fresh authorization before typed already-destroyed rejection. Missing matching audit evidence makes replay unavailable and is not silently repaired by this use case."
            "Retained evidence" "The durable tombstone retains non-secret handle, operation, original caller, request and completion times, prior and terminal states, provider identity, and assurance scope. Those fields reconstruct the typed assurance report and exact original result; no secret or private key material is retained."
          }
        }
        keyDestructionRecovery = component "RecoverKeyDestructionUseCase" "Implemented authorized continuation for a durably established destruction after restart. It validates the recovery caller and stable handle-operation binding, re-closes in-process admission, resumes or recognizes provider namespace removal, creates a tombstone only when absent, establishes the matching KEY_DESTROYED event only when absent, and returns the tombstone-derived result only after terminal evidence is durable." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Forward-only recovery" "Recovered lifecycle remains DESTROYING or DESTROYED and never returns to PENDING_AUDIT, ENABLED, or DISABLED."
            "Crash boundaries" "Recovery handles interruption before unlink, after unlink before directory fsync, after directory fsync before tombstone fsync, after tombstone fsync before audit fsync, and after audit fsync before response delivery with the established DestructionOperationId."
            "Authorization boundary" "Recovery always invokes the injected recovery-authorization contract before reading and completing or recognizing the established operation. No deployed authentication adapter is claimed."
          }
        }
        destructionAssurance = component "Destruction Assurance Model" "Implemented provider-neutral, typed, non-secret DestructionAssuranceReport embedded in the provider receipt, terminal tombstone, and exact replay result. Restricted plaintext completion distinguishes achieved logical and namespace durability outcomes from explicit standards, forensic, storage-copy, and memory nonclaims, and carries bounded operator guidance." "Java 21 application value model (implemented restricted slice)" {
          tags "Contract", "Restricted", "Implemented"
        }
        keyUseAdmissionCoordinator = component "InProcessKeyUseAdmissionCoordinator" "Implemented per-handle in-process concurrency boundary shared by destruction and cryptographic-use admission. While holding one gate lock, it durably commits DESTROYING, closes new admission, and waits for every earlier admission lease to be released before provider destruction proceeds. Interruption leaves the gate closed; safe cancellation and cross-process coordination are not implemented." "Java 21 application component (implemented in-process only)" {
          tags "Restricted", "Implemented"
        }
        keyDestructionStatePort = component "KeyDestructionLifecyclePort" "Implemented provider-neutral application contract for durable DESTROYING intent, permanent DESTROYED tombstone, lookup by handle or DestructionOperationId, and recovery of an established operation with an optional completed tombstone. The restricted recovery journal preserves the non-secret binding and result data required for authorized continuation and exact completed-result replay. Compaction, migration, backup-restoration guards, and managed-copy lifecycle remain unimplemented." "Java 21 outbound port (implemented restricted slice)" {
          tags "Contract", "Restricted", "Implemented"
        }
        keyDestructionPort = component "KeyMaterialDestructionPort" "Implemented provider-neutral application contract for destruction by opaque handle and DestructionOperationId with a typed non-secret assurance receipt. For a durably matching DESTROYING operation, the restricted plaintext implementation removes a present final path or recognizes absence and re-forces the custody directory before completion. HSM, encrypted-software, and external-provider implementations are not implemented, and no physical-erasure or conformity claim is conveyed." "Java 21 outbound port (implemented restricted slice)" {
          tags "Contract", "Restricted", "Implemented"
        }
        internalKeyAuditPublisher = component "InternalKeyAuditPublisher" "Implemented internal application entry point that accepts one KEY_DESTROYED event and delegates recordDestructionOnce through KeyDestructionAuditPort. It provides no public delivery API, external event delivery, archival, retention, or compliance evidence." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
        }
        keyDestructionAuditPort = component "KeyDestructionAuditPort" "Implemented mediated local-outbox contract for recording KEY_DESTROYED once and checking exact committed destruction evidence. DestructionOperationId is the stable append identity: identical content is an idempotent no-op, while different content for the same identity returns typed AUDIT_EVENT_IDENTITY_CONFLICT. The contract does not establish protection against direct storage mutation, external delivery, immutable/WORM archival, retention, or compliance evidence." "Java 21 outbound port (implemented restricted slice)" {
          tags "Contract", "Restricted", "Implemented"
          properties {
            "Append ordering" "Stable identity resolution and content comparison precede append positioning, writing, and forcing."
            "Conflict outcome" "A same-identity/different-content append returns AUDIT_EVENT_IDENTITY_CONFLICT without writing or forcing and leaves the original committed event authoritative."
            "Replay outcome" "A same-identity/same-content append completes as a no-op without writing or forcing."
          }
        }
        signingService = component "Signing Service" "Provides direct provider-neutral content, verification, and prehashed signing use cases for restricted EC P-256 custody." "Java 21 application components" {
          tags "Restricted", "Implemented"
          properties {
            "Implemented scope" "Provider-neutral original-content signing and verification plus explicit SHA-256-bound prehashed signing are implemented and acceptance-validated for the restricted-custody slice."
            "Content boundary" "signContent and verifyContent receive original bytes. Selected SHA_256_WITH_ECDSA applies SHA-256 exactly once inside KMS/JCA before ECDSA; a caller-supplied digest is not signContent input."
            "Prehashed boundary" "signPrehashed accepts exactly 32 bytes asserted by the caller to be SHA-256. KMS validates the selected algorithm, declared digest algorithm, and input shape but cannot prove digest provenance; a no-digest mechanism prevents double hashing."
            "Signature boundary" "ECDSA signatures cross the KMS application boundary as DER ECDSA-Sig-Value values containing r and s. Completed verification is VALID or INVALID, including INVALID for a cryptographically mismatched key."
            "Denial ordering" "A non-usable lifecycle state receives typed lifecycle denial before SIGN usage is considered; missing SIGN receives typed usage denial. These implemented checks stop before the corresponding signing-provider invocation; the signPrehashed lifecycle and usage branches are not separately acceptance-validated."
            "Explicit limitations" "Beyond exact prehashed digest-length rejection, no broader malformed-input contract, external API or authentication adapter, production or hardware signing provider, audited signPrehashed, deployment, or compliance support is claimed."
          }
        }
        signingOperationCoordinator = component "AuditedSignContentUseCase" "Coordinates restricted-local audited SIGN_CONTENT from admission through durable terminal evidence, exact replay, and gated release." "Java 21 application component" {
          tags "Restricted", "Implemented"
          properties {
            "Strict order" "Durable reservation -> KEY_SIGNING_INTENT -> provider at most once -> exact encrypted terminal result -> terminal audit -> response release."
            "Replay and conflict" "An exact completed retry verifies both stores and replays without provider invocation or mutation. A different binding fails before durable or provider effects."
            "Pre-intent refusal" "Authorization, eligibility, key availability, lock acquisition, integrity, and bounded capacity checks fail before intent and provider invocation."
            "Scope" "Audited signContent is restricted to EC_P256 with SHA_256_WITH_ECDSA. Audited signPrehashed remains absent."
            "Policy composition" "The policy-aware entry point supplies a new-operation admission callback. Exact terminal replay is resolved before that callback; the public compatibility entry point supplies a no-op callback and remains policy-neutral."
          }
        }
        auditedSigningRecoveryGate = component "Audited Signing Recovery and Release Gate" "Reconciles reopened stores, records uncertainty or missing terminal audit, and releases only exact fully audited terminal results." "Java 21 application and domain components" {
          tags "Restricted", "Implemented"
          properties {
            "No re-sign boundary" "Committed intent without a complete exact result becomes SIGNING_OUTCOME_UNCERTAIN; recovery owns no provider port."
            "Missing audit" "A complete exact result receives only its missing matching terminal audit before replay."
            "Release eligibility" "Success, definite failure, or uncertainty crosses the caller boundary only after terminal result and matching terminal audit commitments exist."
          }
        }
        signingResultJournalPort = component "SigningResultJournal" "Durable port for bounded reservation, exact encrypted result commit, authenticated lookup, conflict detection, and replay." "Java 21 outbound port" {
          tags "Contract", "Implemented"
        }
        signingResultJournalKeyProvider = component "SigningResultJournalKeyProvider" "External outbound port for current and retained AES-256-GCM and request-binding HMAC keys selected by versioned identifier." "Java 21 external key-provider port" {
          tags "Contract", "Implemented"
          properties {
            "Implementation boundary" "The port and fail-closed current/historical lookup behavior are implemented. No external or production provider, HSM custody, rotation, backup, recovery, revocation, or historical-key service is claimed."
          }
        }
        signingAuditPort = component "SigningAuditPort" "Durable port for signing intent, terminal success, failure or uncertainty evidence, exact reads, and frame commitments." "Java 21 outbound port" {
          tags "Contract", "Implemented"
        }
        encryptedSigningResultJournalAdapter = component "RestrictedLocalSigningResultJournalAdapter" "Restricted-local AES-GCM journal with immutable primary/recovery reservation and terminal-result slots and fail-closed reopen." "Java 21 outbound adapter" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Reservation slots" "Immutable-name primary and recovery reservation slots retain operation binding, initial request time, key identifier, and bounded capacity."
            "Result slots" "Preallocated primary and recovery result slots retain exact encrypted success, failure, or uncertainty. Torn primary evidence is preserved; recovery uses its sibling slot."
            "Force ambiguity" "A complete primary write whose force reports failure is re-forced unchanged. Possibly durable bytes are not truncated, deleted, replaced, compacted, or rewritten."
            "Fail closed" "Invalid authentication, framing, sequence, version, bounds, binding, commitment, or slot-state matrix fails closed without provider invocation."
            "Assurance limitation" "Authenticated encryption and owner-only local files do not establish WORM, privileged-tamper resistance, rollback protection, external archival, or compliance."
          }
        }
        signingAuditOutboxAdapter = component "RestrictedLocalSigningAuditOutboxAdapter" "Restricted-local signing outbox with immutable primary/recovery event slots for intent and one terminal outcome." "Java 21 outbound adapter" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Event slots" "Each signing event identity receives fixed primary and recovery slots plus a versioned commit marker. Failed or torn writes preserve their bytes."
            "Event boundary" "Stores request binding, initial and completion times, and cross-store commitments, but no content, digest, signature, ciphertext, secret, credential, or trace data."
            "Assurance limitation" "Checksums and owner-only files do not establish WORM, privileged-tamper resistance, rollback protection, external archival, or compliance."
          }
        }
        auditedSigningProtocolLock = component "RestrictedLocalAuditedSigningProtocolLockAdapter" "Implements one local protocol lease with JVM serialization and a nonblocking owner-only POSIX file lock held through response release." "Java 21 outbound adapter" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Lease scope" "Covers authorization, journal and audit access, provider entry, recovery, response release, and final lock release."
            "Boundary" "Provides cooperating-process ownership on one host. Cross-host coordination and privileged-hostile resistance are absent."
          }
        }
        encryptionService = component "Encryption Service" "Planned provider-neutral plaintext encryption and ciphertext decryption orchestration. The implemented client-access boundary denies cryptographic use for every non-ENABLED state, including PENDING_AUDIT, DISABLED, DESTROYING, and DESTROYED; no successful encryption or decryption path exists." "Application/domain component (planned)" {
          tags "Planned"
        }
        keyUseAuthorizationPort = component "Key Use Authorization Port" "Planned injected authorization decision contract for ADR 0012 admission; it does not authenticate callers or model an inbound adapter." "Java 21 application contract (planned)" {
          tags "Contract", "Planned"
        }
        policyAllowedSignContent = component "PolicyEnforcedAuditedSignContentUseCase" "Admits new audited SIGN_CONTENT only after one pinned snapshot returns explicit ALLOW; exact ADR 0011 terminal replay bypasses evaluation." "Java 21 application component (implemented explicit-ALLOW slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Requirement evidence" "REQ-KMS-KEY-POLICY-001 is @implemented-and-validated at e12f87f. The validated runtime uses real restricted custody, audited signing stores, and the JCA content-signing adapter."
            "New-operation order" "AuditedSignContentUseCase completes authorization, ENABLED lifecycle, intrinsic SIGN eligibility, request conflict checks, and exact terminal replay lookup before invoking this policy admission. One snapshot is then read and explicit ALLOW is required before a new reservation, signing intent, or provider call."
            "Replay boundary" "An exact committed ADR 0011 terminal result returns before ActivePolicySnapshotPort is read. Replay does not reinterpret the historical provider effect under current policy."
            "Compatibility boundary" "The pre-existing public AuditedSignContentUseCase entry point supplies no policy admission callback and remains an explicit policy-neutral compatibility path."
            "Failure boundary" "This slice has no stable policy-denial or snapshot-failure application mapping. A non-ALLOW decision or invalid/unavailable snapshot is not claimed as REQ-KMS-KEY-POLICY-002 or -005 behavior."
          }
        }
        policyDomainModel = component "Deterministic Key Policy Model" "Immutable canonical policy values, snapshots, rules, and operation-specific evaluation with DENY precedence and a fail-closed default." "Java 21 domain component (implemented)" {
          tags "Implemented"
          properties {
            "Implemented domain scope" "Canonical PolicyId, PolicyRuleId, PolicyEvaluationId, PolicyVersion, PolicyOperation, PolicyEffect, PolicyRule, PolicySnapshot, PolicyDecision, and deterministic PolicyEvaluator behavior have JavaSpec evidence."
            "Composition" "Snapshots contain 1 through 64 unique rules and sort them by canonical PolicyRuleId. Matching DENY overrides ALLOW; matching ALLOW otherwise permits; no matching rule returns DENY with no rule IDs."
            "Application boundary" "The implemented application slice consumes only an explicit ALLOW for SIGN_CONTENT. Domain DENY values and the domain denial-event model do not establish stable denial mapping, persistence, audit, replay, or conflict behavior."
          }
        }
        policyService = component "Configured Key Policy Gate" "Planned ADR 0012 gate for stable denial, snapshot-failure mapping, and denial audit beyond the explicit-ALLOW SIGN_CONTENT slice." "Java 21 application component (planned remainder)" {
          tags "Planned"
          properties {
            "Decision status" "Accepted on 2026-07-16 after explicit user 'ok procedi'; acceptance is a design lifecycle status and does not imply broad implementation."
            "Requirement status" "REQ-KMS-KEY-POLICY-001 is @implemented-and-validated; -002 and -005 are @not-implemented; -003 and -004 are @placeholder. REQ-KMS-KEY-AUDIT-004 is @not-implemented."
            "Admission order" "Authorization -> lifecycle eligibility -> intrinsic metadata usage -> configured policy -> provider. Every denial stops all later stages."
            "Capability boundary" "Configured allow can only restrict metadata capability; it cannot add or restore a KeyUsage absent from immutable KeyMetadata."
            "Operation terminology" "SIGN_CONTENT and SIGN_PREHASHED are provider-neutral input and trust-boundary contracts, not claims that EC arithmetic directly processes arbitrary content."
            "SIGN_CONTENT contract" "The caller supplies original bytes; selected SHA_256_WITH_ECDSA applies SHA-256 exactly once inside KMS/JCA before ECDSA."
            "SIGN_PREHASHED contract" "The caller supplies exactly 32 bytes asserted to be SHA-256. KMS validates the selected algorithm and shape but cannot prove digest provenance; a no-digest mechanism prevents double hashing."
            "Reserved vocabulary" "ENCRYPT and DECRYPT names are reserved for future policy vocabulary without execution or audit behavior."
            "Canonical identity bounds" "PolicyId, PolicyRuleId, and caller-supplied non-derived PolicyEvaluationId are 16-byte values encoded as exactly 22 unpadded base64url characters. PolicyVersion is 1 through 9223372036854775807 with minimal unsigned decimal encoding."
            "Rule composition" "One pinned snapshot contains 1 through 64 typed rules in canonical PolicyRuleId order. Empty or duplicate-ID snapshots are invalid; matching DENY rules override matching ALLOW rules, and no matching operation denies with an empty denying-rule-ID list."
            "Snapshot failures" "Absent or unavailable snapshots are designed to return KEY_POLICY_SNAPSHOT_UNAVAILABLE. Invalid snapshot content is designed to return KEY_POLICY_SNAPSHOT_INVALID. These mappings are not implemented."
            "Denial outcomes" "Only a stage-4 denial is designed to produce KEY_POLICY_DENIED and POLICY_DENIED_OPERATION. Stable denial, audit, store, replay, conflict, and commit-failure behavior is not implemented."
            "Deferred scope" "Backend HSM/SOFTWARE constraints, approval or quorum, policy administration, persistence, authentication, distribution, signing, provenance, rollout, dynamic reload, audited encryption/decryption, external WORM evidence, and compliance are outside ADR 0012."
            "Requirements boundary" "Only REQ-KMS-KEY-POLICY-001 explicit-ALLOW audited SIGN_CONTENT admission is implemented through the separate policy-aware use case. The remaining configured-policy and denial-audit behavior remains planned."
          }
        }
        activePolicySnapshotPort = component "ActivePolicySnapshotPort" "Supplies one trusted immutable policy snapshot pinned for a new policy-aware audited SIGN_CONTENT admission." "Java 21 outbound port (implemented contract)" {
          tags "Contract", "Implemented"
          properties {
            "Snapshot binding" "One read supplies one canonical PolicyId and version; an evaluation cannot combine identifiers, rules, or decisions from multiple snapshots."
            "Typed rules" "A valid snapshot contains 1 through 64 bounded typed rules sorted by canonical PolicyRuleId, with no duplicate ID. Free-form expressions, parser structures, source text, and provider-native conditions do not cross the port."
            "Implementation boundary" "The functional application port is implemented and exercised with an acceptance fixture. No production adapter, configuration source, persistence, administration, authentication, provenance, or deployment is implemented."
          }
        }
        trustedPolicyConfigurationAdapter = component "Trusted Policy Configuration Adapter" "Initial planned ADR 0012 trusted configuration boundary supplying validated canonical snapshots through Active Policy Snapshot Port." "Java 21 outbound adapter (planned)" {
          tags "Adapter", "Planned"
          properties {
            "Trust boundary" "The application accepts the validated canonical snapshot as configured input; trusted does not mean administrator authentication or proven provenance."
            "Explicit nonclaims" "No management API, policy persistence, administrator authentication or authorization, approval workflow, distribution, signing, provenance, rollout coordination, dynamic reload, concrete source, or deployment is modeled."
          }
        }
        policyDenialAuditPort = component "Policy Denial Audit Port" "Planned identity-aware denial contract for ADR 0012, REQ-KMS-KEY-POLICY-005, and REQ-KMS-KEY-AUDIT-004." "Java 21 outbound port (planned)" {
          tags "Contract", "Planned"
          properties {
            "Release gate" "Exactly one canonical POLICY_DENIED_OPERATION for PolicyEvaluationId must be durably committed before KEY_POLICY_DENIED is released. Unavailable commit returns POLICY_DENIAL_AUDIT_COMMIT_FAILURE and withholds the denial."
            "Identity ordering" "The planned application reconciles PolicyEvaluationId before a new snapshot read, clock read, ADR 0011 admission, or provider entry."
            "Identity semantics" "Identical canonical replay is a no-op preserving original timestamp and fields. Same identity with different content returns POLICY_EVALUATION_ID_CONFLICT without replacing the event or reaching the provider."
            "Canonical event" "Bounded fields are PolicyEvaluationId, exact opaque KeyHandle, trusted caller input, policy operation, PolicyId, version, stably ordered denying rule IDs, original timestamp, and DENIED."
            "Secrecy" "The event excludes content, digest, plaintext, ciphertext, signature, key material, credentials, approvals, policy text, provider data, exceptions, stacks, and transport or trace correlation."
            "Caller boundary" "Caller identity is trusted inbound application input, not authentication proof. PolicyEvaluationId does not replace SigningOperationId or make an allowed provider operation replayable."
          }
        }
        policyDenialAuditAdapter = component "Restricted Local Policy Denial Audit Adapter" "Planned adapter mapping Policy Denial Audit Port to the existing restricted local outbox without WORM, external-delivery, retention, or compliance assurance." "Java 21 outbound adapter (planned)" {
          tags "Adapter", "Restricted", "Planned"
          properties {
            "Identity-first commit" "The planned append resolves PolicyEvaluationId and complete canonical equality before any new write: identical content is a no-op, conflict fails closed, and absence permits one durable append."
            "Failure boundary" "Refusal, conflict, uncertainty, capacity, corruption, lock, write, or force failure never permits provider invocation; unavailable commit yields POLICY_DENIAL_AUDIT_COMMIT_FAILURE."
            "Local limitation" "Owner-only local files and checksums remain mutable, non-WORM, rollback-vulnerable local evidence. No external archive, delivery acknowledgement, retention, legal hold, export, or compliance claim is added."
          }
        }
        auditService = component "Audit Service" "Restricted local components persist creation, destruction, and signing evidence. Review, external delivery, retention, and WORM archival are absent." "Application/domain boundary" {
          tags "Partial"
        }
        keyRepository = component "Key Metadata Repository" "Planned repository boundary for future custody-independent metadata queries used by broader cryptographic orchestration. The implemented ordinary list, metadata read, disable, admission, and reconciliation paths use RecoverableKeyCustodyPort and KeyCustodyPort instead; no separate repository implementation exists." "Outbound port (planned)" {
          tags "Planned"
        }
        keyCustodyPort = component "KeyCustodyPort and RecoverableKeyCustodyPort" "Implemented provider-neutral application contracts for generation behind a custody boundary, durable metadata-transition persistence, recovery by opaque handle, and recovery of every latest committed key identity for ordinary listing. They expose opaque handles, complete metadata, and DER SubjectPublicKeyInfo without private material." "Java application outbound ports (implemented restricted slice)" {
          tags "Contract", "Implemented"
        }
        keyAuditPort = component "KeyAuditPort and KeyAuditQueryPort" "Implemented provider-neutral application contracts for recording KEY_CREATED and querying exact committed-event existence during read-only reconciliation. REQ-KMS-KEY-AUDIT-001 validates one non-secret event whose type, returned opaque handle, trusted caller input, and occurredAt equal to metadata.createdAt are preserved exactly across fresh reopen. Those matching fields are not a stable generation request/event identity or an idempotent result-replay contract, and the supplied caller is not authenticated by this port." "Java application outbound ports (implemented restricted slice)" {
          tags "Contract", "Implemented"
        }
        durableLocalAuditOutboxAdapter = component "RestrictedLocalKeyAuditOutboxAdapter" "Implemented KMS infrastructure adapter that appends and forces bounded checksummed KEY_CREATED and KEY_DESTROYED frames in separate owner-only storage. For mediated KEY_DESTROYED append, it parses committed records and resolves DestructionOperationId before append positioning, writing, or forcing: identical content is a no-op, while different content returns AUDIT_EVENT_IDENTITY_CONFLICT without changing the durable file. Reopen recovers the original checksum-valid event and unchanged bytes. This local outbox remains mutable and unauthenticated and provides no external delivery, immutable/WORM archival, retention, or compliance evidence." "Java 21 outbound adapter (implemented restricted outbox)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Identity-first append" "Under the process and file locks, parse committed records, reject a torn tail, resolve DestructionOperationId, and compare complete event content before capacity checks, append positioning, write, or force."
            "Conflict preservation" "Same identity with different content returns AUDIT_EVENT_IDENTITY_CONFLICT with no write or force; the original event and file bytes remain authoritative across adapter reopen."
            "Idempotent replay" "Same identity with identical content returns before capacity checks, append positioning, write, or force."
            "Creation-event evidence" "Exactly one KEY_CREATED frame preserves the returned opaque handle, trusted caller input certificate-service, and metadata creation instant; neither its schema nor raw outbox contains private, secret, or generated PKCS#8 material, and fresh reopen recovers the exact event and unchanged bytes."
            "Security limitation" "Owner-only POSIX permissions and unauthenticated SHA-256 frame checksums do not make the file immutable, tamper-evident against a privileged actor, rollback-protected, or WORM."
            "Operational limitation" "No external delivery, acknowledgement, archive, retention policy, audit review workflow, or compliance evidence is implemented."
          }
        }
        clock = component "Clock" "Injected time source used by GenerateKeyUseCase to set key metadata createdAt. The validated acceptance runtime uses a fixed Clock." "java.time.Clock (implemented dependency)" {
          tags "Contract", "Implemented"
        }
        cryptoOperationPorts = component "Provider-Neutral Cryptographic Operation Contracts" "KMS-owned ports for content signing, verification, prehashed signing, and planned encryption without provider-specific types." "Java 21 outbound ports" {
          tags "Contract", "Partial"
        }
        jcaContentSignatureAdapters = component "JCA Signature Adapters" "Restricted JCA adapters implement content signing, verification, and no-digest prehashed signing against plaintext local custody." "Java 21 JCA outbound adapters" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Provider encapsulation" "JCA algorithm and provider selection remain internal to infrastructure; provider names are not exposed to KMS consumers."
            "Custody scope" "The implemented content and prehashed signing adapters load an EC private key only from the restricted PlainFileKeyStoreAdapter. Verification recovers DER SubjectPublicKeyInfo through RecoverableKeyCustodyPort."
            "Not implemented" "No external API or authentication adapter, PKCS #11 or HSM signing path, production provider, audited signPrehashed, deployed end-to-end validation, or compliance support is claimed."
          }
        }
        plainFileKeyStoreAdapter = component "PlainFileKeyStoreAdapter" "Implemented restricted development/bootstrap custody adapter. Public construction validates explicit plaintext acknowledgement and the provider-neutral PERMITTED custody constraint before filesystem initialization. It generates EC P-256 keys, retains unencrypted PKCS#8 behind opaque handles, publishes without replacement under strict POSIX boundaries, and maintains a checksummed latest-state lifecycle journal through permanent terminal destruction. It is non-compliant and not production-approved for regulated, public-trust, or qualified-CA private keys." "Java 21 outbound adapter (implemented, restricted plaintext custody)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Configuration" "REQ-KMS-PLAINTEXT-CUSTODY-001/002 fail closed before custody artifacts for missing acknowledgement or PROHIBITED selection; no server assembly or deployed startup endpoint is claimed"
            "Collision and publication" "REQ-003/004: pending and final paths are created without replacement; a final-handle collision never overwrites the existing key and retries with a fresh handle. Complete pending PKCS#8 is forced, published atomically without replacement, the pending entry is removed, and the custody directory is then forced."
            "Interrupted publication" "REQ-005: failure cleanup deletes only the same created pending-file identity; no partial final key is exposed, and an identifiable remaining pending artifact is ignored rather than treated as usable."
            "POSIX boundary" "REQ-006/007/008: the custody directory requires mode 0700 and pending, final, and recovery-index files require mode 0600, all owned by the configured effective KMS process owner; symbolic links and non-directory/non-regular paths are refused without following links; filesystems unable to enforce POSIX owner/mode semantics are refused without a weaker fallback."
            "Recovery identity" "The checksummed append-only recovery journal preserves live handle, key-pair identity, SubjectPublicKeyInfo, and original metadata across restart, while a DESTROYED tombstone carries no live public/private payload and permanently reserves its handle."
            "Lifecycle journal" "The journal accepts legal PENDING_AUDIT, ENABLED, DISABLED, DESTROYING, and DESTROYED transitions. DESTROYING preserves the operation, original caller, request time, prior state, and private-material digest needed for safe continuation. The tombstone preserves handle, operation, original caller, request and completion times, prior and terminal states, provider identity, and assurance scope needed for exact non-secret result reconstruction; restart validates absent material for DESTROYED and keeps it outside live projections."
            "Custody format" "Unencrypted PKCS#8 plaintext; the recovery journal is local custody and lifecycle recovery metadata, not security audit evidence."
            "Implemented ADR 0010 destruction mapping" "After durable DESTROYING and in-process drain, the adapter validates a present final path without following links as the expected configured-owner regular file and checks its identity against the committed PKCS#8 digest. It reads through a bounded no-follow descriptor, closes it, wipes the temporary PKCS#8 byte array, deliberately creates no new JCA PrivateKey capability, rechecks file identity, unlinks, and fsyncs the custody directory before returning provider completion. During authorized recovery, an already absent path is trusted only through the matching durable DESTROYING identity and the directory is forced again before completion."
            "Destruction non-claims" "The typed report explicitly disclaims NIST SP 800-88 clear, purge, destroy, and cryptographic erase; NIST SP 800-57 removal of all physical or electronic traces; FIPS 140-3 validated zeroization; ETSI conformity; forensic irrecoverability; and removal from filesystem journals, remapped or overprovisioned cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory. It directs operators to separate media-sanitization and managed-copy disposition policies without claiming those policies or processes exist."
            "Limitations" "Race-resistant directory-relative deletion, cross-process drain, actual media sanitization, managed-copy discovery and disposition, encrypted custody, HSM custody, and external-provider custody destruction are not implemented."
          }
        }
        encryptedSoftwareKeyStoreAdapter = component "EncryptedSoftwareKeyStoreAdapter" "Planned portable software custody adapter for encrypted software-held key material; it is distinct from the initial plaintext development/bootstrap adapter." "Outbound adapter (planned)" {
          tags "Adapter", "Planned"
        }
        pkcs11Adapter = component "PKCS11Adapter" "KMS-internal adapter from provider-neutral contracts to a generic HSM interface. Nitrokey is the initial integration target, without a vendor-wide support, certification, or compliance claim." "Outbound adapter (planned)" {
          tags "Adapter", "Planned"
        }
        tpmAdapter = component "TPMAdapter" "KMS-internal adapter from provider-neutral contracts to a generic TPM interface." "Outbound adapter (planned)" {
          tags "Adapter", "Planned"
        }
      }

      x509Ca = container "X.509 CA" "Separate downstream bounded context for X.509 certificate profiles, issuance, hierarchy, revocation, and lifecycle. Maps X.509 semantics to provider-neutral KMS contracts through an explicit anti-corruption layer. Partial domain and in-process validation evidence exists; a deployed CA does not." "Java 21 / Spring Boot 4 (partially implemented design)" {
        tags "BoundedContext", "ProtocolContext", "Partial"
        properties {
          "KMS integration" "Explicit X.509 anti-corruption layer"
          "Evidence" "Partial X.509 domain/application behavior; issuance, deployment, and e2e capability absent"
        }
      }

      sshCa = container "SSH CA" "Separate downstream bounded context for SSH certificate semantics and lifecycle. Maps SSH semantics to provider-neutral KMS contracts through an explicit anti-corruption layer. Planned; no executable SSH requirements were observed." "Java 21 / Spring Boot 4 (planned)" {
        tags "BoundedContext", "ProtocolContext", "Planned"
        properties {
          "KMS integration" "Explicit SSH anti-corruption layer"
        }
      }

      cvcCa = container "CVC CA" "Separate downstream bounded context for Card Verifiable Certificate semantics, issuance, and lifecycle. Maps CVC semantics to provider-neutral KMS contracts through an explicit anti-corruption layer. Planned; no executable CVC requirements were observed." "Java 21 / Spring Boot 4 (planned)" {
        tags "BoundedContext", "ProtocolContext", "Planned"
        properties {
          "KMS integration" "Explicit CVC anti-corruption layer"
        }
      }

      plainFileKeyStore = container "Plain File Key Store" "Implemented restricted development/bootstrap POSIX custody store with unencrypted PKCS#8 files and a checksummed append-only recovery-index journal. The journal durably records established DESTROYING operations and permanent DESTROYED tombstones with the non-secret binding and assurance data needed for authorized continuation and exact completed-result replay. Restricted destruction unlinks a present final pathname or recognizes established absence, fsyncs this custody directory, and permanently prevents handle reuse or live-key recovery." "Local POSIX filesystem store with implemented latest-state lifecycle journal (restricted; not deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
      }

      encryptedSoftwareKeyStore = container "Encrypted Software Key Store" "Planned portable software-backed production target for encrypted-at-rest key material. Its planned status is not a production approval or compliance claim; access is exclusively through EncryptedSoftwareKeyStoreAdapter inside KMS." "Encrypted data store (planned)" {
        tags "ContainerDb", "DataStore", "Planned"
      }

      durableLocalAuditOutbox = container "Durable Local Audit Outbox" "Restricted local outbox files hold creation, destruction, and audited-signing evidence. They remain mutable and are not WORM or deployed." "Owner-only checksummed local files" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
        properties {
          "Key lifecycle evidence" "Bounded KEY_CREATED evidence and identity-first KEY_DESTROYED behavior are implemented in the restricted local key-audit adapter."
          "Signing evidence" "The signing-specific outbox allocates immutable primary/recovery slots for KEY_SIGNING_INTENT and one terminal success, failure, or uncertainty event. Exact replay payloads remain outside audit."
          "Policy-denial design" "Accepted ADR 0012 plans a separate Policy Denial Audit Port and restricted adapter path into this local boundary; REQ-KMS-KEY-POLICY-005 and REQ-KMS-KEY-AUDIT-004 are @not-implemented."
          "Not an archive" "Local permissions and checksums do not establish immutable external evidence, WORM storage, privileged-tamper resistance, rollback protection, external delivery, retention, or compliance."
        }
      }

      encryptedSigningResultJournal = container "Encrypted Signing Result Journal" "Restricted-local encrypted replay store with immutable primary/recovery reservation and terminal-result slots. Implemented in-process, not deployed." "Owner-only AES-256-GCM local files" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
        properties {
          "Slot boundary" "Each accepted operation preallocates immutable-name primary and recovery slots for reservation and terminal result. Complete force-ambiguous writes are re-forced; torn primary bytes remain preserved."
          "Key boundary" "Distinct encryption and request-binding HMAC keys come through an implemented external port. No external or production key provider or custody implementation is claimed."
          "Recovery boundary" "Committed intent without a complete exact result becomes durable uncertainty without re-signing. A complete result missing terminal audit is replayable only after that audit commits."
          "Local assurance only" "AES-GCM, cross-store commitments, owner-only paths, and immutable application behavior do not make this store WORM, privileged-tamper resistant, rollback protected, externally archived, or compliant."
        }
      }

      hsm = container "HSM" "Generic hardware security device for non-exportable key custody and cryptographic operations. Accessible only through PKCS11Adapter inside KMS. Nitrokey is the initial integration target, not the adapter identity or evidence of certification or compliance." "Cryptographic device (planned)" {
        tags "ContainerDb", "Device", "Optional", "Planned"
      }

      tpm = container "TPM" "Generic trusted platform device for device-bound keys, sealing, and supported cryptographic operations. Accessible only through TPMAdapter inside KMS." "Cryptographic device (planned)" {
        tags "ContainerDb", "Device", "Optional", "Planned"
      }
    }

    consumer -> serverApi "uses remote trust APIs" "HTTPS"
    consumer -> clientGui "uses the remote client application"
    consumer -> desktopGui "uses local or disconnected trust capabilities"
    raOperator -> serverWeb "uses the shared web UI for registration workflows" "HTTPS"
    caOperator -> serverWeb "uses the shared web UI for CA administration" "HTTPS"
    caOperator -> desktopGui "performs disconnected root CA or CVC administration"
    kmsOperator -> serverApi "administers KMS capabilities" "HTTPS"
    kmsOperator -> desktopGui "administers a local KMS"
    kmsOperator -> keyDestruction "requests implemented in-process terminal key destruction through a future authenticated delivery adapter and an injected authorization boundary"
    kmsOperator -> keyDestructionRecovery "authorizes continuation of an established destruction after restart through a future authenticated delivery adapter"
    complianceOfficer -> serverWeb "reviews policy and audit evidence" "HTTPS"

    serverWeb -> serverApi "serves a shared web UI that invokes remote APIs" "HTTPS"
    clientGui -> serverApi "embedded shared web UI invokes remote APIs" "HTTPS"
    serverApi -> kms "delegates standalone or PKI+KMS operations" "In-process port or internal API"
    serverApi -> x509Ca "delegates X.509 operations" "In-process port or internal API"
    serverApi -> sshCa "delegates SSH operations" "In-process port or internal API"
    serverApi -> cvcCa "delegates CVC operations" "In-process port or internal API"
    desktopGui -> kms "hosts and invokes the local KMS" "Local in-process API"
    desktopGui -> x509Ca "hosts and invokes the local X.509 context" "Local in-process API"
    desktopGui -> sshCa "can host and invoke the local SSH context" "Local in-process API"
    desktopGui -> cvcCa "hosts and invokes the local CVC context for administration" "Local in-process API"

    x509Ca -> kms "maps X.509 key and signing semantics through an explicit anti-corruption layer" "Provider-neutral internal contract"
    sshCa -> kms "maps SSH key and signing semantics through an explicit anti-corruption layer" "Provider-neutral internal contract"
    cvcCa -> kms "maps CVC key and signing semantics through an explicit anti-corruption layer" "Provider-neutral internal contract"

    consumer -> signingService "invokes provider-neutral signContent, verifyContent, or signPrehashed in process; no external delivery API is implemented"
    consumer -> encryptionService "requests provider-neutral encryption or decryption through a future delivery adapter"
    complianceOfficer -> auditService "reviews key-operation evidence through a future delivery adapter"

    signingService -> keyUseAuthorizationPort "will authorize before lifecycle, metadata usage, policy, or provider entry"
    signingService -> policyAllowedSignContent "invokes explicit-ALLOW audited SIGN_CONTENT admission"
    policyAllowedSignContent -> signingOperationCoordinator "delegates through ADR 0011 with new-operation admission"
    signingOperationCoordinator -> policyAllowedSignContent "invokes admission after replay miss or returns terminal replay"
    policyAllowedSignContent -> signingService "returns the fully audited result after ALLOW or exact replay"
    policyAllowedSignContent -> activePolicySnapshotPort "reads one pinned snapshot only for a new operation"
    policyAllowedSignContent -> policyDomainModel "evaluates the pinned snapshot for SIGN_CONTENT"
    signingService -> policyService "will use the planned remainder for stable denial behavior"
    policyService -> signingService "will return a durably gated provider-neutral denial"
    policyService -> activePolicySnapshotPort "will load one immutable snapshot for a new evaluation"
    policyService -> trustedPolicyConfigurationAdapter "will use the selected trusted configuration adapter through its outbound port"
    trustedPolicyConfigurationAdapter -> activePolicySnapshotPort "will implement validated canonical snapshot supply"
    trustedPolicyConfigurationAdapter -> policyService "will return one canonical PolicyId, version, and stably ordered typed rule set"
    policyService -> policyDenialAuditPort "will require durable denial evidence before releasing KEY_POLICY_DENIED"
    policyService -> policyDenialAuditAdapter "will use the selected restricted local denial-audit adapter through its port"
    policyDenialAuditAdapter -> policyDenialAuditPort "will implement denial commit, exact replay no-op, and conflict refusal"
    policyDenialAuditAdapter -> durableLocalAuditOutbox "will append one bounded non-secret POLICY_DENIED_OPERATION event" "Restricted local filesystem access"
    policyDenialAuditAdapter -> policyService "will report committed, identical no-op, conflict, or commit-unavailable outcome"
    signingService -> signingOperationCoordinator "delegates audited SIGN_CONTENT commands"
    signingService -> auditedSigningRecoveryGate "requests authorized audited-signing recovery"
    signingOperationCoordinator -> signingService "releases only fully audited terminal results"
    signingOperationCoordinator -> auditedSigningRecoveryGate "checks terminal release eligibility"
    auditedSigningRecoveryGate -> signingService "returns exact recovered terminal results"
    signingOperationCoordinator -> signingResultJournalPort "reserves capacity and commits or replays exact results"
    auditedSigningRecoveryGate -> signingResultJournalPort "reconciles reservations and terminal results"
    encryptedSigningResultJournalAdapter -> signingResultJournalPort "implements encrypted durable result operations"
    signingOperationCoordinator -> encryptedSigningResultJournalAdapter "uses the configured journal through its port"
    auditedSigningRecoveryGate -> encryptedSigningResultJournalAdapter "uses the configured journal during recovery"
    signingOperationCoordinator -> signingResultJournalKeyProvider "obtains current or retained request-binding keys"
    auditedSigningRecoveryGate -> signingResultJournalKeyProvider "obtains retained request-binding keys"
    encryptedSigningResultJournalAdapter -> signingResultJournalKeyProvider "obtains current or retained encryption and HMAC keys"
    encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "persists immutable reservation and result slot pairs" "Owner-only local filesystem"
    signingOperationCoordinator -> signingAuditPort "records intent and terminal signing evidence"
    auditedSigningRecoveryGate -> signingAuditPort "reads or completes matching terminal evidence"
    signingAuditOutboxAdapter -> signingAuditPort "implements signing event persistence and reads"
    signingOperationCoordinator -> signingAuditOutboxAdapter "uses the configured signing-audit adapter"
    auditedSigningRecoveryGate -> signingAuditOutboxAdapter "uses the signing outbox during recovery"
    signingAuditOutboxAdapter -> durableLocalAuditOutbox "persists immutable signing audit event slots" "Owner-only local filesystem"
    signingAuditOutboxAdapter -> signingOperationCoordinator "reports durable commit completion or failure"
    signingAuditOutboxAdapter -> auditedSigningRecoveryGate "reports committed or missing evidence"
    signingOperationCoordinator -> auditedSigningProtocolLock "acquires and releases the complete local protocol lease"
    auditedSigningRecoveryGate -> auditedSigningProtocolLock "acquires and releases the recovery protocol lease"
    auditedSigningProtocolLock -> signingOperationCoordinator "returns a lease or typed lock-unavailable error"
    auditedSigningProtocolLock -> auditedSigningRecoveryGate "returns a lease or typed lock-unavailable error"
    auditedSigningProtocolLock -> encryptedSigningResultJournal "owns the restricted local protocol lock file"
    signingOperationCoordinator -> cryptoOperationPorts "depends on ContentSigningProviderPort"
    signingOperationCoordinator -> jcaContentSignatureAdapters "invokes restricted content signing at most once after intent"
    encryptionService -> policyService "reserves ENCRYPT and DECRYPT names without behavior or denial-audit claims"
    signingService -> keyLifecycleModel "checks lifecycle usability before SIGN usage and returns typed denial before the corresponding signing-provider invocation"
    signingService -> keyCustodyPort "recovers latest committed key metadata through RecoverableKeyCustodyPort"
    signingService -> plainFileKeyStoreAdapter "uses the selected restricted metadata recovery implementation through RecoverableKeyCustodyPort"
    encryptionService -> keyRepository "loads encryption-key metadata and custody references"
    keyService -> keyCustodyPort "depends on the provider-neutral key generation and custody contract"
    plainFileKeyStoreAdapter -> keyCustodyPort "implements restricted generation, one/all recovery, and lifecycle-transition custody contracts"
    keyService -> plainFileKeyStoreAdapter "invokes the explicitly selected implementation through KeyCustodyPort"
    keyService -> clock "obtains the metadata creation instant"
    keyService -> keyLifecycleModel "creates immutable PENDING_AUDIT generated-key metadata"
    keyService -> keyAdmissionCompletion "delegates completion after durable PENDING_AUDIT custody"
    keyAdmissionCompletion -> keyAuditPort "records the exact matching KEY_CREATED event before activation"
    keyAdmissionCompletion -> durableLocalAuditOutboxAdapter "uses the selected durable local audit implementation through KeyAuditPort"
    keyAdmissionCompletion -> keyLifecycleModel "requests the legal metadata-preserving PENDING_AUDIT-to-ENABLED transition"
    keyAdmissionCompletion -> plainFileKeyStoreAdapter "commits the ENABLED metadata transition through KeyCustodyPort"
    durableLocalAuditOutboxAdapter -> keyAuditPort "implements durable event recording and exact committed-event queries"
    durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "appends and forces bounded checksummed KEY_CREATED or KEY_DESTROYED frames before reporting the event committed" "Restricted local filesystem access"
    keyClientAccess -> keyLifecycleModel "applies lifecycle usability before ordinary listing, metadata read, or cryptographic use"
    keyClientAccess -> keyCustodyPort "recovers one or all latest committed identities through RecoverableKeyCustodyPort"
    keyClientAccess -> plainFileKeyStoreAdapter "uses the selected restricted implementation through RecoverableKeyCustodyPort"
    disableKey -> keyLifecycleModel "requests the legal immutable ENABLED-to-DISABLED transition"
    disableKey -> keyCustodyPort "recovers current metadata and commits the DISABLED transition through provider-neutral custody ports"
    disableKey -> plainFileKeyStoreAdapter "uses the selected restricted implementation through RecoverableKeyCustodyPort and KeyCustodyPort"
    keyAdmissionReconciler -> keyCustodyPort "depends on the internal recovery contract for latest committed key identity and metadata"
    keyAdmissionReconciler -> plainFileKeyStoreAdapter "uses the selected restricted recovery implementation through RecoverableKeyCustodyPort"
    keyAdmissionReconciler -> durableLocalAuditOutboxAdapter "queries exact committed KEY_CREATED existence without requesting or performing lifecycle transitions"
    keyDestruction -> keyUseAdmissionCoordinator "serializes fresh destruction in process, durably commits intent while closing new use, and drains earlier admission leases"
    keyDestruction -> keyDestructionStatePort "persists fresh terminal state and queries tombstones by handle or stable operation identity for replay binding"
    keyDestruction -> keyDestructionPort "invokes restricted provider-scoped namespace removal for a fresh operation"
    keyDestruction -> keyDestructionAuditPort "records post-tombstone KEY_DESTROYED evidence or verifies exact evidence before replay"
    keyDestruction -> destructionAssurance "returns the typed assurance report embedded in the tombstone-derived result"
    keyDestruction -> plainFileKeyStoreAdapter "uses the selected restricted provider through implemented destruction lifecycle and material ports"
    keyDestruction -> durableLocalAuditOutboxAdapter "uses the selected local KEY_DESTROYED implementation through KeyDestructionAuditPort"
    internalKeyAuditPublisher -> keyDestructionAuditPort "submits one KEY_DESTROYED event through the mediated recordDestructionOnce contract"
    keyDestructionAuditPort -> durableLocalAuditOutboxAdapter "delegates mediated KEY_DESTROYED identity-first append to the configured restricted local adapter"
    keyDestructionAuditPort -> internalKeyAuditPublisher "returns committed no-op completion or typed AUDIT_EVENT_IDENTITY_CONFLICT"
    keyDestructionRecovery -> keyUseAdmissionCoordinator "re-closes and drains in-process admission for the established handle after restart"
    keyDestructionRecovery -> keyDestructionStatePort "loads the established operation and appends the permanent tombstone only when absent"
    keyDestructionRecovery -> keyDestructionPort "resumes or recognizes provider-scoped removal with the established operation identity"
    keyDestructionRecovery -> keyDestructionAuditPort "checks exact KEY_DESTROYED evidence and records it only when absent"
    keyDestructionRecovery -> destructionAssurance "returns the typed report reconstructed from the durable tombstone"
    keyDestructionRecovery -> plainFileKeyStoreAdapter "uses the selected restricted provider for recovery state, material removal, and tombstone persistence"
    keyDestructionRecovery -> durableLocalAuditOutboxAdapter "uses exact committed-event checks and conditional KEY_DESTROYED append during authorized recovery"
    keyClientAccess -> keyUseAdmissionCoordinator "shares implemented in-process cryptographic-use admission and release with destruction"
    signingService -> keyUseAdmissionCoordinator "has planned integration with the in-process admission lease; the implemented content and prehashed signing paths do not yet acquire it"
    encryptionService -> keyUseAdmissionCoordinator "would use the in-process per-handle admission gate before provider capability acquisition"
    plainFileKeyStoreAdapter -> keyDestructionStatePort "implements restricted lifecycle-journal persistence and lookup for established DESTROYING operations and permanent replayable DESTROYED tombstones"
    plainFileKeyStoreAdapter -> keyDestructionPort "implements present-path unlink or established absent-path recognition followed by custody-directory fsync"
    plainFileKeyStoreAdapter -> destructionAssurance "constructs the bounded restricted-plaintext assurance report carried by its destruction receipt"
    durableLocalAuditOutboxAdapter -> keyDestructionAuditPort "implements exact evidence checks, identity-first conditional append, equivalent-content replay no-op, and typed conflicting-content rejection"
    policyDomainModel -> policyService "will supply deterministic decisions to the planned denial path"
    encryptedSoftwareKeyStoreAdapter -> keyDestructionPort "plans idempotent destruction within its declared encrypted-software custody scope"
    pkcs11Adapter -> keyDestructionPort "plans idempotent destruction within its declared HSM custody scope"
    tpmAdapter -> keyDestructionPort "plans idempotent destruction within its declared TPM custody scope"
    signingService -> cryptoOperationPorts "depends on implemented provider-neutral content-signing, verification, and prehashed-signing contracts"
    signingService -> jcaContentSignatureAdapters "uses the configured JCA implementations through provider-neutral ports"
    jcaContentSignatureAdapters -> cryptoOperationPorts "implements ContentSigningProviderPort, ContentVerificationProviderPort, and PrehashedSigningProviderPort"
    jcaContentSignatureAdapters -> plainFileKeyStoreAdapter "loads the restricted EC private key for content or prehashed signing, or recovers SubjectPublicKeyInfo for verification"
    encryptionService -> cryptoOperationPorts "uses planned provider-neutral encryption contracts"
    cryptoOperationPorts -> encryptedSoftwareKeyStoreAdapter "selects planned encrypted software custody"
    cryptoOperationPorts -> pkcs11Adapter "selects HSM custody when policy requires it"
    cryptoOperationPorts -> tpmAdapter "selects TPM custody when policy requires it"
    plainFileKeyStoreAdapter -> plainFileKeyStore "stores unencrypted PKCS#8 under opaque handles, persists replayable terminal lifecycle evidence, and durably removes or recognizes absence of the final pathname during restricted destruction" "Restricted local filesystem access"
    encryptedSoftwareKeyStoreAdapter -> encryptedSoftwareKeyStore "stores and loads encrypted key material" "Local encrypted storage contract (planned)"
    pkcs11Adapter -> hsm "performs HSM-backed key and cryptographic operations; Nitrokey is the initial integration target" "Generic PKCS #11 interface"
    tpmAdapter -> tpm "performs device-bound key and cryptographic operations" "Generic TPM interface"

    deploymentEnvironment "Initial Development/Bootstrap PKI+KMS" {
      deploymentNode "Server Host" "Planned host for the initial development/bootstrap delivery; this environment is not a regulated-CA production profile." "Compute host" {
        deploymentNode "server-api Alpine Docker deployment" "Planned Alpine-based Docker deployment. Co-location is a deployment choice and does not collapse bounded contexts." "Docker container on Alpine Linux (planned)" {
          containerInstance serverApi
          containerInstance kms
          containerInstance x509Ca
          containerInstance sshCa
          containerInstance cvcCa
        }
        deploymentNode "server-web Alpine Docker deployment" "Planned Alpine-based Docker deployment serving the shared web UI." "Docker container on Alpine Linux (planned)" {
          containerInstance serverWeb
        }
        deploymentNode "Restricted plaintext storage" "Initial development/bootstrap storage for PlainFileKeyStoreAdapter. Non-compliant and not production-approved for regulated, public-trust, or qualified-CA private keys." "Plain filesystem storage (planned, restricted)" {
          containerInstance plainFileKeyStore
        }
        deploymentNode "Restricted local audit-outbox storage" "Planned placement for implemented restricted local key and signing audit files. It is not WORM or an external immutable archive." "Owner-only local filesystem (planned deployment)" {
          containerInstance durableLocalAuditOutbox
        }
        deploymentNode "Encrypted signing-result journal storage" "Planned placement for the implemented restricted-local replay journal and protocol lock. No external key-provider deployment is modeled." "Owner-only local filesystem (planned deployment)" {
          containerInstance encryptedSigningResultJournal
        }
      }
      deploymentNode "Optional HSM device" "Generic optional cryptographic device attached only through KMS." "Device (planned)" {
        containerInstance hsm
      }
      deploymentNode "Optional TPM device" "Generic optional trusted platform device attached only through KMS." "Device (planned)" {
        containerInstance tpm
      }
    }

    deploymentEnvironment "Future Split PKI+KMS" {
      deploymentNode "Server Platform" "Planned future server platform; exact orchestration and network topology are undecided." "Compute platform (planned)" {
        deploymentNode "server-api Alpine Docker deployment" "Planned API edge deployment." "Docker container on Alpine Linux (planned)" {
          containerInstance serverApi
        }
        deploymentNode "server-web Alpine Docker deployment" "Planned shared web UI deployment." "Docker container on Alpine Linux (planned)" {
          containerInstance serverWeb
        }
        deploymentNode "KMS runtime" "Future independently deployable KMS runtime." "Runtime deployment (planned)" {
          containerInstance kms
        }
        deploymentNode "X.509 runtime" "Future independently deployable X.509 runtime." "Runtime deployment (planned)" {
          containerInstance x509Ca
        }
        deploymentNode "SSH runtime" "Future independently deployable SSH runtime." "Runtime deployment (planned)" {
          containerInstance sshCa
        }
        deploymentNode "CVC runtime" "Future independently deployable CVC runtime." "Runtime deployment (planned)" {
          containerInstance cvcCa
        }
        deploymentNode "Encrypted durable storage" "Future durable storage for the planned portable encrypted software custody profile; deployment here is not itself a compliance approval." "Encrypted volume (planned)" {
          containerInstance encryptedSoftwareKeyStore
        }
        deploymentNode "Restricted local audit-outbox storage" "Planned storage for the local audit outbox; no WORM or external immutable archive is present." "Owner-only local filesystem storage (planned deployment)" {
          containerInstance durableLocalAuditOutbox
        }
        deploymentNode "Encrypted signing-result journal storage" "Planned placement for the implemented restricted-local replay journal. Cross-host ownership and distributed locking remain absent." "Owner-only local filesystem (planned deployment)" {
          containerInstance encryptedSigningResultJournal
        }
      }
      deploymentNode "Optional HSM device" "Generic optional cryptographic device attached only through KMS." "Device (planned)" {
        containerInstance hsm
      }
      deploymentNode "Optional TPM device" "Generic optional trusted platform device attached only through KMS." "Device (planned)" {
        containerInstance tpm
      }
    }
  }

  views {
    systemContext magrathea "SystemContext" "C1 context for the Magrathea standalone KMS and PKI+KMS product families. Internal delivery variants and bounded contexts are intentionally hidden." {
      include *
      autoLayout lr
    }

    container magrathea "PkiKmsContainers" "C2 PKI+KMS product-family view. X.509, SSH, CVC, and KMS are separate bounded contexts regardless of initial co-location." {
      include *
      autoLayout lr
    }

    container magrathea "StandaloneKmsContainers" "C2 standalone KMS product-family view with all delivery variants and KMS-owned custody choices." {
      include consumer
      include kmsOperator
      include complianceOfficer
      include serverApi
      include serverWeb
      include clientGui
      include desktopGui
      include kms
      include plainFileKeyStore
      include encryptedSoftwareKeyStore
      include durableLocalAuditOutbox
      include encryptedSigningResultJournal
      include hsm
      include tpm
      autoLayout lr
    }

    component kms "KmsComponents" "C3 KMS view including explicit-ALLOW policy admission for audited SIGN_CONTENT, exact replay, restricted stores, local OS locking, and recovery." {
      include *
      autoLayout lr
    }

    dynamic kms "KmsRestrictedKeyGenerationRuntime" "Implementation-evidenced restricted plaintext generation and initial custody phase. The flow begins inside GenerateKeyUseCase because no inbound server/API or authentication adapter is evidenced. PENDING_AUDIT is the first durable lifecycle state; later admission phases are shown separately." {
      keyService -> clock "1. Reads the creation instant for GENERATED metadata"
      keyService -> keyLifecycleModel "2. Creates the immutable metadata snapshot in PENDING_AUDIT"
      keyService -> plainFileKeyStoreAdapter "3. Requests EC P-256 generation through the explicitly selected KeyCustodyPort implementation"
      plainFileKeyStoreAdapter -> plainFileKeyStore "4. Exclusively writes and forces an owner-only pending PKCS#8 file, then publishes without replacement and forces the custody directory"
      plainFileKeyStoreAdapter -> plainFileKeyStore "5. Appends and forces the initial checksummed recovery-journal frame as PENDING_AUDIT"
      autoLayout lr
    }

    dynamic kms "KmsDurableAuditSuccessBoundary" "Implementation-evidenced runtime shared by distinct requirements. REQ-KMS-PLAINTEXT-CUSTODY-010 owns successful ordered admission: durable PENDING_AUDIT custody and index -> durable matching KEY_CREATED -> durable ENABLED -> success. REQ-KMS-KEY-AUDIT-001 reuses the real GenerateKeyUseCase, restricted custody and outbox adapters, fixed clock, and delegate-first durability observations only to validate exactly one returned-handle/trusted-caller/timestamp-bound event, secrecy, order, and exact fresh reopen; it does not define the generation result, lifecycle, custody, or recovery contracts. Trusted caller input is not authentication, and no generation replay identity, WORM or authenticated tamper evidence, privileged-filesystem protection, external archive or delivery, retention, or compliance evidence is claimed." {
      keyService -> plainFileKeyStoreAdapter "1. The real GenerateKeyUseCase requests generation and durable PENDING_AUDIT custody through the restricted adapter"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Publishes the key and commits the initial PENDING_AUDIT recovery frame before returning custody"
      keyService -> keyAdmissionCompletion "3. Delegates the remaining admission phases for the committed pending key"
      keyAdmissionCompletion -> durableLocalAuditOutboxAdapter "4. Submits one non-secret KEY_CREATED event bound to the returned opaque handle, trusted caller input certificate-service, and metadata createdAt"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "5. Appends and forces the separate bounded checksummed event frame without private, secret, or generated PKCS#8 material"
      keyAdmissionCompletion -> keyLifecycleModel "6. Creates the legal metadata-preserving ENABLED snapshot only after event commit"
      keyAdmissionCompletion -> plainFileKeyStoreAdapter "7. Requests durable ENABLED transition persistence"
      plainFileKeyStoreAdapter -> plainFileKeyStore "8. Appends and forces the legal ENABLED recovery-journal frame as the latest state"
      keyAdmissionCompletion -> keyService "9. Returns the successful ENABLED result only after all durable phases complete"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "10. A fresh adapter reopen recovers the exact KEY_CREATED event and byte-identical raw outbox"
      autoLayout lr
    }

    dynamic kms "KmsOrdinaryKeyListingRuntime" "Implementation-evidenced ordinary key listing. The in-process use case recovers every latest committed restricted-custody identity and returns opaque handles with complete metadata only for ENABLED keys, without promising order. PENDING_AUDIT, DISABLED, DESTROYING, and DESTROYED keys remain omitted; no inbound API, repository projection, or signing capability is implied." {
      keyClientAccess -> plainFileKeyStoreAdapter "1. Requests every latest committed identity through RecoverableKeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Replays the checksummed lifecycle journal and resolves the latest complete state for each handle"
      keyClientAccess -> keyLifecycleModel "3. Includes only identities whose lifecycle state permits cryptographic use"
      autoLayout lr
    }

    dynamic kms "KmsMetadataReadRuntime" "Implementation-evidenced metadata read by opaque KeyHandle. The in-process use case recovers one latest committed identity and returns its complete metadata only when ENABLED. It returns no private material and claims no inbound API or successful cryptographic operation." {
      keyClientAccess -> plainFileKeyStoreAdapter "1. Recovers the supplied opaque handle through RecoverableKeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Replays and validates the latest complete lifecycle record and bound key identity"
      keyClientAccess -> keyLifecycleModel "3. Requires the recovered lifecycle state to permit cryptographic use before returning metadata"
      autoLayout lr
    }

    dynamic kms "KmsContentSigningRuntime" "Direct SIGN_CONTENT accepts original bytes; selected SHA_256_WITH_ECDSA applies SHA-256 exactly once inside KMS/JCA before ECDSA. It is separate from the audited coordinator and claims no delivery or production provider." {
      signingService -> plainFileKeyStoreAdapter "1. Recovers enabled key metadata"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Resolves the restricted EC P-256 key"
      signingService -> keyLifecycleModel "3. Confirms lifecycle and SIGN usage"
      signingService -> jcaContentSignatureAdapters "4. Delegates original bytes with selected SHA_256_WITH_ECDSA"
      jcaContentSignatureAdapters -> plainFileKeyStoreAdapter "5. Applies SHA-256 once before ECDSA and returns DER ECDSA-Sig-Value"
      autoLayout lr
    }

    dynamic kms "KmsPolicyAllowedAuditedContentSigningRuntime" "REQ-KMS-KEY-POLICY-001 new-operation path. One pinned snapshot must explicitly allow SIGN_CONTENT before new ADR 0011 reservation, intent, or provider effects." {
      signingService -> policyAllowedSignContent "1. Invokes policy-aware SIGN_CONTENT with distinct evaluation and signing IDs"
      policyAllowedSignContent -> signingOperationCoordinator "2. Delegates the exact command with a new-operation admission callback"
      signingOperationCoordinator -> policyAllowedSignContent "3. After eligibility and replay miss, invokes policy admission"
      policyAllowedSignContent -> activePolicySnapshotPort "4. Reads and pins one immutable active snapshot"
      policyAllowedSignContent -> policyDomainModel "5. Deterministically evaluates SIGN_CONTENT and requires explicit ALLOW"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "6. Reserves durable capacity only after ALLOW"
      signingOperationCoordinator -> signingAuditOutboxAdapter "7. Commits KEY_SIGNING_INTENT"
      signingOperationCoordinator -> jcaContentSignatureAdapters "8. Invokes SHA_256_WITH_ECDSA once on original content"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "9. Commits the exact signature"
      signingOperationCoordinator -> signingAuditOutboxAdapter "10. Commits terminal success evidence"
      signingOperationCoordinator -> policyAllowedSignContent "11. Returns the fully audited exact signature"
      policyAllowedSignContent -> signingService "12. Releases the signature; no policy-denial event is produced"
      autoLayout lr
    }

    dynamic kms "KmsPolicyAllowedExactReplayRuntime" "An exact committed ADR 0011 retry is replayed before the new-operation callback. Current policy is not read or evaluated, and no provider or store mutation occurs." {
      signingService -> policyAllowedSignContent "1. Retries the exact policy-aware audited SIGN_CONTENT command"
      policyAllowedSignContent -> signingOperationCoordinator "2. Delegates with the same new-operation admission callback"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "3. Authenticates and decrypts the committed terminal result"
      signingOperationCoordinator -> signingAuditOutboxAdapter "4. Requires exact committed intent and terminal evidence"
      signingOperationCoordinator -> policyAllowedSignContent "5. Returns terminal replay without invoking policy admission"
      policyAllowedSignContent -> signingService "6. Returns identical bytes without snapshot, provider, or store effects"
      autoLayout lr
    }

    dynamic kms "KmsAuditedContentSigningSuccessRuntime" "Restricted-local audited SIGN_CONTENT success: reserve, intent, provider at most once, exact encrypted result, terminal audit, then release. This direct path remains policy-neutral." {
      signingService -> signingOperationCoordinator "1. Delegates the exact audited SIGN_CONTENT command"
      signingOperationCoordinator -> auditedSigningProtocolLock "2. Acquires the complete local protocol lease"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "3. Reserves bounded terminal and recovery capacity"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "4. Forces immutable reservation and result slot pairs"
      signingOperationCoordinator -> signingAuditOutboxAdapter "5. Records KEY_SIGNING_INTENT with the reservation commitment"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "6. Commits intent in an immutable signing-event slot"
      signingOperationCoordinator -> jcaContentSignatureAdapters "7. Invokes content signing once after durable intent"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "8. Commits the exact signature and intent commitment"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "9. Forces the authenticated encrypted terminal result"
      signingOperationCoordinator -> signingAuditOutboxAdapter "10. Records KEY_USED_FOR_SIGN with the result commitment"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "11. Commits terminal evidence in an immutable event slot"
      signingOperationCoordinator -> auditedSigningRecoveryGate "12. Confirms terminal result and audit release eligibility"
      signingOperationCoordinator -> signingService "13. Releases the exact signature"
      signingOperationCoordinator -> auditedSigningProtocolLock "14. Releases the protocol lease after the response"
      autoLayout lr
    }

    dynamic kms "KmsAuditedSigningTerminalFailureRuntime" "A definite provider failure follows the same durable gate and is replayable only after its encrypted result and terminal audit commit." {
      signingService -> signingOperationCoordinator "1. Delegates the exact audited SIGN_CONTENT command"
      signingOperationCoordinator -> auditedSigningProtocolLock "2. Acquires the complete local protocol lease"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "3. Reserves immutable terminal and recovery slots"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "4. Forces the reservation before intent"
      signingOperationCoordinator -> signingAuditOutboxAdapter "5. Records KEY_SIGNING_INTENT"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "6. Forces the intent event slot before provider entry"
      signingOperationCoordinator -> jcaContentSignatureAdapters "7. Receives one stable provider-neutral failure"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "8. Commits the exact typed failure"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "9. Forces the encrypted failure result"
      signingOperationCoordinator -> signingAuditOutboxAdapter "10. Records KEY_SIGNING_FAILED"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "11. Forces the terminal failure event slot"
      signingOperationCoordinator -> auditedSigningRecoveryGate "12. Confirms terminal result and audit release eligibility"
      signingOperationCoordinator -> signingService "13. Releases the same typed failure"
      autoLayout lr
    }

    dynamic kms "KmsAuditedSigningReleaseGateRuntime" "A terminal audit failure withholds the exact result. Recovery may complete evidence later, but no second provider call is authorized." {
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "1. The exact encrypted terminal result is durable"
      signingOperationCoordinator -> signingAuditOutboxAdapter "2. Requests the matching terminal audit commitment"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "3. Fails to establish the terminal event commitment"
      signingAuditOutboxAdapter -> signingOperationCoordinator "4. Reports the bounded audit commit failure"
      signingOperationCoordinator -> auditedSigningRecoveryGate "5. Finds the operation ineligible for release"
      signingOperationCoordinator -> signingService "6. Withholds the exact result"
      autoLayout lr
    }

    dynamic kms "KmsAuditedSigningExactReplayRuntime" "An exact retry authenticates both stores and returns the recorded terminal result without provider invocation or store mutation." {
      signingService -> signingOperationCoordinator "1. Retries the exact operation identity and request"
      signingOperationCoordinator -> auditedSigningProtocolLock "2. Acquires the local protocol lease"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "3. Authenticates and decrypts the committed terminal result"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "4. Reads the immutable result slot without mutation"
      signingOperationCoordinator -> signingAuditOutboxAdapter "5. Requires exact intent and terminal evidence"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "6. Reads committed event slots without mutation"
      signingOperationCoordinator -> auditedSigningRecoveryGate "7. Confirms both-store replay eligibility"
      signingOperationCoordinator -> signingService "8. Replays the exact recorded terminal result"
      autoLayout lr
    }

    dynamic kms "KmsAuditedSigningMissingAuditRecoveryRuntime" "Recovery appends only missing terminal audit evidence for a complete exact result, then permits replay without provider invocation." {
      signingService -> auditedSigningRecoveryGate "1. Requests authorized exact-operation recovery"
      auditedSigningRecoveryGate -> auditedSigningProtocolLock "2. Acquires the local recovery lease"
      auditedSigningRecoveryGate -> encryptedSigningResultJournalAdapter "3. Validates the complete exact terminal result"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "4. Reads the immutable result slot without rewriting it"
      auditedSigningRecoveryGate -> signingAuditOutboxAdapter "5. Finds intent present and terminal audit absent"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "6. Commits only the matching terminal event slot"
      signingAuditOutboxAdapter -> auditedSigningRecoveryGate "7. Reports the terminal evidence committed"
      auditedSigningRecoveryGate -> signingService "8. Returns the exact recorded terminal result"
      autoLayout lr
    }

    dynamic kms "KmsAuditedSigningUncertainRecoveryRuntime" "After durable intent, recovery preserves a torn primary result and commits uncertainty in its recovery slot without re-signing." {
      signingService -> auditedSigningRecoveryGate "1. Requests authorized exact-operation recovery"
      auditedSigningRecoveryGate -> auditedSigningProtocolLock "2. Acquires the local recovery lease"
      auditedSigningRecoveryGate -> signingAuditOutboxAdapter "3. Verifies committed KEY_SIGNING_INTENT"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "4. Reads the intent event slot and reservation commitment"
      auditedSigningRecoveryGate -> encryptedSigningResultJournalAdapter "5. Finds no complete exact provider result"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "6. Preserves torn primary bytes and commits uncertainty in recovery"
      auditedSigningRecoveryGate -> signingAuditOutboxAdapter "7. Records KEY_SIGNING_OUTCOME_UNCERTAIN"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "8. Commits the matching uncertain event slot"
      auditedSigningRecoveryGate -> signingService "9. Releases uncertainty after both terminal commitments"
      autoLayout lr
    }

    dynamic kms "KmsAuditedSigningConflictRuntime" "A reused operation identity with a different request binding fails before provider invocation and without changing either durable store." {
      signingService -> signingOperationCoordinator "1. Reuses an operation identity with a different binding"
      signingOperationCoordinator -> auditedSigningProtocolLock "2. Acquires the local protocol lease"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "3. Authenticates the retained operation binding"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "4. Reads the authoritative binding without mutation"
      signingOperationCoordinator -> signingService "5. Returns SIGNING_OPERATION_ID_CONFLICT"
      autoLayout lr
    }

    dynamic kms "KmsAuditedSigningProcessLockRuntime" "The owner-only local OS lock covers admission through response release. A competing local process fails before authorization, stores, or provider access." {
      signingService -> signingOperationCoordinator "1. Starts an audited SIGN_CONTENT command"
      signingOperationCoordinator -> auditedSigningProtocolLock "2. Requests the complete protocol lease"
      auditedSigningProtocolLock -> signingOperationCoordinator "3. Returns a lease or SIGNING_JOURNAL_LOCK_UNAVAILABLE"
      signingOperationCoordinator -> signingService "4. Stops the competing command before durable or provider effects"
      autoLayout lr
    }

    dynamic kms "KmsPrehashedSigningRuntime" "Direct SIGN_PREHASHED accepts exactly 32 bytes asserted to be SHA-256. KMS validates algorithm and shape but cannot prove digest provenance; a no-digest mechanism prevents double hashing. It is outside audited SIGN_CONTENT." {
      signingService -> plainFileKeyStoreAdapter "1. Validates selected algorithm and 32-byte shape; recovers metadata"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Resolves the restricted EC P-256 key"
      signingService -> keyLifecycleModel "3. Confirms lifecycle and SIGN usage"
      signingService -> jcaContentSignatureAdapters "4. Delegates the validated caller-asserted SHA-256 value"
      jcaContentSignatureAdapters -> plainFileKeyStoreAdapter "5. Uses a no-digest mechanism to prevent double hashing and returns DER"
      autoLayout lr
    }

    dynamic kms "KmsContentVerificationRuntime" "Direct content verification checks original content and a DER ECDSA signature, then returns VALID or INVALID." {
      signingService -> plainFileKeyStoreAdapter "1. Recovers enabled verification metadata"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Resolves EC P-256 public-key identity"
      signingService -> keyLifecycleModel "3. Confirms lifecycle and SIGN usage"
      signingService -> jcaContentSignatureAdapters "4. Delegates content, DER signature, and algorithm"
      jcaContentSignatureAdapters -> plainFileKeyStoreAdapter "5. Verifies with the recovered public key"
      autoLayout lr
    }

    dynamic kms "KmsContentSigningDenialRuntime" "Direct content signing checks lifecycle before SIGN usage. A typed denial stops before provider invocation." {
      signingService -> plainFileKeyStoreAdapter "1. Recovers latest committed metadata"
      signingService -> keyLifecycleModel "2. Returns lifecycle or usage denial before provider access"
      autoLayout lr
    }

    dynamic kms "KmsConfiguredPolicyDenialRuntime" "Planned ADR 0012 denial path after authorization, lifecycle, and intrinsic metadata usage allow. Denial would be released only after identity-aware local audit commit; every refusal would stop before provider entry." {
      signingService -> keyUseAuthorizationPort "1. Requires authorization before any later admission stage"
      signingService -> keyLifecycleModel "2. Requires lifecycle eligibility"
      signingService -> keyLifecycleModel "3. Requires intrinsic SIGN metadata usage"
      signingService -> policyService "4. Supplies caller-known PolicyEvaluationId and SIGN_CONTENT"
      policyService -> trustedPolicyConfigurationAdapter "5. Loads one active immutable snapshot through the outbound port"
      trustedPolicyConfigurationAdapter -> policyService "6. Returns canonical policy, version, and stably ordered typed rules"
      policyService -> policyDenialAuditAdapter "7. On configured denial, requests identity-aware durable audit commit"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "8. Commits one bounded event or confirms identical replay as a no-op"
      policyDenialAuditAdapter -> policyService "9. Reports committed, no-op, conflict, or unavailable commit"
      policyService -> signingService "10. Returns KEY_POLICY_DENIED or POLICY_DENIAL_AUDIT_COMMIT_FAILURE"
      autoLayout lr
    }

    dynamic kms "KmsDurableDisableAndUseDenialRuntime" "Implementation-evidenced durable disable followed by the implemented signing denial boundary. Disable recovers an ENABLED key, creates an immutable DISABLED snapshot, and durably appends it before returning. A later signContent attempt recovers DISABLED and receives typed lifecycle denial before the JCA content-signing adapter is invoked. No signature, disable audit event, re-enable, external API, or production flow is claimed." {
      disableKey -> plainFileKeyStoreAdapter "1. Recovers the latest committed metadata through RecoverableKeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Resolves the latest complete lifecycle state as ENABLED"
      disableKey -> keyLifecycleModel "3. Creates the legal metadata-preserving DISABLED snapshot"
      disableKey -> plainFileKeyStoreAdapter "4. Commits the transition through KeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "5. Appends and forces the DISABLED recovery-journal frame"
      signingService -> plainFileKeyStoreAdapter "6. Recovers DISABLED for the later signContent attempt"
      signingService -> keyLifecycleModel "7. Returns typed lifecycle denial and stops before ContentSigningProviderPort invocation"
      autoLayout lr
    }

    dynamic kms "KmsTerminalKeyDestructionRuntime" "Implementation-evidenced REQ-KMS-KEY-LIFECYCLE-007, REQ-KMS-PLAINTEXT-CUSTODY-013, and REQ-KMS-PLAINTEXT-CUSTODY-016 restricted-plaintext runtime. It begins inside DestroyKeyUseCase because no inbound API/server or authentication adapter exists; caller identity and DestructionOperationId are supplied and authorization is injected. PENDING_AUDIT is outside this normal flow. The returned typed report describes logical and namespace outcomes and does not claim media sanitization or managed-copy disposition." {
      keyDestruction -> keyUseAdmissionCoordinator "1. After authorization, serializes the handle in process and supplies durable intent work with the stable DestructionOperationId"
      keyDestruction -> plainFileKeyStoreAdapter "2. Requests durable irreversible DESTROYING intent through KeyDestructionLifecyclePort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "3. Appends and forces DESTROYING with operation identity, caller, request time, prior state, and material digest"
      keyDestruction -> keyUseAdmissionCoordinator "4. Under the same per-handle lock, closes new cryptographic admission after durable intent"
      keyClientAccess -> keyUseAdmissionCoordinator "5. New cryptographic admission is denied; lifecycle projection also omits DESTROYING and DESTROYED from ordinary access"
      keyDestruction -> keyUseAdmissionCoordinator "6. Waits until every earlier in-process admission lease releases; no cross-process drain or safe-cancellation mechanism is claimed"
      keyDestruction -> plainFileKeyStoreAdapter "7. Invokes restricted provider removal with the same stable identity through KeyMaterialDestructionPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "8. Without following links, validates the configured-owner regular path and committed digest, closes its descriptor, wipes temporary PKCS#8 bytes without creating a new PrivateKey capability, rechecks identity, unlinks, and fsyncs the custody directory"
      plainFileKeyStoreAdapter -> destructionAssurance "9. Constructs the typed report for logical KMS destruction, final PKCS#8 namespace unlink, and custody-directory fsync with explicit nonclaims and operator guidance"
      keyDestruction -> plainFileKeyStoreAdapter "10. Requests the permanent DESTROYED tombstone only after provider completion"
      plainFileKeyStoreAdapter -> plainFileKeyStore "11. Appends and forces non-secret replay data and the assurance scope without live key payload, permanently reserving the handle"
      keyDestruction -> durableLocalAuditOutboxAdapter "12. Only after the tombstone, requests the matching KEY_DESTROYED append"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "13. Resolves DestructionOperationId before append positioning, writing, or forcing; equivalent content is a no-op, conflicting content is rejected, otherwise the bounded non-secret KEY_DESTROYED frame is appended and forced"
      keyDestruction -> destructionAssurance "14. Returns the exact tombstone-derived result and typed report only after terminal lifecycle and audit evidence are durable"
      autoLayout lr
    }

    dynamic kms "KmsTerminalKeyDestructionRecoveryBeforeTombstone" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-014 authorized restart recovery for interruption before private-key unlink, after unlink but before custody-directory fsync, or after directory fsync but before tombstone fsync. Recovery remains bound to the established operation, never reopens lifecycle state, and establishes durable namespace absence before creating terminal records. Admission coordination remains in-process only." {
      keyDestructionRecovery -> plainFileKeyStoreAdapter "1. After recovery authorization, loads the established DESTROYING operation by KeyHandle and verifies the supplied DestructionOperationId"
      keyDestructionRecovery -> keyUseAdmissionCoordinator "2. Re-closes new in-process use admission and drains any leases in the restarted process"
      keyDestructionRecovery -> plainFileKeyStoreAdapter "3. Resumes provider destruction with the same operation identity"
      plainFileKeyStoreAdapter -> plainFileKeyStore "4. If the final path remains, validates its bound identity and unlinks it; if already absent, trusts absence only through matching durable DESTROYING evidence"
      plainFileKeyStoreAdapter -> plainFileKeyStore "5. Forces the custody directory, including a fresh force after restart when unlink already occurred, before reporting provider completion"
      plainFileKeyStoreAdapter -> destructionAssurance "6. Reconstructs the bounded typed report without a physical-sanitization or managed-copy claim"
      keyDestructionRecovery -> plainFileKeyStoreAdapter "7. Appends the permanent DESTROYED tombstone only after durable namespace absence"
      plainFileKeyStoreAdapter -> plainFileKeyStore "8. Forces the tombstone with original binding, completion, terminal, provider, and assurance data"
      keyDestructionRecovery -> durableLocalAuditOutboxAdapter "9. Establishes exact matching KEY_DESTROYED evidence only after the tombstone"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "10. Appends and forces the event when absent"
      keyDestructionRecovery -> destructionAssurance "11. Returns the tombstone-derived result only after terminal lifecycle and audit evidence are durable"
      autoLayout lr
    }

    dynamic kms "KmsTerminalKeyDestructionRecoveryAfterTombstone" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-014 authorized restart recovery for interruption after tombstone fsync but before audit fsync or after audit fsync but before response delivery. A durable tombstone causes provider destruction and tombstone creation to be recognized rather than repeated; exact audit evidence is established only when absent, and the same completed result is returned." {
      keyDestructionRecovery -> plainFileKeyStoreAdapter "1. After recovery authorization, loads the completed tombstone and verifies the established KeyHandle and DestructionOperationId"
      keyDestructionRecovery -> keyUseAdmissionCoordinator "2. Re-closes in-process use admission while terminal completion is recognized"
      keyDestructionRecovery -> plainFileKeyStoreAdapter "3. Recognizes the durable tombstone and skips provider destruction and tombstone rewriting"
      keyDestructionRecovery -> durableLocalAuditOutboxAdapter "4. Checks for KEY_DESTROYED matching type, handle, original caller, completion time, operation identity, and assurance scope"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "5. Appends and forces the matching event only when it is absent; an already committed event causes no write"
      keyDestructionRecovery -> destructionAssurance "6. Returns the exact tombstone-derived completed result after matching audit evidence exists"
      autoLayout lr
    }

    dynamic kms "KmsTerminalKeyDestructionRestartBoundary" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-015 completed-result replay after restart. The exact caller, KeyHandle, and DestructionOperationId must match durable tombstone binding, while network request identity is deliberately excluded. Handle or caller mismatch receives a typed operation-binding conflict; missing matching KEY_DESTROYED evidence fails replay closed without repair. A fresh operation identity requires fresh authorization before already-destroyed rejection." {
      keyDestruction -> plainFileKeyStoreAdapter "1. Looks up the completed tombstone by DestructionOperationId and verifies exact handle and original-caller binding"
      keyDestruction -> durableLocalAuditOutboxAdapter "2. Requires exact committed KEY_DESTROYED evidence and performs no recovery write"
      keyDestruction -> destructionAssurance "3. Reconstructs the original non-secret result, including request and completion times, prior and terminal states, provider scope, typed nonclaims, and operator guidance"
      keyClientAccess -> plainFileKeyStoreAdapter "4. Continues to resolve the reserved handle as DESTROYED while ordinary listing omits it"
      keyClientAccess -> keyLifecycleModel "5. Denies metadata read and cryptographic use, and the reserved handle cannot be allocated to a new live key"
      autoLayout lr
    }

    dynamic kms "KmsAuditIdentityFirstAppendRuntime" "Implementation-evidenced REQ-KMS-KEY-AUDIT-005 first mediated KEY_DESTROYED append. InternalKeyAuditPublisher delegates through KeyDestructionAuditPort to the restricted local adapter. Stable DestructionOperationId lookup and complete-content comparison occur before append positioning, writing, or forcing. Only a missing identity reaches append and force. This local mutable, unauthenticated outbox is not external delivery, immutable/WORM archival, retained evidence, or compliance proof." {
      internalKeyAuditPublisher -> keyDestructionAuditPort "1. Submits the bounded KEY_DESTROYED event through recordDestructionOnce"
      keyDestructionAuditPort -> durableLocalAuditOutboxAdapter "2. Delegates the mediated append to the configured restricted local adapter"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "3. Under process and file locks, parses checksum-valid committed frames and resolves the stable DestructionOperationId before append positioning, writing, or forcing"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "4. When the identity is absent, positions at the committed boundary, writes the bounded frame, and forces the local file"
      durableLocalAuditOutboxAdapter -> keyDestructionAuditPort "5. Reports committed completion through the implemented port"
      keyDestructionAuditPort -> internalKeyAuditPublisher "6. Completes the internal publication call"
      autoLayout lr
    }

    dynamic kms "KmsAuditIdentityConflictRuntime" "Implementation-evidenced REQ-KMS-KEY-AUDIT-005 conflicting mediated KEY_DESTROYED append. Reuse of a committed DestructionOperationId with different event content returns typed AUDIT_EVENT_IDENTITY_CONFLICT before append positioning, write, or force. The original durable event and exact file bytes remain authoritative and are recovered by a freshly opened adapter. Direct filesystem tampering and rollback remain outside this mediated behavior; the local file is mutable and unauthenticated and provides no external archive, retention, or compliance evidence." {
      internalKeyAuditPublisher -> keyDestructionAuditPort "1. Submits KEY_DESTROYED content for an already committed DestructionOperationId"
      keyDestructionAuditPort -> durableLocalAuditOutboxAdapter "2. Delegates the mediated append to the configured restricted local adapter"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "3. Parses committed frames, resolves the stable identity, and compares complete event content before append positioning, writing, or forcing"
      durableLocalAuditOutboxAdapter -> keyDestructionAuditPort "4. Returns typed AUDIT_EVENT_IDENTITY_CONFLICT for different content without write or force"
      keyDestructionAuditPort -> internalKeyAuditPublisher "5. Propagates the bounded typed conflict without exposing event content"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "6. On fresh-adapter reopen, reads the unchanged original bytes and recovers the original checksum-valid event"
      autoLayout lr
    }

    dynamic kms "KmsAuditIdenticalReplayRuntime" "Implementation-evidenced REQ-KMS-KEY-AUDIT-005 identical mediated KEY_DESTROYED replay. Reuse of a committed DestructionOperationId with identical complete event content is an idempotent no-op before capacity checks, append positioning, write, or force. This is only a KMS-port behavior over a mutable unauthenticated local file; no external delivery, immutable/WORM archival, retention, or compliance evidence is implemented." {
      internalKeyAuditPublisher -> keyDestructionAuditPort "1. Replays the identical KEY_DESTROYED event through recordDestructionOnce"
      keyDestructionAuditPort -> durableLocalAuditOutboxAdapter "2. Delegates the mediated replay to the configured restricted local adapter"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "3. Parses committed frames, resolves DestructionOperationId, and confirms identical complete event content before append positioning, writing, or forcing"
      durableLocalAuditOutboxAdapter -> keyDestructionAuditPort "4. Returns successful no-op completion without capacity check, write, or force"
      keyDestructionAuditPort -> internalKeyAuditPublisher "5. Completes publication without creating another durable event"
      autoLayout lr
    }

    dynamic kms "KmsAuditPersistenceFailureRuntime" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-011 audit-persistence failure after durable PENDING_AUDIT custody. The matching event does not commit, no activation is attempted, no successful result is returned, and restart retains a hidden and unusable PENDING_AUDIT key. No automatic disposition or repair occurs." {
      keyAdmissionCompletion -> durableLocalAuditOutboxAdapter "1. Attempts to persist the exact matching KEY_CREATED event"
      durableLocalAuditOutboxAdapter -> keyAdmissionCompletion "2. Reports failure before durable event commit; admission stops without success"
      keyClientAccess -> plainFileKeyStoreAdapter "3. Recovers the latest complete state as PENDING_AUDIT"
      keyClientAccess -> keyLifecycleModel "4. Omits ordinary-list visibility and denies direct read and cryptographic use"
      autoLayout lr
    }

    dynamic kms "KmsActivationPersistenceFailureRuntime" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-011 activation-persistence failure after the matching KEY_CREATED event is durable. The attempted ENABLED append does not commit, no successful result is returned, and the latest complete recovery state remains PENDING_AUDIT while reconciliation reports the matching event. No automatic activation, quarantine, deletion, or repair occurs." {
      keyAdmissionCompletion -> durableLocalAuditOutboxAdapter "1. Persists the exact matching KEY_CREATED event"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "2. Appends and forces the committed event frame"
      keyAdmissionCompletion -> keyLifecycleModel "3. Creates the legal ENABLED metadata snapshot"
      keyAdmissionCompletion -> plainFileKeyStoreAdapter "4. Attempts to durably append the ENABLED transition"
      plainFileKeyStoreAdapter -> keyAdmissionCompletion "5. Reports activation persistence failure; admission stops without success"
      autoLayout lr
    }

    dynamic kms "KmsPendingAdmissionReconciliation" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-011/012 internal-only, read-only reconciliation. It reports the recovered lifecycle state and whether the exact KEY_CREATED event exists. Missing and present events both leave PENDING_AUDIT unchanged; the use case performs no activation, quarantine, deletion, disposition, torn-frame truncation, or repair and exposes no private material." {
      keyAdmissionReconciler -> plainFileKeyStoreAdapter "1. Recovers the latest complete lifecycle metadata for the supplied handle"
      keyAdmissionReconciler -> durableLocalAuditOutboxAdapter "2. Checks committed existence of KEY_CREATED matching type, handle, supplied caller, and creation time"
      durableLocalAuditOutboxAdapter -> keyAdmissionReconciler "3. Reports matching-event existence or absence without writing either store"
      autoLayout lr
    }

    dynamic kms "KmsCrashBeforeAuditCommit" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-012 crash window before the matching KEY_CREATED commit. Restart with new adapters recovers PENDING_AUDIT, finds no matching event, releases no success, and preserves all durable evidence without automatic disposition or repair." {
      keyAdmissionCompletion -> durableLocalAuditOutboxAdapter "1. Crashes before the matching event becomes durable"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. On restart, selects the complete PENDING_AUDIT frame as the latest state"
      keyAdmissionReconciler -> durableLocalAuditOutboxAdapter "3. Reports that no exact matching committed event exists"
      keyClientAccess -> keyLifecycleModel "4. Keeps ordinary-list, direct-read, and cryptographic-use gates closed"
      autoLayout lr
    }

    dynamic kms "KmsCrashAfterAuditCommit" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-012 crash window after the matching KEY_CREATED commit but before activation. Restart recovers PENDING_AUDIT, finds the matching event, releases no success, and does not infer ENABLED or automatically dispose of the key." {
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "1. Commits the exact matching KEY_CREATED frame"
      keyAdmissionCompletion -> plainFileKeyStoreAdapter "2. Crashes before the ENABLED transition becomes durable"
      plainFileKeyStoreAdapter -> plainFileKeyStore "3. On restart, selects PENDING_AUDIT as the latest complete lifecycle state"
      keyAdmissionReconciler -> durableLocalAuditOutboxAdapter "4. Reports that the exact matching committed event exists without activating the key"
      autoLayout lr
    }

    dynamic kms "KmsCrashDuringActivation" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-012 crash during durable ENABLED activation. A partial trailing activation frame is ignored rather than accepted; restart selects the prior complete PENDING_AUDIT record, reconciliation finds the already committed matching event, and no success is released. Recovery does not truncate or repair the torn frame and performs no automatic activation or disposition." {
      keyAdmissionCompletion -> keyLifecycleModel "1. Creates the legal ENABLED metadata snapshot after matching-event commit"
      keyAdmissionCompletion -> plainFileKeyStoreAdapter "2. Requests durable ENABLED transition persistence"
      plainFileKeyStoreAdapter -> plainFileKeyStore "3. A crash leaves a trailing torn activation frame after the complete PENDING_AUDIT frame"
      plainFileKeyStoreAdapter -> plainFileKeyStore "4. On restart, ignores the incomplete frame and selects PENDING_AUDIT as the latest complete state without repairing the journal"
      keyAdmissionReconciler -> durableLocalAuditOutboxAdapter "5. Reports that the exact matching committed event exists without activating the key"
      autoLayout lr
    }

    deployment magrathea "Initial Development/Bootstrap PKI+KMS" "InitialPkiKmsDeployment" {
      description "Initial planned development/bootstrap PKI+KMS deployment: all four bounded contexts are co-located in server-api without changing C2 boundaries, and plaintext custody is explicitly restricted from regulated-CA production use."
      include *
      autoLayout lr
    }

    deployment magrathea "Future Split PKI+KMS" "FutureSplitPkiKmsDeployment" {
      description "Future planned PKI+KMS deployment: the same C2 bounded contexts are split across runtimes."
      include *
      autoLayout lr
    }

    styles {
      element "Person" {
        shape person
      }
      element "ContainerDb" {
        shape cylinder
      }
      element "Device" {
        shape hexagon
      }
      element "Planned" {
        opacity 70
      }
      element "NotImplemented" {
        background #e0e0e0
        color #000000
        border dashed
        opacity 60
      }
      element "Partial" {
        background #f5a623
        color #000000
      }
      element "Restricted" {
        background #b71c1c
        color #ffffff
      }
      element "Foundational" {
        background #1168bd
        color #ffffff
      }
    }
  }
}
