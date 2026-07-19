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
          "Implementation evidence" "Restricted EC P-256 generation and lifecycle, signing, configured audited SIGN_CONTENT policy, durable local audit, replay, recovery, locking, and terminal destruction have acceptance evidence. AES evidence includes bounded canonical restricted-local encryption and authenticated decryption, generation, ordered admission, typed custody, bounded MAGNONCE authority behavior, and lifecycle boundaries for disabled use, durable destruction, terminal tombstones, and nonce exhaustion."
          "Typed custody evidence" "Schema 3 publishes and recovers exact RAW_AES_256 and ASYMMETRIC_PKCS8 material kinds, preserves nonce context and destruction material kind, and validates schema, shape, digest, checksum, and asymmetric private/public correspondence fail closed. Canonical AES operations bind descriptor-backed RAW_AES_256 recovery to the exact requested handle."
          "Typed custody boundary" "This is restricted-local plaintext publication, recovery, and logical destruction only. MAGNONCE uses a separate restricted-local authority. AES encryption, authenticated decryption, and lifecycle boundaries are limited to qualified local compositions; production custody, HSM support, migration, hostile rollback protection, distributed operation, deployment, authentication, compliance, backup, restore, escrow, physical erasure, and memory-forensic zeroization remain absent."
          "Canonical encryption evidence" "REQ-KMS-ENCRYPTION-001 validates real AES-256-GCM encryption for plaintext lengths 0 through 1,048,576 after authorization, lifecycle, intrinsic usage, and configured-policy admission. The shared lifecycle lease spans exact custody recovery, durable nonce reservation, provider completion, canonical frame-v4 key-use audit, and response-release authorization."
          "Canonical encryption format" "The infrastructure-only JCA AES/GCM/NoPadding adapter receives exact domain-derived canonical AAD and returns ciphertext plus a detached 16-byte tag. The application encodes the bounded MAGRAEAD v1 envelope only after complete provider success."
          "Canonical encryption failures" "Oversize plaintext is rejected before admission or durable effects. Provider, malformed-result, and audit failures withhold the envelope; every acknowledged or recovery-visible MAGNONCE reservation remains burned."
          "Terminal AES audit boundary" "Successful ENCRYPT and DECRYPT output crosses the application boundary only after its canonical frame-v4 KEY_USED event is forced. A failed or uncertain force acknowledgement returns the exact operation-specific audit commit failure and withholds output; ENCRYPT never reclaims its reserved nonce."
          "AES retry boundary" "Response-loss ENCRYPT retries and repeated valid-envelope DECRYPT submissions repeat admission, provider, and audit work. They have no successful-result replay, operation idempotency, envelope consumption, or KMS anti-replay semantics."
          "Canonical decryption evidence" "REQ-KMS-ENCRYPTION-002 validates authenticated all-or-nothing decryption of complete valid MAGRAEAD v1 envelopes. Admission holds one lifecycle lease, recovers exact descriptor-bound RAW_AES_256 custody, and requires exact requested and embedded KeyHandle equality plus canonical AAD."
          "Canonical decryption failures" "REQ-KMS-ENCRYPTION-004 validates one caller-visible DECRYPTION_FAILED outcome after normal DECRYPT gates for invalid MAGRAEAD framing or exact-handle binding, wrong key, nonce, ciphertext, or tag, and provider authentication failures. The failure is code-only, carries no diagnostics, and releases no plaintext; malformed framing stops before provider entry."
          "Canonical decryption input" "Attacker-controlled lengths and totals are checked before slicing, copying, allocating, conversion, addition, or provider entry. Bounded request input is defensively copied once; oversized input is neither cloned nor retained."
          "Canonical decryption release" "The restricted JCA adapter contains provisional plaintext until doFinal authenticates the complete ciphertext and tag. Canonical KEY_USED_FOR_DECRYPT frame v4 is forced and release is authorized before complete plaintext crosses the application boundary. Operational DECRYPTION_AUDIT_COMMIT_FAILURE remains distinct. Decrypt neither reserves nor changes MAGNONCE."
          "MAGNONCE evidence" "REQ-KMS-ENCRYPTION-005 validates bounded initialization, reservation, terminal CLOSED state, positive stale retry, constant-work recovery, lifecycle closure, and in-process drain for one KMS process on one qualified owner-only Linux host-local POSIX root."
          "MAGNONCE native boundary" "Transitions use Linux libc renameat2(RENAME_NOREPLACE) through JNA 5.19.1. Runtime checks bind the exact native provider, root, device, Linux mount, storage stack, OS identity, and a fresh externally governed attestation."
          "MAGNONCE nonclaims" "The authority component alone performs no AES-GCM or envelope work, and decryption does not consult or mutate it. Lifecycle 008 is completed only by the qualified restricted-local composition; no cross-process or cross-host operation, NFS or shared storage, result replay, caller authentication, hostile-root or rollback resistance, HSM or FIPS assurance, compliance, or deployment is claimed."
          "Configured-policy evidence" "REQ-KMS-KEY-POLICY-001, -002, -005, and -006 validate deterministic operation-specific policy admission, pinned snapshots, DENY precedence, no-match denial, strict gate ordering, and durable PolicyEvaluationId denial evidence."
          "AES policy-admission evidence" "REQ-KMS-KEY-POLICY-006 validates authorization, exact-handle custody recovery, ENABLED lifecycle, separate intrinsic ENCRYPT or DECRYPT usage, denial replay lookup, one pinned configured snapshot, and a typed void provider-entry handoff in order. REQ-KMS-ENCRYPTION-001 and -002 compose request-scoped operation callbacks after those gates while retaining the shared lifecycle lease."
          "Configured-policy boundaries" "The standalone void handoff still accepts no operation payload and performs no cryptography. PolicyEvaluationId identifies denial commitment and replay only; operation idempotency, successful-result replay, production policy and authorization adapters, authentication, HSM support, and compliance remain absent."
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
          "Destruction gaps" "Not implemented: cross-process or distributed admission closure and drain; race-resistant directory-relative deletion; external immutable audit delivery or archival; production custody; backup, restore, or escrow; physical erasure or memory-forensic zeroization; managed-copy discovery or disposition; unknown-versus-destroyed API behavior; deployed API/server; encrypted software custody; HSM destruction; FIPS assurance; or compliance."
          "Signing evidence" "Implemented provider-neutral signContent and verifyContent accept original bytes; selected SHA_256_WITH_ECDSA applies SHA-256 exactly once inside KMS/JCA before ECDSA. The separate implemented signPrehashed contract accepts exactly 32 bytes asserted by the caller to be SHA-256; KMS validates the selected algorithm and input shape but cannot prove digest provenance, and a no-digest mechanism prevents double hashing. ECDSA signatures cross the KMS boundary as DER ECDSA-Sig-Value, and completed content verification returns VALID or INVALID."
          "Signing authorization" "The implemented signing use cases check lifecycle eligibility before SIGN usage. Typed lifecycle or usage denial stops before their configured signing provider port; the signPrehashed denial branches are implemented but not separately acceptance-validated."
          "Signing limitations" "No deployed signing API or authentication adapter, production or external signing provider, production journal-key custody, PKCS #11 or HSM signing path, audited SIGN_PREHASHED, external immutable archive, or compliance support is claimed."
          "Audited content-signing protocol" "The restricted-local coordinator orders durable reservation, KEY_SIGNING_INTENT, at-most-once provider invocation, exact encrypted terminal result, terminal audit, and response release."
          "Audited content-signing recovery" "Exact completed retries replay without provider invocation or store mutation. Missing terminal audit is appended before replay; committed intent without a complete result becomes durable uncertainty without re-signing."
          "Audited content-signing storage" "Immutable primary/recovery slots preserve reservation, terminal-result, and signing-event evidence across failed force acknowledgement and torn writes without rewriting possibly durable bytes."
          "Audited content-signing boundaries" "The result journal, signing audit outbox, and owner-only OS lock are restricted-local implementations. SigningResultJournalKeyProvider is only an implemented outbound port; external or production key custody is absent. Neither local store is WORM or an external immutable archive."
          "Destruction assurance boundary" "The typed restricted-plaintext report claims logical KMS destruction, exact kind-selected custody-object unlink, and custody-directory fsync. For RAW_AES_256 the object is exactly 32 bytes. It explicitly disclaims NIST SP 800-88 clear, purge, destroy, and cryptographic erase; NIST SP 800-57 removal of all physical or electronic traces; FIPS 140-3 validated zeroization; ETSI conformity; forensic irrecoverability; and removal from filesystem journals, remapped or overprovisioned cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory. Guidance directs operators to separate media-sanitization and managed-copy disposition policies without claiming those policies or processes exist."
          "Absent capability" "No deployed inbound server/API or authentication adapter, automatic pending-key repair, external or production signing provider, production journal-key custody, external audit delivery, immutable/WORM archive, media sanitization, encrypted software custody, PKCS #11 or HSM integration, or compliance support."
        }

        keyService = component "GenerateKeyUseCase" "Generates restricted EC P-256 or AES-256 keys, commits PENDING_AUDIT custody, delegates audit-backed activation, and returns a sealed non-secret result." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Result boundary" "Asymmetric generation returns mandatory DER SubjectPublicKeyInfo; secret generation returns only the opaque handle and metadata. Private and secret material never cross the result boundary."
            "AES admission" "Lifecycle 002 generates exact 32-byte AES-256 material and an eight-byte initial fixed field, then releases success only after ordered durable custody, KEY_CREATED, and ENABLED commitments."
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
            "Retained evidence" "The durable tombstone retains non-secret handle, operation, original caller, request and completion times, prior and terminal states, provider identity, and assurance scope. Those fields reconstruct the typed assurance report and exact original result. It retains no private or secret key material, plaintext, ciphertext, envelope, nonce, or authentication tag, and permanently reserves the handle after restart."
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
        keyUseAdmissionCoordinator = component "InProcessKeyUseAdmissionCoordinator" "Durably closes per-handle cryptographic admission at DESTROYING and drains earlier in-process leases before custody removal." "Java 21 application component (implemented in-process only)" {
          tags "Restricted", "Implemented"
          properties {
            "AES boundary" "New ENCRYPT and DECRYPT admission remains closed after durable DESTROYING. Earlier admitted operations may finish and must drain before custody removal. Safe cancellation and cross-process or distributed coordination are not implemented."
          }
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
        encryptionService = component "EncryptContentUseCase" "Encrypts bounded plaintext into MAGRAEAD v1 through ordered admission, durable nonce allocation, terminal audit, and gated release." "Java 21 application component (implemented restricted-local slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Decision lifecycle" "Accepted ADR 0013 design. This property is architecture metadata, not deployment, production-readiness, assurance, or compliance evidence."
            "Implemented slice" "REQ-KMS-ENCRYPTION-001 encrypts 0 through 1,048,576 plaintext bytes with real restricted-local AES-256-GCM. REQ-KMS-ENCRYPTION-005 separately supplies the bounded durable MAGNONCE authority and lifecycle composition."
            "Vocabulary" "AES_256 identifies key material; AES_256_GCM identifies the per-operation scheme and is not persisted as the key algorithm."
            "Admission boundary" "Authorization precedes a shared lifecycle lease, exact schema-3 RAW_AES_256 custody recovery, ENABLED and intrinsic ENCRYPT checks, and one pinned configured-policy decision. The lease remains held through release authorization."
            "Envelope boundary" "Exact domain canonical AAD covers MAGRAEAD v1 header fields, exact canonical KeyHandle bytes, and ciphertext length. JCA returns equal-length ciphertext and a detached 16-byte tag before bounded envelope encoding."
            "Input boundary" "Plaintext length 0 through 1,048,576 is admitted. A 1,048,577-byte input fails before admission, nonce reservation, terminal audit, or provider invocation."
            "KeyHandle boundary" "Uses 1..255 exact strict UTF-8 bytes without normalization, case folding, trimming, aliases, substitution, or replacement."
            "Failure boundary" "Provider failures, wrong result shape, and terminal-audit failure withhold the envelope. Once a nonce successor is acknowledged or recovered, later failure never restores that reservation."
            "Decryption boundary" "REQ-KMS-ENCRYPTION-002 and -004 are owned by the separate implemented DecryptContentUseCase; encryption behavior is unchanged."
            "Nonce failures" "Canonical checksum-valid CLOSED(4294967296) returns ENCRYPTION_NONCE_EXHAUSTED before successor allocation, authority mutation, provider entry, terminal audit, or release. Lower CLOSED counters and invalid evidence return ENCRYPTION_NONCE_ALLOCATION_FAILURE."
            "Exhaustion preservation" "Terminal refusal does not wrap, reset, or reopen authority state or mutate the fixed field, key identity, custody, usages, or lifecycle."
            "Release boundary" "Canonical local KEY_USED_FOR_ENCRYPT frame v4 is forced before MAGRAEAD envelope release. Failed or uncertain audit force returns ENCRYPTION_AUDIT_COMMIT_FAILURE and withholds the envelope while the nonce remains burned. A response-loss retry is fresh admission, nonce, provider, and audit work."
            "Lifecycle boundary" "DISABLED and DESTROYING reject new ENCRYPT before JCA. Terminal nonce exhaustion rejects only ENCRYPT without changing the key lifecycle, reopening MAGNONCE, or resetting its counter."
            "Scope boundary" "No API authentication, production or distributed operation, rollback or hostile-root resistance, WORM or external archive, HSM or FIPS assurance, compliance, exact replay or idempotency, or memory-forensic erasure is claimed."
          }
        }
        decryptionService = component "DecryptContentUseCase" "Authenticates bounded MAGRAEAD v1 input, collapses protected failures, and gates complete plaintext release." "Java 21 application component (implemented restricted-local slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Valid-envelope scope" "Complete strictly valid MAGRAEAD v1 AES_256_GCM envelopes with plaintext lengths 0 through 1,048,576 retain the authenticated all-or-nothing release behavior of REQ-KMS-ENCRYPTION-002."
            "Admission and custody" "Authorization precedes one authoritative lifecycle lease, exact committed custody recovery, ENABLED and intrinsic DECRYPT checks, and one pinned configured-policy ALLOW. The restricted JCA adapter then loads exact descriptor-bound schema-3 RAW_AES_256 material for the requested KeyHandle."
            "Input capture" "A bounded submitted envelope is defensively copied once into the immutable request. Oversized input is represented without cloning or retaining its array and fails after normal admission without provider entry."
            "Bounded parsing" "Every attacker-controlled declared length and checked total is validated before slicing, copying, allocating, integer conversion, integer addition, or provider input. Malformed framing stops before provider entry."
            "Envelope binding" "Strict parsing preserves canonical envelope bytes. The embedded KeyHandle must equal the exact requested KeyHandle, and the provider receives canonical AAD derived from the encoded MAGRAEAD v1 header, handle, and ciphertext length."
            "Failure collapse" "After normal authorization, lifecycle, intrinsic DECRYPT, and configured-policy gates, invalid framing or exact-handle binding, wrong key, nonce, ciphertext, or tag, and provider authentication failures return only code-only DECRYPTION_FAILED with null message and cause, no stack, suppression, diagnostics, or plaintext."
            "Authentication boundary" "The JCA adapter contains every provisional plaintext byte from update and supplies the detached tag to doFinal. No plaintext becomes releasable until doFinal authenticates the complete ciphertext and tag and the assembled plaintext has the exact ciphertext length."
            "Audit and release" "After provider authentication, the restricted local outbox appends and forces canonical KEY_USED_FOR_DECRYPT frame v4. A failed or uncertain force returns DECRYPTION_AUDIT_COMMIT_FAILURE and withholds all plaintext; successful release is authorized only after the force succeeds."
            "Retry boundary" "Retry after audit failure and every repeated valid-envelope submission repeat authorization, lifecycle, intrinsic usage, configured policy, provider authentication, and terminal audit work. There is no exact replay, operation idempotency, envelope consumption, or KMS anti-replay state."
            "Lifecycle boundary" "DISABLED and DESTROYING reject new DECRYPT. After restart, DESTROYED rejects a historical envelope before JCA even when the envelope was independently copied; copying an envelope does not preserve key custody."
            "MAGNONCE boundary" "Eligible same-key decryption remains available after terminal encryption exhaustion and follows normal admission, custody, JCA authentication, audit, and release. It does not read, reserve, consume, rewrite, or otherwise change MAGNONCE authority state."
            "Assurance nonclaims" "No constant-time behavior, production ingress bound, valid-envelope anti-replay, WORM or external archive, hostile-root or rollback resistance, HSM or FIPS assurance, compliance, distributed or multi-host operation, memory-forensic erasure, or production readiness is claimed."
            "Access boundary" "Caller identity remains trusted input; no deployed API authentication, production response adapter, or delivery boundary is claimed."
          }
        }
        aeadAuthorizationPort = component "AES Operation Authorization Port" "Authorizes exact ENCRYPT or DECRYPT admission before metadata access; caller identity is trusted input, not authentication." "Java 21 application contract (implemented)" {
          tags "Contract", "Implemented"
          properties {
            "Implementation boundary" "Distinct authorizeEncrypt and authorizeDecrypt methods are implemented and exercised with an acceptance fixture. No production authorization or authentication adapter is wired."
          }
        }
        aeadPolicyAdmission = component "Policy-Enforced AES Admission" "Orders authorization, intrinsic metadata gates, configured policy, denial evidence, and typed provider-entry handoff." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Requirement evidence" "REQ-KMS-KEY-POLICY-006 is implemented and validated for eight AES_256_GCM ENCRYPT and DECRYPT admission examples."
            "Ordered admission" "PolicyEnforcedAesOperationAdmissionUseCase authorizes the exact operation, recovers exact-handle committed metadata, requires ENABLED, checks the separate intrinsic ENCRYPT or DECRYPT usage, reconciles denial identity, reads one pinned configured snapshot, evaluates the matching policy operation, and enters the matching typed provider boundary only on ALLOW."
            "Intrinsic metadata" "A mismatched recovered KeyHandle fails before denial lookup, snapshot read, or provider entry. Configured ALLOW never adds a missing intrinsic usage, and no generic ENCRYPT_DECRYPT value exists."
            "Configured policy" "A replay miss reads exactly one immutable snapshot. Matching DENY takes precedence over ALLOW; no matching operation rule denies with an empty denying-rule list."
            "Durable denial" "The real restricted-local format-2 adapter commits canonical POLICY_DENIED_OPERATION evidence before KEY_POLICY_DENIED. Exact denial replay preserves original fields and bytes; conflicting identity or unavailable commitment fails closed before provider entry."
            "Provider handoff" "The REQ-KMS-KEY-POLICY-006 ALLOW path calls one operation-specific void handoff with KeyHandle and AES_256_GCM. REQ-KMS-ENCRYPTION-001, -002, and -004 instead compose admitted request callbacks after the same gates while retaining the authoritative lifecycle lease."
            "Replay boundary" "PolicyEvaluationId is only configured-denial commitment and replay identity. No AES operation identity, operation idempotency, successful-result persistence, or success replay is implemented."
            "Explicit nonclaims" "This admission component does not own plaintext, ciphertext, nonce, AAD, tag, envelope encoding, terminal audit, or provider cryptography. Production wiring, authentication, HSM or PKCS #11 support, deployment, assurance, and compliance remain absent."
          }
        }
        aesProviderEntryPort = component "AES Provider Entry Port" "Void operation-specific handoff proving ordered admission; it defines no AES-GCM inputs, outputs, or provider implementation." "Java 21 application contract (implemented test seam)" {
          tags "Contract", "Implemented"
          properties {
            "Typed methods" "enterEncrypt and enterDecrypt accept only exact KeyHandle and KmsEncryptionScheme and return void. PolicyEvaluationId and operation payloads do not cross this boundary."
            "Implementation boundary" "An instrumented acceptance fixture records entry. No JCA Cipher, cryptographic provider adapter, production wiring, startup readiness, encryption, or decryption is implemented by this port."
            "Nonce composition" "The configured REQ-KMS-ENCRYPTION-005 ENCRYPT composition holds the in-process lifecycle lease, recovers exact custody, durably reserves MAGNONCE, and then reaches a nonce-aware void test seam."
          }
        }
        restrictedLocalAesCustodyAdapter = component "Restricted-Local AES and MAGNONCE Adapter" "Implements bounded per-key MAGNONCE initialization, reservation, closure, and recovery over restricted local AES custody." "Java 21 / JNA 5.19.1 outbound adapter" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Requirement state" "REQ-KMS-ENCRYPTION-005 is @implemented-and-validated within the declared restricted-local boundary."
            "Custody boundary" "PlainFileKeyStoreAdapter publishes and recovers exact ASYMMETRIC_PKCS8 and RAW_AES_256 material kinds with fail-closed typed validation."
            "Custody consent" "Raw AES custody requires a separate private-and-secret-material acknowledgement; private-key-only consent is not reused."
            "Authority boundary" "Each key has one exact-handle and fixed-field-bound immutable authority file in one owner-only per-key directory."
            "Dynamic state" "The checksummed recognized filename carries OPEN or CLOSED, nextCounter, and a fresh UUIDv4 transition token; authority bytes never mutate."
            "Native transition" "Linux libc renameat2(RENAME_NOREPLACE) via JNA 5.19.1 renames the exact observed source to an absent same-directory successor."
            "Runtime binding" "A fresh externally governed attestation must match the exact OS, native provider identity, root file and device, Linux mount, and storage-stack identity."
            "Stale retry" "A positive retry bound permits retry only after ENOENT and full revalidation proves the recognized successor under the unchanged directory identity."
            "Durability boundary" "A successful transition is followed by acknowledged containing-directory fsync before provider entry, lifecycle completion, or allocator reuse."
            "Recovery boundary" "Recovery validates one recognized filename and one immutable authority of at most 314 bytes in O(1) work independent of nextCounter; it reads no history."
            "Lifecycle integration" "Initialization establishes OPEN(0) before KEY_CREATED and ENABLED. Disablement and destruction transition OPEN(n) to CLOSED(n), consume no counter, drain admitted work, and never reopen."
            "Exhaustion boundary" "The final reservation transitions OPEN(2^32-1) to CLOSED(2^32). A canonical terminal CLOSED state is classified before UUID allocation or any successor, write, rename, or fsync attempt; it never wraps, resets, or reopens and blocks ENCRYPT only. Lower CLOSED counters and invalid evidence remain allocation failures."
            "Terminal-state nonclaim" "Classification of a directly constructed canonical terminal state does not claim an observed 2^32-operation loop or stored allocation history."
            "Process boundary" "Exactly one active KMS process on one host owns allocation, closure, startup, and recovery. No cross-process allocator mode exists."
            "Filesystem boundary" "The root and per-key directory require qualified host-local POSIX rename and directory-fsync semantics, KMS ownership, mode 0700, containment, and no symlink traversal."
            "Authority file boundary" "The sole authority entry is a no-follow regular KMS-owned mode-0600 file with link count one and stable identity."
            "UUID boundary" "The fresh UUIDv4 is an ABA transition token only; it is not nonce material, identity, authorization, audit, replay, or uniqueness evidence."
            "Legacy boundary" "The earlier growing MAGNONCE append-journal design is an explicitly historical rejected attempt. Its paths and bytes fail closed without migration or repair."
            "Cryptographic boundary" "This custody and MAGNONCE adapter performs no JCA cryptography or envelope encoding. REQ-KMS-ENCRYPTION-001 composes it for nonce allocation; REQ-KMS-ENCRYPTION-002 uses separate custody and JCA decryption paths and leaves MAGNONCE unchanged. No result replay or caller authentication is claimed."
            "Platform nonclaims" "No migration, NFS or shared storage, multi-process or multi-node operation, failover, hostile-root or rollback resistance, production deployment, HSM or FIPS assurance, compliance, or memory-forensic erasure is claimed."
          }
        }
        aeadProviderPort = component "AesGcmEncryptionPort" "Provider-neutral contract for AES_256_GCM over a bounded nonce, exact canonical AAD, and plaintext." "Java 21 outbound port (implemented restricted slice)" {
          tags "Contract", "Implemented"
          properties {
            "Result boundary" "Returns equal-length ciphertext and a detached 16-byte authentication tag without exposing JCA or PKCS #11 vocabulary. Decryption is not part of this implemented port."
            "Failure boundary" "Provider failures cross as one application failure and release no ciphertext, tag, or envelope."
          }
        }
        jcaAeadAdapter = component "RestrictedLocalJcaAesGcmEncryptionAdapter" "Implements restricted-local AES_256_GCM encryption with Java AES/GCM/NoPadding." "Java 21 JCA outbound adapter (implemented restricted slice)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Mapping boundary" "Validates AES_256_GCM, a 12-byte MAGNONCE value, exact domain canonical AAD, descriptor-bound 32-byte RAW_AES_256 custody, equal-length ciphertext, and a detached 16-byte tag. JCA vocabulary and raw key bytes remain inside infrastructure."
            "Failure boundary" "Malformed inputs, custody failures, JCA failures, and wrong combined-result shape collapse to ENCRYPTION_PROVIDER_FAILURE without an operation result."
            "Nonclaim" "No decryption is implemented by this encryption adapter. No production provider integration, HSM, rollback resistance, FIPS assurance, compliance, deployment, or memory-forensic erasure is claimed."
          }
        }
        aeadDecryptionPort = component "AesGcmDecryptionPort" "Accepts admitted AES-GCM inputs and returns complete plaintext only after provider authentication." "Java 21 outbound port (implemented restricted slice)" {
          tags "Contract", "Implemented"
          properties {
            "Input boundary" "Accepts the exact requested KeyHandle, AES_256_GCM, 12-byte nonce, canonical AAD, bounded ciphertext, and detached 16-byte tag. It exposes no provisional output contract."
            "Result boundary" "Returns only complete plaintext with length equal to ciphertext after provider authentication. JCA and PKCS #11 vocabulary do not cross the port."
            "Failure boundary" "Provider or authentication failures expose only code-only DECRYPTION_FAILED without provisional plaintext or provider diagnostics."
          }
        }
        jcaAeadDecryptionAdapter = component "RestrictedLocalJcaAesGcmDecryptionAdapter" "Authenticates restricted-local AES_256_GCM input with Java AES/GCM/NoPadding." "Java 21 JCA outbound adapter (implemented restricted slice)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Custody and mapping" "Requires AES_256_GCM, a 12-byte nonce, exact canonical AAD for the requested handle and ciphertext length, a detached 16-byte tag, and exact descriptor-bound 32-byte RAW_AES_256 custody."
            "Authentication boundary" "Provisional update output remains private. The tag is passed to doFinal, and no plaintext returns until doFinal authenticates the complete input and the assembled result has exact no-padding length."
            "Failure boundary" "Wrong key, nonce, ciphertext, or tag, provider authentication failures, provider runtime failures, and invalid result shape collapse to the same code-only DECRYPTION_FAILED without plaintext or diagnostics."
            "Explicit boundaries" "This is restricted-local JCA behavior only. No constant-time behavior, production provider, HSM or PKCS #11 path, rollback or hostile-root protection, FIPS assurance, compliance, deployment, or memory-forensic erasure is claimed."
          }
        }
        aeadAuditPort = component "EncryptionTerminalAuditPort" "Commits successful encryption-use evidence before an envelope becomes releasable." "Java 21 outbound port (implemented restricted slice)" {
          tags "Contract", "Implemented"
          properties {
            "Implementation boundary" "EncryptContentUseCase and DecryptContentUseCase use distinct provider-neutral terminal audit ports implemented by the restricted-local key-audit adapter."
            "Release gate" "A successful provider result is not releasable until canonical KEY_USED_FOR_ENCRYPT frame v4 has been appended and forced."
            "Failure boundary" "Audit commit failure returns ENCRYPTION_AUDIT_COMMIT_FAILURE, withholds the envelope, and does not roll back the consumed nonce reservation."
            "Secrecy boundary" "The separate typed event contains exact handle, caller, ENCRYPT, AES_256_GCM, SUCCESS, and timestamp without adding destruction fields to KeyAuditEvent. It excludes cryptographic values, provider or exception detail, credentials, transport, AEAD operation or replay identity, and PolicyEvaluationId."
          }
        }
        encryptionResponseReleasePort = component "EncryptionResponseReleasePort" "Authorizes envelope release without receiving the envelope or provider state." "Java 21 application contract" {
          tags "Contract", "Implemented"
          properties {
            "Boundary" "Receives only the exact KeyHandle after provider completion and terminal audit force. No production response or delivery adapter is implemented."
          }
        }
        decryptionAuditPort = component "DecryptionTerminalAuditPort" "Commits successful decryption-use evidence before plaintext release authorization." "Java 21 outbound port (implemented restricted slice)" {
          tags "Contract", "Implemented"
          properties {
            "Release gate" "The implemented path requires canonical KEY_USED_FOR_DECRYPT frame v4 to be appended and forced before complete plaintext release is authorized."
            "Failure boundary" "Audit persistence or acknowledgement failure withholds plaintext and returns operational DECRYPTION_AUDIT_COMMIT_FAILURE, distinct from protected DECRYPTION_FAILED."
            "Retry boundary" "A retry performs fresh admission, provider authentication, and audit work. The port defines no exact replay, operation idempotency, envelope consumption, or anti-replay behavior."
          }
        }
        decryptionResponseReleasePort = component "DecryptionResponseReleasePort" "Authorizes plaintext release without receiving plaintext or provider state." "Java 21 application contract (implemented test seam)" {
          tags "Contract", "Implemented"
          properties {
            "Boundary" "Receives only the exact KeyHandle after provider authentication and terminal audit force. No production response or delivery adapter is implemented."
          }
        }
        keyUseAuthorizationPort = component "AuditedSigningAuthorizationPort" "Injected authorization contract used before lifecycle, intrinsic usage, policy, or provider entry; it does not authenticate callers." "Java 21 application contract (implemented)" {
          tags "Contract", "Implemented"
        }
        policyAllowedSignContent = component "PolicyEnforcedAuditedSignContentUseCase" "Enforces configured policy for new audited SIGN_CONTENT and replays exact ADR 0011 terminal results before reading current policy." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Requirement evidence" "REQ-KMS-KEY-POLICY-001, -002, and -005 are implemented and validated with the restricted custody, signing, policy-denial outbox, and JCA adapters."
            "New-operation order" "AuditedSignContentUseCase completes authorization, ENABLED lifecycle, intrinsic SIGN eligibility, request conflict checks, and exact terminal replay lookup before policy admission. A new operation requires one pinned snapshot and ALLOW before reservation, intent, or provider entry."
            "Decision behavior" "Matching DENY takes precedence over ALLOW; all denying rule IDs are canonical. No matching SIGN_CONTENT rule denies with no rule IDs. Configured policy cannot add intrinsic SIGN usage."
            "Snapshot failures" "Missing or unavailable active policy returns KEY_POLICY_SNAPSHOT_UNAVAILABLE. Invalid snapshot content returns KEY_POLICY_SNAPSHOT_INVALID. Neither creates denial evidence or reaches ADR 0011 admission."
            "Denial durability" "PolicyEvaluationId is reconciled before a snapshot or clock read. KEY_POLICY_DENIED follows durable POLICY_DENIED_OPERATION; exact replay is unchanged, conflict fails closed, and unavailable commitment returns POLICY_DENIAL_AUDIT_COMMIT_FAILURE."
            "Replay boundary" "An exact committed ADR 0011 terminal result returns before ActivePolicySnapshotPort is read. Replay does not reinterpret the historical provider effect under current policy."
            "Compatibility boundary" "The pre-existing public AuditedSignContentUseCase entry point supplies no policy admission callback and remains an explicit policy-neutral compatibility path."
            "Deferred scope" "POLICY003 HSM-backend constraints and POLICY004 approval constraints remain placeholders. Audited SIGN_PREHASHED, administration, persistence, provenance, authentication, external WORM evidence, and compliance are absent."
          }
        }
        policyDomainModel = component "Deterministic Key Policy Model" "Immutable canonical policy values, snapshots, rules, and operation-specific evaluation with DENY precedence and a fail-closed default." "Java 21 domain component (implemented)" {
          tags "Implemented"
          properties {
            "Implemented domain scope" "Canonical PolicyId, PolicyRuleId, PolicyEvaluationId, PolicyVersion, PolicyOperation, PolicyEffect, PolicyRule, PolicySnapshot, PolicyDecision, and deterministic PolicyEvaluator behavior have JavaSpec evidence."
            "Composition" "Snapshots contain 1 through 64 unique rules and sort them by canonical PolicyRuleId. Matching DENY overrides ALLOW; matching ALLOW otherwise permits; no matching rule returns DENY with no rule IDs."
            "Application boundary" "Policy-aware applications map deterministic SIGN_CONTENT, ENCRYPT, and DECRYPT decisions, snapshot failures, durable denial release, replay, and conflict without provider-specific policy types."
          }
        }
        activePolicySnapshotPort = component "ActivePolicySnapshotPort" "Supplies one trusted immutable snapshot pinned for a new policy-aware signing or AES admission." "Java 21 outbound port (implemented contract)" {
          tags "Contract", "Implemented"
          properties {
            "Snapshot binding" "One read supplies one canonical PolicyId and version; an evaluation cannot combine identifiers, rules, or decisions from multiple snapshots."
            "Typed rules" "A valid snapshot contains 1 through 64 bounded typed rules sorted by canonical PolicyRuleId, with no duplicate ID. Free-form expressions, parser structures, source text, and provider-native conditions do not cross the port."
            "Implementation boundary" "The functional application port is implemented and exercised with an acceptance fixture. No production adapter, configuration source, persistence, administration, authentication, provenance, or deployment is implemented."
          }
        }
        trustedPolicyConfigurationAdapter = component "Trusted Policy Configuration Adapter" "Planned adapter for a concrete active-policy source; no source, management plane, or deployment is selected." "Java 21 outbound adapter (planned)" {
          tags "Adapter", "Planned"
          properties {
            "Trust boundary" "The application accepts the validated canonical snapshot as configured input; trusted does not mean administrator authentication or proven provenance."
            "Explicit nonclaims" "No management API, policy persistence, administrator authentication or authorization, approval workflow, distribution, signing, provenance, rollout coordination, dynamic reload, concrete source, or deployment is modeled."
          }
        }
        policyDenialAuditPort = component "PolicyDenialAuditPort" "Durable identity-aware contract for reading and committing one canonical policy-denial event." "Java 21 outbound port (implemented)" {
          tags "Contract", "Implemented"
          properties {
            "Release gate" "Exactly one canonical POLICY_DENIED_OPERATION for PolicyEvaluationId must be durably committed before KEY_POLICY_DENIED is released. Unavailable commit returns POLICY_DENIAL_AUDIT_COMMIT_FAILURE and withholds the denial."
            "Identity ordering" "The application reconciles PolicyEvaluationId before a new snapshot or clock read and before signing admission or AES provider entry."
            "Identity semantics" "Identical canonical replay is a no-op preserving original timestamp and fields. Same identity with different content returns POLICY_EVALUATION_ID_CONFLICT without replacing the event or reaching the provider."
            "Canonical event" "Bounded fields are PolicyEvaluationId, exact opaque KeyHandle, trusted caller input, policy operation, PolicyId, version, stably ordered denying rule IDs, original timestamp, and DENIED."
            "Secrecy" "The event excludes content, digest, plaintext, ciphertext, signature, key material, credentials, approvals, policy text, provider data, exceptions, stacks, and transport or trace correlation."
            "Caller boundary" "Caller identity is trusted inbound application input, not authentication proof. PolicyEvaluationId replaces neither SigningOperationId nor an AES operation identity and does not make an allowed provider entry replayable."
          }
        }
        policyDenialAuditAdapter = component "RestrictedLocalPolicyDenialAuditOutboxAdapter" "Restricted-local format-2 policy-denial outbox with immutable primary and recovery event and marker slots." "Java 21 outbound adapter (implemented restricted slice)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Format" "An 8-byte format-2 header precedes fixed 8576-byte identity extents: 128-byte allocation, 4096-byte primary event, 128-byte primary marker, 4096-byte recovery event, and 128-byte recovery marker."
            "Commit order" "Full-extent capacity is admitted first. Allocation is forced before event; event is forced before a bound selecting marker; only the forced marker commits the event."
            "Replay and conflict" "Exact canonical replay is a mutation-free no-op preserving the original event. Conflicting PolicyEvaluationId reuse returns POLICY_EVALUATION_ID_CONFLICT without replacing bytes."
            "Force and tear recovery" "Complete force-ambiguous frames are re-forced unchanged. Torn primary bytes remain immutable evidence while recovery uses the reserved sibling path and returns no audit acknowledgement."
            "Fail closed" "Complete corruption, invalid marker binding, illegal extent state, unsupported format, capacity exhaustion, unsafe filesystem state, and strict UTF-8 failure stop without rewriting, truncating, deleting, replacing, skipping, or reusing evidence."
            "Filesystem boundary" "The local directory is owner-only 0700; the no-follow regular file is owner-only 0600 with link count one, stable identity checks, and exclusive locking."
            "Local limitation" "Owner-only local files and checksums remain mutable, non-WORM, rollback-vulnerable local evidence. No hostile-rollback resistance, external archive, delivery acknowledgement, retention, legal hold, export, or compliance claim is added."
          }
        }
        auditService = component "Audit Service" "Restricted local components persist key-lifecycle, signing, policy-denial, and AES key-use evidence." "Application/domain boundary" {
          tags "Partial"
        }
        keyRepository = component "Key Metadata Repository" "Planned provider-neutral metadata query boundary for cryptographic orchestration; it does not own key custody." "Java 21 outbound port (planned)" {
          tags "Planned"
          properties {
            "Accepted ADR 0013 extension" "Planned and unimplemented. Exposes AES_256 metadata with separate intrinsic ENCRYPT and DECRYPT usages; AES_256_GCM remains an operation scheme."
            "Boundary" "No separate repository implementation, deployment, custody reference, or secret-material access is claimed."
          }
        }
        keyCustodyPort = component "KeyCustodyPort and RecoverableKeyCustodyPort" "Provider-neutral generation, transition, and recovery contracts return opaque handles, metadata, and typed non-secret asymmetric or secret results." "Java application outbound ports (implemented restricted slice)" {
          tags "Contract", "Implemented"
          properties {
            "Material boundary" "Asymmetric recovery exposes required DER SubjectPublicKeyInfo; AES recovery exposes no secret or public-key bytes. Custody material remains inside the selected adapter."
          }
        }
        keyAuditPort = component "KeyAuditPort and KeyAuditQueryPort" "Implemented provider-neutral application contracts for recording KEY_CREATED and querying exact committed-event existence during read-only reconciliation. REQ-KMS-KEY-AUDIT-001 validates one non-secret event whose type, returned opaque handle, trusted caller input, and occurredAt equal to metadata.createdAt are preserved exactly across fresh reopen. Those matching fields are not a stable generation request/event identity or an idempotent result-replay contract, and the supplied caller is not authenticated by this port." "Java application outbound ports (implemented restricted slice)" {
          tags "Contract", "Implemented"
        }
        durableLocalAuditOutboxAdapter = component "RestrictedLocalKeyAuditOutboxAdapter" "Appends and forces canonical key-lifecycle and AES key-use frames in restricted local storage." "Java 21 outbound adapter (implemented restricted outbox)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Identity-first destruction append" "Under the process and file locks, parse committed records, reject a torn tail, resolve DestructionOperationId, and compare complete event content before capacity checks, append positioning, write, or force."
            "Conflict preservation" "Same destruction identity with different content returns AUDIT_EVENT_IDENTITY_CONFLICT with no write or force; the original event and file bytes remain authoritative across adapter reopen."
            "Idempotent destruction replay" "Same destruction identity with identical content returns before capacity checks, append positioning, write, or force."
            "Creation-event evidence" "Exactly one KEY_CREATED frame preserves the returned opaque handle, trusted caller input certificate-service, and metadata creation instant; neither its schema nor raw outbox contains private, secret, or generated PKCS#8 material, and fresh reopen recovers the exact event and unchanged bytes."
            "Encryption-event evidence" "Canonical typed KEY_USED_FOR_ENCRYPT frame v4 carries exact handle, caller, ENCRYPT, AES_256_GCM, SUCCESS, and timestamp, then forces the selected no-follow descriptor before envelope release."
            "Decryption-event evidence" "Canonical typed KEY_USED_FOR_DECRYPT frame v4 carries exact handle, caller, DECRYPT, AES_256_GCM, SUCCESS, and timestamp, then forces the selected no-follow descriptor before plaintext release authorization. The format-1 header and frame versions 1 through 3 remain unchanged."
            "Descriptor boundary" "The owner-only file and selected descriptor are identity-checked before and after bounded parse, positioning, write, and force. Failed or uncertain force acknowledgement withholds output; encryption never restores a burned nonce, while decryption does not touch MAGNONCE."
            "Security limitation" "Owner-only POSIX permissions and unauthenticated SHA-256 frame checksums do not make the file immutable, tamper-evident against a privileged actor, rollback-protected, or WORM."
            "Operational limitation" "No external delivery, acknowledgement, archive, retention policy, audit review workflow, hostile-root resistance, or compliance evidence is implemented."
          }
        }
        clock = component "Clock" "Injected time source used by GenerateKeyUseCase to set key metadata createdAt. The validated acceptance runtime uses a fixed Clock." "java.time.Clock (implemented dependency)" {
          tags "Contract", "Implemented"
        }
        cryptoOperationPorts = component "Provider-Neutral Cryptographic Operation Contracts" "KMS-owned ports for signing, verification, prehashed signing, and restricted AES-GCM operations." "Java 21 outbound ports" {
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
        plainFileKeyStoreAdapter = component "PlainFileKeyStoreAdapter" "Restricted adapter for EC P-256 and AES-256 generation, typed plaintext custody and recovery, lifecycle journaling, and logical destruction." "Java 21 outbound adapter (implemented, restricted plaintext custody)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Configuration" "Private-key and private-and-secret-material acknowledgements are separate. Missing consent or PROHIBITED plaintext selection fails before custody artifacts; no server assembly or deployed startup endpoint is claimed."
            "Collision and publication" "REQ-003/004: pending and final paths are created without replacement; a final-handle collision never overwrites the existing key and retries with a fresh handle. Complete pending PKCS#8 is forced, published atomically without replacement, the pending entry is removed, and the custody directory is then forced."
            "Interrupted publication" "REQ-005: failure cleanup deletes only the same created pending-file identity; no partial final key is exposed, and an identifiable remaining pending artifact is ignored rather than treated as usable."
            "POSIX boundary" "REQ-006/007/008: the custody directory requires mode 0700 and pending, final, and recovery-index files require mode 0600, all owned by the configured effective KMS process owner; symbolic links and non-directory/non-regular paths are refused without following links; filesystems unable to enforce POSIX owner/mode semantics are refused without a weaker fallback."
            "Typed custody" "Schema 3 publishes and recovers exact RAW_AES_256 .aes256 objects and ASYMMETRIC_PKCS8 .pk8 objects. Schemas 1 and 2 retain their historical implicit asymmetric meaning without migration."
            "Typed validation" "Schema, record type, material kind, algorithm, SPKI shape, fixed-field length, initial counter, object length, tagged digest, frame checksum, and asymmetric private/public correspondence are validated fail closed."
            "Initial AES context" "A live AES record binds exact 32-byte raw material, an exact eight-byte fixed field, and initial counter zero. The separate implemented MAGNONCE adapter consumes this context; custody itself does not allocate nonces."
            "Recovery identity" "Live records preserve opaque handle, typed material context, metadata, and required SPKI. DESTROYING and TOMBSTONE retain material kind without recovering or inferring destroyed AES material as live."
            "Lifecycle journal" "The journal accepts legal PENDING_AUDIT, ENABLED, DISABLED, DESTROYING, and DESTROYED transitions. DESTROYING preserves the operation, original caller, request time, prior state, and material digest needed for safe continuation. The tombstone preserves the non-secret data needed for exact result reconstruction; restart validates absent material for DESTROYED and keeps it outside live projections."
            "Custody format" "Unencrypted PKCS#8 or exact raw AES-256 plaintext; the recovery journal is local custody and lifecycle recovery metadata, not security audit evidence."
            "Implemented ADR 0010 destruction mapping" "The adapter validates the kind-selected final path, stable identity, exact object shape, and committed digest without following links, closes its descriptor, rechecks identity, unlinks, and fsyncs the custody directory before DESTROYED. RAW_AES_256 requires the exact 32-byte .aes256 object. Authorized recovery trusts an absent path only through matching durable DESTROYING identity and forces the directory again."
            "Destruction non-claims" "The typed report explicitly disclaims NIST SP 800-88 clear, purge, destroy, and cryptographic erase; NIST SP 800-57 removal of all physical or electronic traces; FIPS 140-3 validated zeroization; ETSI conformity; forensic irrecoverability; and removal from filesystem journals, remapped or overprovisioned cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory."
            "AES operation access" "REQ-KMS-ENCRYPTION-001 and -002 load exact schema-3 RAW_AES_256 material through a no-follow descriptor whose identity is revalidated around bounded reads. The restricted JCA adapters receive only the exact requested key bytes after complete custody validation."
            "Limitations" "Race-resistant directory-relative deletion, cross-process or distributed drain, migration, production or encrypted custody, backup, restore, escrow, HSM support, authentication, deployment, hostile rollback protection, physical erasure, managed-copy disposition, memory-forensic zeroization, FIPS assurance, and compliance remain unimplemented. MAGNONCE transitions are owned by the separate restricted-local authority adapter."
          }
        }
        encryptedSoftwareKeyStoreAdapter = component "EncryptedSoftwareKeyStoreAdapter" "Planned portable software custody adapter for encrypted software-held key material; it is distinct from the initial plaintext development/bootstrap adapter." "Outbound adapter (planned)" {
          tags "Adapter", "Planned"
        }
        pkcs11Adapter = component "PKCS11Adapter" "KMS-internal adapter from provider-neutral contracts to a generic HSM interface. Nitrokey is an initial target, not a support claim." "Outbound adapter (planned)" {
          tags "Adapter", "Planned"
          properties {
            "Accepted ADR 0013 mapping" "Planned and unimplemented. A future mapping may use CKM_AES_GCM with the bounded MAGRAEAD v1 nonce, AAD, and tag profile."
            "AES nonclaim" "No PKCS #11 adapter, token integration, HSM support, key migration, assurance, module validation, rollback resistance, or compliance is claimed for AES_256_GCM."
          }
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

      plainFileKeyStore = container "Plain File Key Store" "Restricted POSIX store for unencrypted PKCS#8 and raw AES-256 objects with checksummed schema-1, schema-2, and schema-3 recovery records." "Local POSIX filesystem store with implemented latest-state lifecycle journal (restricted; not deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
        properties {
          "Typed custody" "Schema 3 distinguishes ASYMMETRIC_PKCS8 and RAW_AES_256, selects .pk8 or .aes256 only after validation, and binds live material to its tagged digest and metadata."
          "Recovery validation" "Unknown, malformed, mismatched, corrupt, or ambiguous schema-3 records and custody objects fail closed without publication, recovery, listing, read, or cryptographic admission."
          "Legacy boundary" "Schemas 1 and 2 remain implicit asymmetric PKCS#8 and are neither rewritten nor migrated to schema 3."
          "Destruction boundary" "Restricted logical destruction selects the custody object by validated material kind. RAW_AES_256 completion unlinks the exact 32-byte .aes256 object and fsyncs its containing directory before a secret-free DESTROYED tombstone permanently reserves the handle."
          "AES scope boundary" "Initial fixed-field and counter-zero persistence, bounded MAGNONCE behavior, descriptor-bound RAW_AES_256 loading, canonical encryption, authenticated decryption, and terminal lifecycle boundaries are restricted-local. Production, backup, restore, escrow, hostile rollback, distributed operation, physical erasure, memory-forensic zeroization, HSM or FIPS assurance, and compliance remain absent."
        }
      }

      magnonceAuthorityStore = container "MAGNONCE Authority Store" "One immutable authority file per AES key; its checksummed filename carries OPEN or CLOSED nonce high-water state." "Qualified owner-only Linux/local POSIX filesystem (implemented; not deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
        properties {
          "Requirement state" "REQ-KMS-ENCRYPTION-005 is @implemented-and-validated within the declared one-process, one-host restricted-local boundary."
          "Authority layout" "Each direct per-key directory contains exactly one immutable authority file bound to the exact KeyHandle and eight-byte fixed field."
          "State layout" "OPEN or CLOSED, nextCounter, a fresh canonical UUIDv4 transition token, and the state checksum exist only in the recognized filename."
          "Bounded recovery" "Startup and recovery inspect one filename and one authority of 60..314 bytes, yielding O(1) work independent of the counter value."
          "Filesystem contract" "One active KMS process on one host uses one qualified KMS-owned local POSIX root; root and per-key directories are mode 0700 and authority files mode 0600."
          "Runtime binding" "Fresh external governance must attest the exact OS, native provider, root file and device, Linux mount, storage stack, and rename and directory-fsync semantics."
          "Durability contract" "Initialization fsyncs the root and per-key directory. Every libc renameat2(RENAME_NOREPLACE) exact-source same-directory transition is followed by containing-directory fsync."
          "Nonclaims" "Checksums are not MACs. No authentication, result replay, NFS or shared storage, multi-process or multi-host operation, failover, hostile-root or rollback resistance, production deployment, HSM or FIPS assurance, or compliance is claimed."
        }
      }

      encryptedSoftwareKeyStore = container "Encrypted Software Key Store" "Planned portable software-backed production target for encrypted-at-rest key material. Its planned status is not a production approval or compliance claim; access is exclusively through EncryptedSoftwareKeyStoreAdapter inside KMS." "Encrypted data store (planned)" {
        tags "ContainerDb", "DataStore", "Planned"
      }

      durableLocalAuditOutbox = container "Durable Local Audit Outbox" "Restricted local files hold key-lifecycle, signing, policy-denial, and AES key-use evidence." "Owner-only checksummed local files" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
        properties {
          "Key lifecycle evidence" "Bounded KEY_CREATED evidence and identity-first KEY_DESTROYED behavior are implemented in the restricted local key-audit adapter."
          "Signing evidence" "The signing-specific outbox allocates immutable primary/recovery slots for KEY_SIGNING_INTENT and one terminal success, failure, or uncertainty event. Exact replay payloads remain outside audit."
          "Policy-denial evidence" "Format-2 immutable 8576-byte PolicyEvaluationId extents implement canonical denial commitment, exact no-op replay, conflict refusal, and fail-closed force, tear, corruption, capacity, filesystem, and strict UTF-8 behavior."
          "ADR 0013 extension" "Canonical KEY_USED_FOR_ENCRYPT and KEY_USED_FOR_DECRYPT use frame v4 while preserving the format-1 header and frame versions 1 through 3. The selected descriptor is identity-checked before and after append and force."
          "AES scope boundary" "Restricted encryption and authenticated decryption force their own frame-v4 evidence before output release. Failed or uncertain force acknowledgement withholds output; encryption keeps its nonce burned. Retries perform fresh work without result replay, idempotency, envelope consumption, or anti-replay semantics."
          "Not an archive" "Local permissions and checksums do not establish immutable external evidence, WORM storage, privileged-tamper resistance, hostile-rollback protection, external delivery, retention, or compliance."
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
    consumer -> aeadPolicyAdmission "requests ordered AES admission in process; no AES operation result is returned"
    aeadPolicyAdmission -> consumer "returns ALLOW handoff completion or a typed admission failure"
    consumer -> encryptionService "requests bounded encryption in process; no delivery API is implemented" "Provider-neutral application contract"
    consumer -> decryptionService "requests bounded MAGRAEAD input in process; no delivery API exists" "Provider-neutral application contract"
    complianceOfficer -> auditService "reviews key-operation evidence through a future delivery adapter"

    signingService -> policyAllowedSignContent "invokes policy-enforced audited SIGN_CONTENT"
    policyAllowedSignContent -> signingOperationCoordinator "delegates through ADR 0011 with new-operation admission"
    signingOperationCoordinator -> keyUseAuthorizationPort "authorizes before lifecycle, intrinsic usage, policy, and provider entry"
    signingOperationCoordinator -> keyLifecycleModel "checks lifecycle eligibility and intrinsic SIGN usage in order"
    signingOperationCoordinator -> plainFileKeyStoreAdapter "recovers committed metadata through RecoverableKeyCustodyPort"
    signingOperationCoordinator -> policyAllowedSignContent "invokes admission after replay miss or returns terminal replay"
    policyAllowedSignContent -> signingService "returns the audited result or stable policy failure"
    policyAllowedSignContent -> activePolicySnapshotPort "reads one pinned snapshot only for a new operation"
    policyAllowedSignContent -> policyDomainModel "evaluates the pinned snapshot for SIGN_CONTENT"
    policyAllowedSignContent -> policyDenialAuditPort "reconciles and commits denial evidence by PolicyEvaluationId"
    policyAllowedSignContent -> policyDenialAuditAdapter "uses the configured adapter through PolicyDenialAuditPort"
    trustedPolicyConfigurationAdapter -> activePolicySnapshotPort "supplies canonical snapshots through the outbound port"
    policyDenialAuditAdapter -> policyDenialAuditPort "implements durable read, commit, replay, and conflict behavior"
    policyDenialAuditAdapter -> durableLocalAuditOutbox "persists fixed policy-denial identity extents" "Restricted local filesystem access"
    policyDenialAuditAdapter -> policyAllowedSignContent "reports committed, replayed, conflicting, or unavailable evidence"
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
    signingService -> keyLifecycleModel "checks lifecycle usability before SIGN usage and returns typed denial before the corresponding signing-provider invocation"
    signingService -> keyCustodyPort "recovers latest committed key metadata through RecoverableKeyCustodyPort"
    signingService -> plainFileKeyStoreAdapter "uses the selected restricted metadata recovery implementation through RecoverableKeyCustodyPort"
    aeadPolicyAdmission -> aeadAuthorizationPort "authorizes the exact ENCRYPT or DECRYPT request first"
    aeadPolicyAdmission -> keyCustodyPort "recovers exact-handle committed metadata through the custody port"
    aeadPolicyAdmission -> keyLifecycleModel "requires ENABLED then the exact intrinsic ENCRYPT or DECRYPT usage"
    aeadPolicyAdmission -> policyDenialAuditPort "reconciles and commits denial evidence by PolicyEvaluationId"
    aeadPolicyAdmission -> policyDenialAuditAdapter "uses real restricted-local denial evidence through the audit port"
    policyDenialAuditAdapter -> aeadPolicyAdmission "reports replay, conflict, durable commit, or audit failure"
    aeadPolicyAdmission -> activePolicySnapshotPort "reads and pins one snapshot only after a denial-replay miss"
    aeadPolicyAdmission -> policyDomainModel "evaluates configured ENCRYPT or DECRYPT policy"
    aeadPolicyAdmission -> aesProviderEntryPort "calls the typed void handoff only after ALLOW"
    encryptionService -> aeadPolicyAdmission "executes ordered ENCRYPT admission while retaining the shared lifecycle lease" "Provider-neutral application contract"
    decryptionService -> aeadPolicyAdmission "executes ordered DECRYPT admission while retaining the lifecycle lease" "Provider-neutral application contract"
    encryptionService -> restrictedLocalAesCustodyAdapter "reserves one durable bound MAGNONCE value" "MAGNONCE v1 application boundary"
    restrictedLocalAesCustodyAdapter -> plainFileKeyStore "validates RAW_AES_256 custody context" "Restricted local custody access"
    restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "initializes, transitions, and recovers per-key authorities" "Qualified owner-only local POSIX access"
    keyService -> restrictedLocalAesCustodyAdapter "initializes OPEN(0) before KEY_CREATED and ENABLED" "MAGNONCE v1 lifecycle coordination"
    restrictedLocalAesCustodyAdapter -> keyAdmissionCompletion "reports authority initialization durability before activation" "MAGNONCE v1 lifecycle coordination"
    disableKey -> restrictedLocalAesCustodyAdapter "closes OPEN authority before AES disablement completes" "MAGNONCE v1 lifecycle coordination"
    keyDestruction -> restrictedLocalAesCustodyAdapter "closes and fsyncs OPEN authority before AES custody destruction" "MAGNONCE v1 lifecycle coordination"
    keyDestructionRecovery -> restrictedLocalAesCustodyAdapter "recovers durable CLOSED authority before AES destruction resumes" "MAGNONCE v1 lifecycle coordination"
    encryptionService -> aeadProviderPort "depends on the provider-neutral encryption contract" "Provider-neutral AES-GCM contract"
    encryptionService -> jcaAeadAdapter "supplies nonce, exact canonical AAD, and bounded plaintext" "Java 21 AES-GCM mapping"
    jcaAeadAdapter -> aeadProviderPort "implements the port with Java AES/GCM/NoPadding" "Java 21 JCA"
    jcaAeadAdapter -> plainFileKeyStoreAdapter "loads exact descriptor-bound RAW_AES_256 custody" "Restricted local custody access"
    encryptionService -> aeadAuditPort "requires durable encryption-use audit before envelope release" "Provider-neutral audit contract"
    encryptionService -> durableLocalAuditOutboxAdapter "commits KEY_USED_FOR_ENCRYPT through the audit port" "Restricted local audit mapping"
    durableLocalAuditOutboxAdapter -> aeadAuditPort "implements canonical frame-v4 encryption-use commitment" "Provider-neutral audit contract"
    encryptionService -> encryptionResponseReleasePort "authorizes envelope release after terminal audit force" "Provider-neutral release contract"
    decryptionService -> aeadDecryptionPort "depends on authenticated decryption with uniform protected failure" "Provider-neutral AES-GCM contract"
    decryptionService -> jcaAeadDecryptionAdapter "supplies matched handle, nonce, canonical AAD, ciphertext, and tag" "Java 21 AES-GCM mapping"
    jcaAeadDecryptionAdapter -> aeadDecryptionPort "implements authenticated decryption and code-only failure collapse" "Java 21 JCA"
    jcaAeadDecryptionAdapter -> plainFileKeyStoreAdapter "loads descriptor-bound RAW_AES_256 custody" "Restricted local custody access"
    decryptionService -> decryptionAuditPort "requires forced decrypt evidence before release authorization" "Provider-neutral audit contract"
    decryptionService -> durableLocalAuditOutboxAdapter "commits canonical KEY_USED_FOR_DECRYPT frame v4" "Restricted local audit mapping"
    durableLocalAuditOutboxAdapter -> decryptionAuditPort "implements canonical frame-v4 decrypt commitment" "Provider-neutral audit contract"
    decryptionService -> decryptionResponseReleasePort "authorizes complete plaintext release after audit" "Provider-neutral release contract"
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
    durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "appends and forces key-lifecycle or frame-v4 AES key-use evidence" "Restricted local filesystem access"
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
    encryptionService -> keyUseAdmissionCoordinator "coordinates per-handle admission before provider capability access" "Per-handle lifecycle coordination"
    decryptionService -> keyUseAdmissionCoordinator "holds the per-handle lease through authenticated release" "Per-handle lifecycle coordination"
    plainFileKeyStoreAdapter -> keyDestructionStatePort "implements restricted lifecycle-journal persistence and lookup for established DESTROYING operations and permanent replayable DESTROYED tombstones"
    plainFileKeyStoreAdapter -> keyDestructionPort "implements present-path unlink or established absent-path recognition followed by custody-directory fsync"
    plainFileKeyStoreAdapter -> destructionAssurance "constructs the bounded restricted-plaintext assurance report carried by its destruction receipt"
    durableLocalAuditOutboxAdapter -> keyDestructionAuditPort "implements exact evidence checks, identity-first conditional append, equivalent-content replay no-op, and typed conflicting-content rejection"
    encryptedSoftwareKeyStoreAdapter -> keyDestructionPort "plans idempotent destruction within its declared encrypted-software custody scope"
    pkcs11Adapter -> keyDestructionPort "plans idempotent destruction within its declared HSM custody scope"
    tpmAdapter -> keyDestructionPort "plans idempotent destruction within its declared TPM custody scope"
    signingService -> cryptoOperationPorts "depends on implemented provider-neutral content-signing, verification, and prehashed-signing contracts"
    signingService -> jcaContentSignatureAdapters "uses the configured JCA implementations through provider-neutral ports"
    jcaContentSignatureAdapters -> cryptoOperationPorts "implements ContentSigningProviderPort, ContentVerificationProviderPort, and PrehashedSigningProviderPort"
    jcaContentSignatureAdapters -> plainFileKeyStoreAdapter "loads the restricted EC private key for content or prehashed signing, or recovers SubjectPublicKeyInfo for verification"
    pkcs11Adapter -> aeadProviderPort "reserves a future bounded CKM_AES_GCM mapping" "Generic PKCS #11 interface"
    cryptoOperationPorts -> encryptedSoftwareKeyStoreAdapter "selects planned encrypted software custody"
    cryptoOperationPorts -> pkcs11Adapter "selects HSM custody when policy requires it"
    cryptoOperationPorts -> tpmAdapter "selects TPM custody when policy requires it"
    plainFileKeyStoreAdapter -> plainFileKeyStore "stores typed unencrypted PKCS#8 or raw AES-256 material under opaque handles" "Restricted local filesystem access"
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
        deploymentNode "Qualified MAGNONCE local storage" "Host-local authority root for one active KMS process; qualification covers exact-source rename and containing-directory fsync." "Owner-only local POSIX filesystem" {
          tags "Restricted", "Planned"
          containerInstance magnonceAuthorityStore
        }
        deploymentNode "Restricted local audit-outbox storage" "Planned placement for implemented key, signing, policy-denial, and AES key-use audit files. It is local-only, non-WORM, and not an external immutable archive." "Owner-only local filesystem (planned deployment)" {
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
          deploymentNode "Qualified MAGNONCE local storage" "Host-local authority root for this KMS process; shared, remote, and unqualified filesystems are rejected." "Owner-only local POSIX filesystem" {
            tags "Restricted", "Planned"
            containerInstance magnonceAuthorityStore
          }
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
      include magnonceAuthorityStore
      include encryptedSoftwareKeyStore
      include durableLocalAuditOutbox
      include encryptedSigningResultJournal
      include hsm
      include tpm
      autoLayout lr
    }

    component kms "KmsComponents" "C3 KMS components for lifecycle, signing, policy, custody, MAGNONCE, and restricted AES operations." {
      include *
      autoLayout lr
    }

    dynamic kms "KmsAesPolicyAdmissionAllowRuntime" "Implemented REQ-KMS-KEY-POLICY-006 ALLOW path. It stops at an instrumented void provider-entry boundary and implements no AES-GCM operation or result." {
      consumer -> aeadPolicyAdmission "1. Requests ENCRYPT or DECRYPT admission"
      aeadPolicyAdmission -> aeadAuthorizationPort "2. Authorizes the exact operation"
      aeadPolicyAdmission -> keyCustodyPort "3. Recovers exact-handle metadata"
      aeadPolicyAdmission -> keyLifecycleModel "4. Requires ENABLED then exact intrinsic usage"
      aeadPolicyAdmission -> policyDenialAuditAdapter "5. Checks denial identity before policy"
      aeadPolicyAdmission -> activePolicySnapshotPort "6. Reads and pins one configured snapshot"
      aeadPolicyAdmission -> policyDomainModel "7. Evaluates the matching policy operation"
      aeadPolicyAdmission -> aesProviderEntryPort "8. Enters the matching typed void boundary"
      aeadPolicyAdmission -> consumer "9. Completes admission without an AES result"
      autoLayout lr
    }

    dynamic kms "KmsAesPolicyAdmissionDenialRuntime" "Implemented REQ-KMS-KEY-POLICY-006 configured-denial path. Restricted-local event and marker forces gate KEY_POLICY_DENIED; no provider entry occurs." {
      consumer -> aeadPolicyAdmission "1. Requests ENCRYPT or DECRYPT admission"
      aeadPolicyAdmission -> aeadAuthorizationPort "2. Authorizes the exact operation"
      aeadPolicyAdmission -> keyCustodyPort "3. Recovers exact-handle metadata"
      aeadPolicyAdmission -> keyLifecycleModel "4. Requires ENABLED then exact intrinsic usage"
      aeadPolicyAdmission -> policyDenialAuditAdapter "5. Finds no committed denial for the identity"
      aeadPolicyAdmission -> activePolicySnapshotPort "6. Reads and pins one configured snapshot"
      aeadPolicyAdmission -> policyDomainModel "7. Applies DENY precedence or no-match denial"
      aeadPolicyAdmission -> policyDenialAuditAdapter "8. Requests canonical denial commitment"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "9. Forces the canonical event frame"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "10. Forces the bound selecting marker"
      policyDenialAuditAdapter -> aeadPolicyAdmission "11. Confirms durable denial evidence"
      aeadPolicyAdmission -> consumer "12. Releases KEY_POLICY_DENIED; no provider entry"
      autoLayout lr
    }

    dynamic kms "KmsCanonicalEncryptionRuntime" "Implemented REQ-KMS-ENCRYPTION-001 restricted-local path. Oversize input stops before effects; provider or audit failure withholds output, and reserved nonces remain burned." {
      consumer -> encryptionService "1. Supplies 0..1,048,576 plaintext bytes"
      encryptionService -> aeadPolicyAdmission "2. Starts ordered admission and the shared lifecycle lease"
      aeadPolicyAdmission -> aeadAuthorizationPort "3. Authorizes exact ENCRYPT use"
      aeadPolicyAdmission -> keyCustodyPort "4. Recovers exact schema-3 RAW_AES_256 custody"
      aeadPolicyAdmission -> keyLifecycleModel "5. Requires ENABLED and intrinsic ENCRYPT"
      aeadPolicyAdmission -> activePolicySnapshotPort "6. Pins one configured-policy snapshot"
      aeadPolicyAdmission -> policyDomainModel "7. Requires configured ENCRYPT ALLOW"
      encryptionService -> restrictedLocalAesCustodyAdapter "8. Reserves and burns one durable MAGNONCE value"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "9. Renames the authority and fsyncs its directory"
      encryptionService -> jcaAeadAdapter "10. Supplies plaintext, nonce, and exact canonical AAD"
      jcaAeadAdapter -> plainFileKeyStoreAdapter "11. Loads descriptor-bound RAW_AES_256 material"
      jcaAeadAdapter -> encryptionService "12. Returns ciphertext and a detached tag"
      encryptionService -> durableLocalAuditOutboxAdapter "13. Commits canonical KEY_USED_FOR_ENCRYPT frame v4"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "14. Appends and forces the selected descriptor"
      encryptionService -> encryptionResponseReleasePort "15. Authorizes envelope release after audit force"
      encryptionService -> consumer "16. Releases the MAGRAEAD v1 envelope after audit"
      autoLayout lr
    }

    dynamic kms "KmsMagnonceReservationRuntime" "REQ-KMS-ENCRYPTION-005 control flow through an exact-source rename, directory fsync, and void provider seam. It is distinct from canonical encryption evidence." {
      encryptionService -> aeadPolicyAdmission "1. Requires ordered ENCRYPT admission"
      encryptionService -> restrictedLocalAesCustodyAdapter "2. Requests one bound MAGNONCE reservation"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "3. Renames the exact OPEN source to an absent successor"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "4. Fsyncs the directory before provider entry"
      aeadPolicyAdmission -> aesProviderEntryPort "5. Enters the nonce-aware void provider seam"
      autoLayout lr
    }

    dynamic kms "KmsMagnonceTerminalExhaustionRuntime" "Terminal CLOSED(2^32) stops ENCRYPT before UUID, successor, write, rename, fsync, provider, audit, or release. Later eligible same-key historical DECRYPT follows admission, custody, JCA, audit, and release without MAGNONCE access." {
      consumer -> encryptionService "1. Requests ENCRYPT for an otherwise eligible key"
      encryptionService -> aeadPolicyAdmission "2. Completes ordered ENCRYPT admission"
      encryptionService -> restrictedLocalAesCustodyAdapter "3. Requests one MAGNONCE reservation"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "4. Reads canonical checksum-valid CLOSED(2^32)"
      encryptionService -> consumer "5. Returns ENCRYPTION_NONCE_EXHAUSTED without effects"
      consumer -> decryptionService "6. Submits a historical same-key MAGRAEAD envelope"
      decryptionService -> aeadPolicyAdmission "7. Completes ordered DECRYPT admission"
      aeadPolicyAdmission -> keyCustodyPort "8. Recovers the exact ENABLED dual-usage key"
      decryptionService -> jcaAeadDecryptionAdapter "9. Supplies exact-bound authenticated input"
      jcaAeadDecryptionAdapter -> plainFileKeyStoreAdapter "10. Loads descriptor-bound RAW_AES_256 material"
      jcaAeadDecryptionAdapter -> decryptionService "11. Returns fully authenticated plaintext"
      decryptionService -> durableLocalAuditOutboxAdapter "12. Commits KEY_USED_FOR_DECRYPT"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "13. Appends and forces canonical audit evidence"
      decryptionService -> decryptionResponseReleasePort "14. Authorizes complete plaintext release"
      decryptionService -> consumer "15. Releases plaintext without MAGNONCE access"
      autoLayout lr
    }

    dynamic kms "KmsAeadDecryptionRuntime" "REQ-KMS-ENCRYPTION-002/004 restricted-local boundary. This view shows authenticated and audited release; malformed input stops before provider and protected failures return only DECRYPTION_FAILED. MAGNONCE is unchanged." {
      consumer -> decryptionService "1. Supplies bounded attacker-controlled MAGRAEAD input and requested handle"
      decryptionService -> aeadPolicyAdmission "2. Starts ordered admission and holds one lifecycle/admission lease"
      aeadPolicyAdmission -> aeadAuthorizationPort "3. Authorizes exact DECRYPT use"
      aeadPolicyAdmission -> keyCustodyPort "4. Recovers exact committed key metadata"
      aeadPolicyAdmission -> keyLifecycleModel "5. Requires ENABLED and intrinsic DECRYPT"
      aeadPolicyAdmission -> activePolicySnapshotPort "6. Pins one configured-policy snapshot"
      aeadPolicyAdmission -> policyDomainModel "7. Requires configured DECRYPT ALLOW"
      decryptionService -> jcaAeadDecryptionAdapter "8. Parses strict framing and supplies exact-bound provider input"
      jcaAeadDecryptionAdapter -> plainFileKeyStoreAdapter "9. Loads descriptor-bound RAW_AES_256 material"
      jcaAeadDecryptionAdapter -> decryptionService "10. Returns plaintext only after doFinal authenticates all ciphertext and tag"
      decryptionService -> durableLocalAuditOutboxAdapter "11. Commits canonical KEY_USED_FOR_DECRYPT frame v4"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "12. Appends and forces the selected descriptor"
      decryptionService -> decryptionResponseReleasePort "13. Authorizes complete plaintext release after audit"
      decryptionService -> consumer "14. Releases exact complete plaintext while holding the lease"
      autoLayout lr
    }

    dynamic kms "KmsAesLifecycleDenialRuntime" "DISABLED blocks both AES operations before JCA. After restart, DESTROYED rejects even an independently copied historical envelope before JCA because the secret-free tombstone reserves the handle and no live custody exists." {
      consumer -> encryptionService "1. Requests ENCRYPT for a DISABLED key"
      encryptionService -> aeadPolicyAdmission "2. Starts ordered ENCRYPT admission"
      aeadPolicyAdmission -> keyLifecycleModel "3. Rejects DISABLED before encryption-provider entry"
      consumer -> decryptionService "4. Submits a historical envelope for the DISABLED key"
      decryptionService -> aeadPolicyAdmission "5. Starts ordered DECRYPT admission"
      aeadPolicyAdmission -> keyLifecycleModel "6. Rejects DISABLED before decryption-provider entry"
      consumer -> decryptionService "7. Copies and submits a destroyed historical envelope after restart"
      decryptionService -> aeadPolicyAdmission "8. Starts ordered DECRYPT admission"
      aeadPolicyAdmission -> keyCustodyPort "9. Resolves the secret-free DESTROYED tombstone"
      aeadPolicyAdmission -> consumer "10. Rejects the copied envelope before JCA entry"
      autoLayout lr
    }

    dynamic kms "KmsEncryptTerminalAuditFailureRuntime" "Restricted-local ENCRYPT audit failure boundary. A failed or uncertain force acknowledgement returns ENCRYPTION_AUDIT_COMMIT_FAILURE, withholds the envelope, and leaves the durable nonce reservation burned." {
      consumer -> encryptionService "1. Requests an eligible ENCRYPT operation"
      encryptionService -> aeadPolicyAdmission "2. Completes fresh ordered admission"
      encryptionService -> restrictedLocalAesCustodyAdapter "3. Reserves and burns a durable MAGNONCE value"
      encryptionService -> jcaAeadAdapter "4. Obtains ciphertext and a detached tag"
      encryptionService -> durableLocalAuditOutboxAdapter "5. Requests KEY_USED_FOR_ENCRYPT frame-v4 commitment"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "6. Writes the frame but force acknowledgement fails or is uncertain"
      durableLocalAuditOutboxAdapter -> encryptionService "7. Reports terminal audit commit failure"
      encryptionService -> consumer "8. Returns ENCRYPTION_AUDIT_COMMIT_FAILURE without an envelope"
      autoLayout lr
    }

    dynamic kms "KmsDecryptTerminalAuditFailureRuntime" "Restricted-local DECRYPT audit failure boundary. Authentication may finish, but a failed or uncertain force acknowledgement returns DECRYPTION_AUDIT_COMMIT_FAILURE and withholds every plaintext byte." {
      consumer -> decryptionService "1. Submits an eligible valid MAGRAEAD envelope"
      decryptionService -> aeadPolicyAdmission "2. Completes fresh ordered admission"
      decryptionService -> jcaAeadDecryptionAdapter "3. Authenticates the complete ciphertext and tag"
      jcaAeadDecryptionAdapter -> decryptionService "4. Returns provisional complete plaintext"
      decryptionService -> durableLocalAuditOutboxAdapter "5. Requests KEY_USED_FOR_DECRYPT frame-v4 commitment"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "6. Writes the frame but force acknowledgement fails or is uncertain"
      durableLocalAuditOutboxAdapter -> decryptionService "7. Reports terminal audit commit failure"
      decryptionService -> consumer "8. Returns DECRYPTION_AUDIT_COMMIT_FAILURE without plaintext"
      autoLayout lr
    }

    dynamic kms "KmsAesFreshRetryRuntime" "Response-loss ENCRYPT retries and repeated valid-envelope DECRYPT requests perform fresh admission, provider, and audit work. There is no exact replay, idempotency, envelope consumption, or KMS anti-replay state." {
      consumer -> encryptionService "1. Retries ENCRYPT after response loss"
      encryptionService -> aeadPolicyAdmission "2. Repeats ordered ENCRYPT admission"
      encryptionService -> restrictedLocalAesCustodyAdapter "3. Reserves and burns a new durable MAGNONCE value"
      encryptionService -> jcaAeadAdapter "4. Performs a new AES-GCM encryption"
      encryptionService -> durableLocalAuditOutboxAdapter "5. Commits a new KEY_USED_FOR_ENCRYPT frame v4"
      encryptionService -> encryptionResponseReleasePort "6. Authorizes envelope release after the new audit"
      encryptionService -> consumer "7. May release a different valid envelope"
      consumer -> decryptionService "8. Repeats the same valid envelope"
      decryptionService -> aeadPolicyAdmission "9. Repeats ordered DECRYPT admission"
      decryptionService -> jcaAeadDecryptionAdapter "10. Repeats complete provider authentication"
      decryptionService -> durableLocalAuditOutboxAdapter "11. Commits a new KEY_USED_FOR_DECRYPT frame v4"
      decryptionService -> decryptionResponseReleasePort "12. Authorizes plaintext release after the new audit"
      decryptionService -> consumer "13. May release the same authenticated plaintext"
      autoLayout lr
    }

    dynamic kms "KmsMagnonceInitializationRuntime" "REQ-KMS-ENCRYPTION-005 initialization establishes one bound OPEN authority before KEY_CREATED, ENABLED, or generation response release." {
      keyService -> restrictedLocalAesCustodyAdapter "1. Requests OPEN(0) initialization for durable schema-3 custody"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "2. Creates the owner-only per-key directory without symlink traversal"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "3. Writes and forces immutable authority bytes at a fresh-token OPEN(0) name"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "4. Fsyncs the MAGNONCE root and containing per-key directory"
      restrictedLocalAesCustodyAdapter -> keyAdmissionCompletion "5. Reports allocator initialization durable before KEY_CREATED and ENABLED"
      autoLayout lr
    }

    dynamic kms "KmsMagnonceLifecycleClosureRuntime" "AES disablement and destruction close new admission, durably rename OPEN to CLOSED without consuming a counter, and drain earlier ENCRYPT and DECRYPT work before lifecycle completion." {
      keyDestruction -> keyUseAdmissionCoordinator "1. Closes new per-key operation admission"
      keyDestruction -> restrictedLocalAesCustodyAdapter "2. Requests lifecycle closure from the exact observed OPEN source"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "3. Renames OPEN(n) to fresh-token CLOSED(n) without replacement"
      restrictedLocalAesCustodyAdapter -> magnonceAuthorityStore "4. Fsyncs the containing directory before closure completion"
      keyDestruction -> keyUseAdmissionCoordinator "5. Drains operations admitted before closure"
      autoLayout lr
    }

    dynamic kms "KmsRestrictedKeyGenerationRuntime" "Restricted EC P-256 and AES-256 generation starts in process. Typed plaintext custody reaches PENDING_AUDIT; audit-backed activation is shown separately. No API or authentication adapter is claimed." {
      keyService -> clock "1. Reads the creation instant for GENERATED metadata"
      keyService -> keyLifecycleModel "2. Creates the immutable metadata snapshot in PENDING_AUDIT"
      keyService -> plainFileKeyStoreAdapter "3. Requests EC P-256 or AES-256 generation through KeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "4. Publishes .pk8 or .aes256 without replacement and forces the directory"
      plainFileKeyStoreAdapter -> plainFileKeyStore "5. Appends and forces the typed PENDING_AUDIT recovery record"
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

    dynamic kms "KmsConfiguredPolicyDenialRuntime" "Implemented audited SIGN_CONTENT denial. Authorization, lifecycle, and SIGN usage precede PolicyEvaluationId reconciliation and one pinned snapshot. Durable local evidence gates KEY_POLICY_DENIED." {
      signingService -> policyAllowedSignContent "1. Supplies distinct policy-evaluation and signing identities"
      policyAllowedSignContent -> signingOperationCoordinator "2. Delegates through the ADR 0011 admission callback"
      signingOperationCoordinator -> keyUseAuthorizationPort "3. Authorizes before every later admission gate"
      signingOperationCoordinator -> keyLifecycleModel "4. Requires ENABLED lifecycle eligibility"
      signingOperationCoordinator -> keyLifecycleModel "5. Requires intrinsic SIGN usage"
      signingOperationCoordinator -> policyAllowedSignContent "6. Invokes policy only after conflict checks and replay miss"
      policyAllowedSignContent -> policyDenialAuditAdapter "7. Reconciles PolicyEvaluationId before snapshot or clock reads"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "8. Finds no committed event for this identity"
      policyDenialAuditAdapter -> policyAllowedSignContent "9. Reports that a new evaluation may proceed"
      policyAllowedSignContent -> activePolicySnapshotPort "10. Reads and pins one immutable snapshot"
      policyAllowedSignContent -> policyDomainModel "11. Applies DENY precedence or fail-closed no-match"
      policyAllowedSignContent -> policyDenialAuditAdapter "12. Requests one canonical denial commitment"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "13. Forces allocation, event, and selecting marker in order"
      policyDenialAuditAdapter -> policyAllowedSignContent "14. Reports committed or unavailable evidence"
      policyAllowedSignContent -> signingService "15. Releases denial only after commitment; provider stays unused"
      autoLayout lr
    }

    dynamic kms "KmsPolicyDenialReplayConflictRuntime" "After earlier admission gates allow, PolicyEvaluationId is reconciled first. Exact denial replay returns unchanged evidence; conflicting reuse fails closed without snapshot, clock, store mutation, or provider access." {
      policyAllowedSignContent -> policyDenialAuditAdapter "1. Reconciles the caller-known PolicyEvaluationId"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "2. Reads the marker-committed canonical event"
      policyDenialAuditAdapter -> policyAllowedSignContent "3. Returns the original event or an identity conflict"
      policyAllowedSignContent -> signingService "4. Replays KEY_POLICY_DENIED or returns the stable conflict"
      autoLayout lr
    }

    dynamic kms "KmsPolicyDenialAuditStorageRuntime" "Implemented format-2 local durability. Fixed immutable extents preserve force-ambiguous and torn evidence; corruption, capacity, unsafe filesystem, and strict UTF-8 failures stop without mutation." {
      policyDenialAuditAdapter -> durableLocalAuditOutbox "1. Admits one complete 8576-byte identity extent"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "2. Writes and forces the bound allocation"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "3. Writes and forces the canonical event frame"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "4. Writes and forces the bound selecting marker"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "5. Preserves complete force-ambiguous or torn primary bytes"
      policyDenialAuditAdapter -> durableLocalAuditOutbox "6. Re-forces complete bytes or uses the reserved sibling path"
      policyDenialAuditAdapter -> policyAllowedSignContent "7. Fails closed on corruption, capacity, filesystem, or UTF-8"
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

    dynamic kms "KmsTerminalKeyDestructionRuntime" "Restricted plaintext terminal destruction for AES and asymmetric custody. It begins in-process, makes namespace absence durable before the secret-free tombstone, and claims no media sanitization or managed-copy disposition." {
      keyDestruction -> keyUseAdmissionCoordinator "1. Serializes the handle and starts durable destruction intent"
      keyDestruction -> plainFileKeyStoreAdapter "2. Requests irreversible DESTROYING with stable operation identity"
      plainFileKeyStoreAdapter -> plainFileKeyStore "3. Appends and forces DESTROYING with the material digest"
      keyDestruction -> keyUseAdmissionCoordinator "4. Closes new cryptographic admission after durable intent"
      keyClientAccess -> keyUseAdmissionCoordinator "5. Rejects new ENCRYPT and DECRYPT admission"
      keyDestruction -> keyUseAdmissionCoordinator "6. Drains every earlier in-process admission lease"
      keyDestruction -> plainFileKeyStoreAdapter "7. Requests kind-selected restricted custody removal"
      plainFileKeyStoreAdapter -> plainFileKeyStore "8. Validates identity, shape, and digest; unlinks; then fsyncs the directory"
      plainFileKeyStoreAdapter -> destructionAssurance "9. Reports bounded logical and namespace outcomes with explicit nonclaims"
      keyDestruction -> plainFileKeyStoreAdapter "10. Requests DESTROYED only after custody removal is durable"
      plainFileKeyStoreAdapter -> plainFileKeyStore "11. Forces a secret-free tombstone that permanently reserves the handle"
      keyDestruction -> durableLocalAuditOutboxAdapter "12. Requests matching KEY_DESTROYED evidence after the tombstone"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "13. Resolves identity, then appends and forces missing evidence"
      keyDestruction -> destructionAssurance "14. Returns only after terminal lifecycle and audit evidence are durable"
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
