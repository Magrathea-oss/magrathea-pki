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

      kms = container "KMS" "Foundational upstream bounded context for provider-neutral key lifecycle, content signing and verification, encryption, policy, audit, and custody selection. Standalone-capable and independent of X.509, SSH, and CVC types. Restricted plaintext custody implements fail-closed ordered admission, ordinary enabled-key access, durable disable, SHA-256-with-ECDSA signContent and verifyContent, explicit SHA-256-bound signPrehashed without rehashing, terminal logical destruction with authorized crash recovery, exact completed-result replay, and bounded assurance reporting. Audited signContent coordination and exact replay from a separate encrypted result journal are PLANNED / NOT IMPLEMENTED; broader KMS capabilities remain planned." "Java 21 (partially implemented; no server runtime)" {
        tags "BoundedContext", "Foundational", "Partial"
        properties {
          "Product families" "Standalone KMS; PKI+KMS"
          "Dependency rule" "Must not depend on certificate protocol types"
          "Implementation evidence" "Restricted EC P-256 generation, fail-closed custody selection, collision-safe POSIX publication, latest-state restart recovery, durable local KEY_CREATED outbox persistence, ordered activation, ordinary enabled-key access, durable disable, provider-neutral content signing, verification, and explicit SHA-256 prehashed signing, and recoverable and replayable restricted-plaintext terminal logical destruction with bounded assurance reporting are implemented and acceptance-validated."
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
          "Signing evidence" "Implemented provider-neutral signContent and verifyContent accept original content, and SHA-256-with-ECDSA hashes that content exactly once. The separate implemented signPrehashed contract binds an explicit SHA-256 label to exactly 32 digest bytes and signs that digest without rehashing. ECDSA signatures cross the KMS boundary as DER ECDSA-Sig-Value, and completed content verification returns VALID or INVALID."
          "Signing authorization" "The implemented signing use cases check lifecycle eligibility before SIGN usage. Typed lifecycle or usage denial stops before their configured signing provider port; the signPrehashed denial branches are implemented but not separately acceptance-validated."
          "Signing limitations" "Beyond the exact prehashed digest-length rejection, no broader malformed-signature or malformed-input contract is acceptance-validated. No PKCS #11 or HSM signing adapter, implemented signing-operation audit, external signing API or authentication adapter, deployed end-to-end validation, production deployment, compliance support, or production-approved private-key custody is claimed."
          "Audited content-signing design" "PLANNED / NOT IMPLEMENTED: SigningOperationCoordinator will serialize one accepted SIGN_CONTENT operation through bounded encrypted-journal reservation -> durable KEY_SIGNING_INTENT -> provider invocation at most once -> durable exact terminal result -> durable terminal audit -> response release. Matching completed retries replay exact ciphertext-protected success, failure, or uncertainty results without provider invocation; conflicting SigningOperationId reuse fails before either durable store changes."
          "Audited content-signing recovery" "PLANNED / NOT IMPLEMENTED: committed intent is the conservative no-re-sign boundary. A complete exact result with missing terminal audit is repaired only by committing that audit before replay. Committed intent without a complete exact provider result becomes durable SIGNING_OUTCOME_UNCERTAIN and is never re-signed. A reservation without committed intent is not a completed operation."
          "Audited content-signing boundaries" "The encrypted Signing Result Journal and Durable Local Audit Outbox are physically and logically separate. SigningResultJournalKeyProvider is an external outbound port for distinct AES-256-GCM and request-binding HMAC keys, not a claimed production HSM implementation. One exclusive local operating-system process lock plus in-process serialization is planned; cross-host ownership and provider idempotency are not implemented guarantees. signPrehashed audit is separate planned debt. Neither local store is WORM or an external immutable archive."
          "Destruction assurance boundary" "The typed restricted-plaintext report claims logical KMS destruction, final PKCS#8 namespace unlink, and custody-directory fsync. It explicitly disclaims NIST SP 800-88 clear, purge, destroy, and cryptographic erase; NIST SP 800-57 removal of all physical or electronic traces; FIPS 140-3 validated zeroization; ETSI conformity; forensic irrecoverability; and removal from filesystem journals, remapped or overprovisioned cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory. Guidance directs operators to separate media-sanitization and managed-copy disposition policies without claiming those policies or processes exist."
          "Absent capability" "No deployed inbound server/API or authentication adapter, automatic pending-key repair or disposition, broader acceptance-validated malformed-signature or malformed-input handling beyond exact prehashed digest-length rejection, signing-operation audit trail, external audit delivery, immutable/WORM archive, actual media sanitization or managed-copy lifecycle process, encrypted software custody, PKCS #11 or HSM signing integration, external-provider custody destruction, deployed end-to-end signing validation, compliance support, or production-approved private-key custody."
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
        signingService = component "Signing Service" "Implemented provider-neutral SignContentUseCase, VerifyContentUseCase, and SignPrehashedUseCase orchestration for SHA-256-with-ECDSA. It recovers committed metadata for valid requests, checks lifecycle eligibility before SIGN usage, and returns typed denials before signing-provider invocation. Successful content or prehashed signing returns DER ECDSA-Sig-Value; completed content verification returns the provider-neutral result VALID or INVALID." "Java 21 application components (implemented restricted-custody slice)" {
          tags "Restricted", "Implemented"
          properties {
            "Implemented scope" "Provider-neutral original-content signing and verification plus explicit SHA-256-bound prehashed signing are implemented and acceptance-validated for the restricted-custody slice."
            "Content boundary" "signContent and verifyContent receive original content. SHA-256-with-ECDSA hashes it exactly once; a caller-supplied SHA-256 digest is not accepted as signContent input."
            "Prehashed boundary" "signPrehashed is separate from signContent. It requires an explicit SHA-256 digest label and exactly 32 bytes, rejects any other length before custody or signing-provider access, and passes the validated digest to raw ECDSA without hashing it again."
            "Signature boundary" "ECDSA signatures cross the KMS application boundary as DER ECDSA-Sig-Value values containing r and s. Completed verification is VALID or INVALID, including INVALID for a cryptographically mismatched key."
            "Denial ordering" "A non-usable lifecycle state receives typed lifecycle denial before SIGN usage is considered; missing SIGN receives typed usage denial. These implemented checks stop before the corresponding signing-provider invocation; the signPrehashed lifecycle and usage branches are not separately acceptance-validated."
            "Explicit limitations" "Beyond exact prehashed digest-length rejection, no broader malformed-signature or malformed-input contract, signing audit trail, external API or authentication adapter, PKCS #11 or HSM signing adapter, deployed end-to-end validation, production support, or compliance support is claimed."
          }
        }
        signingOperationCoordinator = component "SigningOperationCoordinator" "PLANNED / NOT IMPLEMENTED application coordinator for audited SIGN_CONTENT only. It binds one canonical non-derived SigningOperationId to caller, opaque KeyHandle, EC_P256, SHA_256_WITH_ECDSA, and original content through a versioned request-binding HMAC, then enforces the strict durable result-and-audit release protocol. It does not audit signPrehashed." "Java 21 application component (planned; not implemented)" {
          tags "Planned", "NotImplemented"
          properties {
            "Strict order" "Reservation and fsync -> KEY_SIGNING_INTENT append and fsync -> signing provider at most once -> exact terminal result append and fsync -> matching terminal audit append and fsync -> response release. No terminal success, definite provider failure, or uncertainty result crosses the caller boundary earlier."
            "Replay and conflict" "Matching completed reuse verifies both-store commitments and replays the exact success, stable failure, or uncertainty without provider invocation or store mutation. Different request binding returns SIGNING_OPERATION_ID_CONFLICT before provider invocation and without changing either store."
            "Pre-intent refusal" "Capacity, key, safe-file, and lock checks complete before durable intent or provider invocation. Failed bounded reservation returns SIGNING_JOURNAL_CAPACITY_EXHAUSTED without changing either durable store, committing intent, or invoking the provider."
            "Recovery" "A complete terminal result with missing audit causes only the missing terminal audit to be committed before exact replay. Durable intent without a complete exact provider result, including a torn result frame, becomes durable SIGNING_OUTCOME_UNCERTAIN using reserved recovery capacity; provider invocation is never retried after intent."
            "Concurrency" "One in-process serialization boundary coordinates threads while one exclusive operating-system process lock owned by the local journal adapter protects admission, recovery, append boundaries, and force ordering for the local protocol."
            "Scope" "Initial scope is signContent for EC_P256 and SHA_256_WITH_ECDSA. Audited signPrehashed remains separate PLANNED / NOT IMPLEMENTED debt and cannot alias SIGN_CONTENT."
            "Nonclaims" "Cross-host ownership, distributed coordination, provider transactions, and provider idempotency or result lookup are not implemented guarantees."
          }
        }
        signingResultJournalPort = component "SigningResultJournalPort" "PLANNED / NOT IMPLEMENTED outbound contract for bounded reservation, authenticated exact terminal-result commit, lookup, integrity validation, recovery classification, and immutable v1 replay occupancy in the physically separate encrypted signing-result journal." "Java 21 outbound port (planned; not implemented)" {
          tags "Contract", "Planned", "NotImplemented"
        }
        signingResultJournalKeyProvider = component "SigningResultJournalKeyProvider" "PLANNED / NOT IMPLEMENTED external key-custody boundary that supplies distinct AES-256-GCM and request-binding HMAC keys by retained key identifier. This is an outbound port only: no production HSM, KMS service, custody implementation, rotation regime, or historical-key availability is claimed." "External key-provider outbound port (planned; not implemented)" {
          tags "Contract", "Planned", "NotImplemented"
        }
        signingAuditPort = component "SigningAuditPort" "PLANNED / NOT IMPLEMENTED outbound contract for one durable KEY_SIGNING_INTENT and one matching terminal KEY_USED_FOR_SIGN, KEY_SIGNING_FAILED, or KEY_SIGNING_OUTCOME_UNCERTAIN event. It carries cross-store commitments but no content, digest, signature, result ciphertext, provider-specific data, credentials, or trace data." "Java 21 outbound port (planned; not implemented)" {
          tags "Contract", "Planned", "NotImplemented"
        }
        encryptedSigningResultJournalAdapter = component "EncryptedSigningResultJournalAdapter" "PLANNED / NOT IMPLEMENTED restricted local adapter for bounded self-delimiting AES-256-GCM frames, authenticated metadata, exact terminal-result ciphertext, complete-write commit boundaries, file force, startup validation, and conservative recovery. It owns one exclusive operating-system process lock for the local signing protocol and uses owner-only no-follow filesystem handling." "Java 21 outbound adapter (planned; not implemented)" {
          tags "Adapter", "Restricted", "Planned", "NotImplemented"
          properties {
            "Serialization" "Nonce allocation, frame construction, append positioning, complete write, commit marking, and force are serialized with in-process coordination while the single local operating-system process lock is held."
            "Fail closed" "Invalid authentication, framing, sequence, version, bounds, bindings, or complete-frame commitments return SIGNING_JOURNAL_INTEGRITY_FAILURE and fail closed without scanning forward, truncating, compacting, deleting, repairing, or authorizing another provider invocation."
            "Assurance limitation" "Authenticated encryption and owner-only local files do not establish WORM, privileged-tamper resistance, rollback protection, non-repudiation, external immutable archival, or compliance."
          }
        }
        signingAuditOutboxAdapter = component "SigningAuditOutboxAdapter" "PLANNED / NOT IMPLEMENTED restricted adapter for appending and forcing signing intent and terminal evidence into the existing Durable Local Audit Outbox through SigningAuditPort. It never stores exact terminal payloads and does not merge the outbox with the encrypted signing-result journal." "Java 21 outbound adapter (planned; not implemented)" {
          tags "Adapter", "Restricted", "Planned", "NotImplemented"
        }
        encryptionService = component "Encryption Service" "Planned provider-neutral plaintext encryption and ciphertext decryption orchestration. The implemented client-access boundary denies cryptographic use for every non-ENABLED state, including PENDING_AUDIT, DISABLED, DESTROYING, and DESTROYED; no successful encryption or decryption path exists." "Application/domain component (planned)" {
          tags "Planned"
        }
        policyService = component "Policy Service" "Evaluates permitted usages, custody constraints, approvals, and operation policy before cryptographic use." "Domain component (planned)" {
          tags "Planned"
        }
        auditService = component "Audit Service" "Broader audit review, external delivery, retention, and immutable/WORM archival remain planned. Implemented restricted infrastructure persists KEY_CREATED and post-tombstone KEY_DESTROYED events locally; mediated destruction append detects stable-identity conflict or exact replay, while read-only admission reconciliation queries exact KEY_CREATED evidence. The local file is mutable and unauthenticated, so it is not compliance evidence." "Application/domain component (partially implemented infrastructure boundary)" {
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
        cryptoOperationPorts = component "Provider-Neutral Cryptographic Operation Contracts" "KMS-owned application contracts. ContentSigningProviderPort, ContentVerificationProviderPort, and PrehashedSigningProviderPort are implemented with provider-neutral SHA_256_WITH_ECDSA, explicit SHA_256 digest binding, and VALID/INVALID vocabulary; encryption contracts remain planned. No certificate-protocol or infrastructure-provider name crosses these ports." "Java 21 outbound ports (partially implemented)" {
          tags "Contract", "Partial"
        }
        jcaContentSignatureAdapters = component "JCA Signature Adapters" "Implemented restricted infrastructure adapters for provider-neutral content signing, content verification, and prehashed signing. Content operations map SHA_256_WITH_ECDSA internally to JCA SHA256withECDSA and feed original content once. Prehashed signing maps the same provider-neutral signing algorithm to JCA NONEwithECDSA, feeds the validated SHA-256 digest directly without rehashing, and returns the JCA DER ECDSA-Sig-Value boundary. Content verification maps a completed cryptographic match or mismatch to VALID or INVALID." "Java 21 JCA outbound adapters (implemented restricted-plaintext slice)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Provider encapsulation" "JCA algorithm and provider selection remain internal to infrastructure; provider names are not exposed to KMS consumers."
            "Custody scope" "The implemented content and prehashed signing adapters load an EC private key only from the restricted PlainFileKeyStoreAdapter. Verification recovers DER SubjectPublicKeyInfo through RecoverableKeyCustodyPort."
            "Not implemented" "Beyond exact prehashed digest-length rejection, no broader acceptance-validated malformed-signature or malformed-input contract, PKCS #11 or HSM signing adapter, external API or authentication adapter, signing audit trail, deployed end-to-end validation, production support, or compliance support is claimed."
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

      durableLocalAuditOutbox = container "Durable Local Audit Outbox" "Implemented restricted append-only local KEY_CREATED and KEY_DESTROYED outbox, physically and logically separate from custody and recovery metadata. Creation events preserve their non-secret handle, trusted caller input, and timestamp across fresh reopen; mediated destruction append resolves stable DestructionOperationId before positioning, write, or force. Signing intent and terminal evidence support is PLANNED / NOT IMPLEMENTED. This owner-only checksummed file remains mutable and unauthenticated, with no external delivery, immutable/WORM archive, retention, rollback protection, or compliance evidence." "Restricted local checksummed file store (implemented local outbox; planned signing events; not deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Partial"
        properties {
          "Implemented boundary" "Bounded KEY_CREATED evidence, exact reopen, and identity-first mediated KEY_DESTROYED behavior are implemented in the restricted local adapter."
          "Planned signing boundary" "KEY_SIGNING_INTENT and matching terminal signing evidence are PLANNED / NOT IMPLEMENTED and remain separate from exact encrypted replay payloads."
          "Not an archive" "Local permissions and unauthenticated checksums do not establish immutable external evidence, WORM storage, authenticated or privileged-tamper resistance, deletion/truncation/rollback protection, external archival or delivery acknowledgement, retention/export, or compliance."
        }
      }

      encryptedSigningResultJournal = container "Encrypted Signing Result Journal" "PLANNED / NOT IMPLEMENTED bounded local store dedicated to AES-256-GCM ciphertext for exact audited-signing success, stable failure, and uncertain results. It is physically and logically separate from the Durable Local Audit Outbox and is not an audit archive. Reservation precedes signing intent; v1 committed records and operation-ID occupancy are never reclaimed, rewritten, compacted, or deleted." "Restricted local encrypted journal (planned; not implemented or deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Planned", "NotImplemented"
        properties {
          "Key boundary" "Distinct encryption and request-binding HMAC keys come through SigningResultJournalKeyProvider; only the port is designed and no production key-custody implementation is claimed."
          "Commit boundary" "A result exists only after its complete bounded authenticated frame and commit boundary are forced. A torn final frame is not a commit."
          "Recovery boundary" "Committed intent without a complete exact provider result becomes durable SIGNING_OUTCOME_UNCERTAIN and never permits re-signing. A complete result missing terminal audit is replayable only after that audit is committed."
          "Local assurance only" "AES-GCM, cross-store commitments, owner-only paths, and append-only v1 behavior do not make this store WORM, privileged-tamper resistant, rollback protected, externally archived, or compliant."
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
    kmsOperator -> policyService "configures key usage and custody policy through a future delivery adapter"
    complianceOfficer -> auditService "reviews key-operation evidence through a future delivery adapter"

    signingService -> policyService "will apply broader signing policy when that planned service exists; current eligibility is domain-owned"
    signingService -> signingOperationCoordinator "will delegate accepted audited SIGN_CONTENT commands; current unaudited signContent and separate signPrehashed paths remain implemented independently"
    signingOperationCoordinator -> signingService "will release an exact terminal response only after the journal result and matching terminal audit are durable, or withhold it when the release gate is not established"
    signingOperationCoordinator -> signingResultJournalPort "depends on bounded reservation, terminal commit, replay lookup, integrity validation, and recovery classification"
    encryptedSigningResultJournalAdapter -> signingResultJournalPort "will implement the restricted local encrypted-journal contract"
    signingOperationCoordinator -> encryptedSigningResultJournalAdapter "will use the configured restricted implementation through SigningResultJournalPort while one local process lock and in-process serialization protect the protocol"
    encryptedSigningResultJournalAdapter -> signingResultJournalKeyProvider "will obtain distinct AES-256-GCM and request-binding HMAC keys through the external boundary; no provider implementation is claimed"
    encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "will reserve bounded capacity and append, authenticate, commit, force, reopen, and replay exact encrypted terminal results" "Restricted local filesystem access (planned)"
    signingOperationCoordinator -> signingAuditPort "depends on durable signing intent and matching terminal evidence without exact result payloads"
    signingAuditOutboxAdapter -> signingAuditPort "will implement planned signing-event append and exact-evidence checks"
    signingOperationCoordinator -> signingAuditOutboxAdapter "will use the configured signing-audit implementation through SigningAuditPort while keeping audit and replay storage separate"
    signingAuditOutboxAdapter -> durableLocalAuditOutbox "will append and force KEY_SIGNING_INTENT and matching terminal evidence without content, digest, signature, or result ciphertext" "Restricted local filesystem access (planned)"
    signingAuditOutboxAdapter -> signingOperationCoordinator "will report commit completion or failure so the coordinator can enforce the strict response-release gate"
    signingOperationCoordinator -> cryptoOperationPorts "depends on the provider-neutral ContentSigningProviderPort for the one permitted provider invocation"
    signingOperationCoordinator -> jcaContentSignatureAdapters "will invoke the configured restricted content-signing adapter at most once after durable intent; no provider retry follows committed intent"
    encryptionService -> policyService "checks encryption policy"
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
        deploymentNode "Restricted local audit-outbox storage" "Planned local placement for the implemented audit outbox. It is a separate filesystem store and is not WORM or an external immutable archive." "Owner-only local filesystem storage (planned deployment)" {
          containerInstance durableLocalAuditOutbox
        }
        deploymentNode "Encrypted signing-result journal storage" "PLANNED / NOT IMPLEMENTED local placement for the encrypted exact-result journal. It is a separate filesystem store from the audit outbox and requires an external key-provider port whose production implementation is not claimed." "Owner-only encrypted local journal storage (planned; not implemented)" {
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
        deploymentNode "Encrypted signing-result journal storage" "PLANNED / NOT IMPLEMENTED storage for the separate exact-result journal. Cross-host ownership and distributed locking are not designed guarantees." "Owner-only encrypted local journal storage (planned; not implemented)" {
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

    component kms "KmsComponents" "C3 KMS component view. Provider-neutral signContent and verifyContent are implemented for restricted plaintext EC P-256 custody with SHA-256-with-ECDSA, DER ECDSA-Sig-Value, typed pre-provider usage/lifecycle denials, and completed VALID/INVALID verification. The separate provider-neutral signPrehashed operation binds SHA-256 to exactly 32 digest bytes, rejects a wrong length before provider access, and uses JCA NONEwithECDSA without rehashing while preserving the DER signature boundary. Restricted creation audit validates exactly one handle/caller/timestamp-bound non-secret KEY_CREATED event, ordered before activation and success and recovered exactly after reopen; it observes but does not replace the separate generation, lifecycle, or custody contracts. Restricted plaintext destruction also provides forward-only intent, in-process drain, restart recovery, exact replay, bounded assurance, and identity-first mediated KEY_DESTROYED append. The local audit outbox remains mutable and unauthenticated and lacks authenticated or privileged-tamper resistance, external delivery, immutable/WORM archival, retention, rollback protection, and compliance evidence. Broader malformed-signature/input coverage beyond exact prehashed digest-length rejection, signPrehashed lifecycle/usage denial acceptance coverage, signing-operation audit, PKCS #11 or HSM signing, external API/authentication/server delivery, deployed end-to-end validation, production/compliance support, cross-process drain, media sanitization, managed-copy lifecycle, and encrypted-software or HSM custody destruction remain outside the validated or implemented boundary as applicable." {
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

    dynamic kms "KmsContentSigningRuntime" "Implementation-evidenced REQ-KMS-SIGNING-001 content-signing success path. The in-process use case accepts original content and a provider-neutral algorithm, applies metadata eligibility, and delegates to the configured JCA infrastructure adapter. SHA-256-with-ECDSA hashes the original content exactly once and returns DER ECDSA-Sig-Value. No external API or authentication adapter, PKCS #11 or HSM path, signing audit, broader malformed-input coverage, deployed end-to-end validation, production support, or compliance support is implied." {
      signingService -> plainFileKeyStoreAdapter "1. Recovers latest committed metadata for the opaque KeyHandle through RecoverableKeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Resolves the complete ENABLED EC P-256 signing-key identity from restricted custody"
      signingService -> keyLifecycleModel "3. Confirms lifecycle usability and SIGN usage before provider invocation"
      signingService -> jcaContentSignatureAdapters "4. Delegates original content and provider-neutral SHA_256_WITH_ECDSA through ContentSigningProviderPort"
      jcaContentSignatureAdapters -> plainFileKeyStoreAdapter "5. Loads the restricted EC private key by opaque handle, internally selects JCA SHA256withECDSA, feeds the original content once, and returns DER ECDSA-Sig-Value"
      autoLayout lr
    }

    dynamic kms "KmsPlannedAuditedContentSigningSuccessRuntime" "PLANNED / NOT IMPLEMENTED audited SIGN_CONTENT success. The numbered durable phases preserve the accepted order exactly: reservation -> KEY_SIGNING_INTENT -> provider at most once -> exact terminal result -> terminal audit -> response release. The encrypted result journal and audit outbox remain separate, and signPrehashed is not part of this protocol." {
      signingService -> signingOperationCoordinator "1. Submits one accepted SIGN_CONTENT command with canonical SigningOperationId, caller, opaque KeyHandle, EC_P256, SHA_256_WITH_ECDSA, and original content"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "2. Under in-process serialization and one exclusive local operating-system process lock, validates bounds, paths, key availability, and the request binding, then requests bounded terminal and recovery capacity"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "3. RESERVATION: commits and forces the complete operation binding and sufficient bounded capacity"
      signingOperationCoordinator -> signingAuditOutboxAdapter "4. KEY_SIGNING_INTENT: submits intent with the reservation commitment and no content, digest, signature, or result payload"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "5. KEY_SIGNING_INTENT: appends and forces the matching event before provider entry"
      signingOperationCoordinator -> jcaContentSignatureAdapters "6. PROVIDER AT MOST ONCE: invokes provider-neutral content signing exactly once only after durable intent"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "7. EXACT TERMINAL RESULT: submits the exact DER ECDSA-Sig-Value and intent commitment for encrypted commit"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "8. EXACT TERMINAL RESULT: writes the complete authenticated ciphertext frame and forces its commit boundary"
      signingOperationCoordinator -> signingAuditOutboxAdapter "9. TERMINAL AUDIT: submits KEY_USED_FOR_SIGN with SUCCESS and a commitment to the complete encrypted result frame"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "10. TERMINAL AUDIT: appends and forces KEY_USED_FOR_SIGN"
      signingOperationCoordinator -> signingService "11. RESPONSE RELEASE: releases the exact signature only after both terminal commitments are durable"
      autoLayout lr
    }

    dynamic kms "KmsPlannedAuditedSigningTerminalFailureRuntime" "PLANNED / NOT IMPLEMENTED definite provider-failure path. Reservation and intent still precede the single provider invocation; the stable provider-neutral failure is encrypted as the exact terminal result, KEY_SIGNING_FAILED is forced afterward, and only then is that same typed failure released. Provider exception text and provider-specific data are excluded." {
      signingService -> signingOperationCoordinator "1. Submits one accepted audited SIGN_CONTENT command"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "2. Requests validated bounded reservation while holding the planned local serialization and operating-system lock boundary"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "3. RESERVATION: commits and forces terminal and recovery capacity"
      signingOperationCoordinator -> signingAuditOutboxAdapter "4. KEY_SIGNING_INTENT: submits the matching non-secret intent"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "5. KEY_SIGNING_INTENT: appends and forces intent before provider entry"
      signingOperationCoordinator -> jcaContentSignatureAdapters "6. PROVIDER AT MOST ONCE: receives one bounded provider-neutral SIGNING_PROVIDER_FAILURE without a signature"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "7. EXACT TERMINAL RESULT: submits the stable failure code and bounded replay fields"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "8. EXACT TERMINAL RESULT: encrypts, commits, and forces the complete failure frame"
      signingOperationCoordinator -> signingAuditOutboxAdapter "9. TERMINAL AUDIT: submits KEY_SIGNING_FAILED with FAILURE and the result-frame commitment"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "10. TERMINAL AUDIT: appends and forces KEY_SIGNING_FAILED"
      signingOperationCoordinator -> signingService "11. RESPONSE RELEASE: releases the exact typed provider failure only after terminal evidence is durable"
      autoLayout lr
    }

    dynamic kms "KmsPlannedAuditedSigningReleaseGateRuntime" "PLANNED / NOT IMPLEMENTED strict release gate when an exact terminal result is durable but its matching terminal audit cannot be committed. The coordinator withholds the signature or typed terminal failure; it never converts audit failure into permission to return the result or invoke the provider again." {
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "1. The exact successful or definite-failure terminal frame is already complete, authenticated, committed, and forced"
      signingOperationCoordinator -> signingAuditOutboxAdapter "2. Requests the matching terminal audit append with the exact result-frame commitment"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "3. The terminal audit commit is not established"
      signingAuditOutboxAdapter -> signingOperationCoordinator "4. Reports commit failure without claiming terminal evidence"
      signingOperationCoordinator -> signingService "5. Withholds the exact terminal result; no signature or typed provider failure crosses the release gate"
      autoLayout lr
    }

    dynamic kms "KmsPlannedAuditedSigningExactReplayRuntime" "PLANNED / NOT IMPLEMENTED exact response-loss replay. A matching authorized retry verifies the canonical request binding and complete cross-store commitments, performs no write and no provider invocation, and returns the byte-identical signature or same stable terminal failure or uncertainty." {
      signingService -> signingOperationCoordinator "1. Retries the exact command with the same canonical SigningOperationId and request binding"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "2. Validates the complete authenticated terminal frame and decrypts the exact bounded result through authorized access"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "3. Reads the committed frame without mutation"
      signingOperationCoordinator -> signingAuditOutboxAdapter "4. Requires the one matching committed intent and terminal audit with valid cross-store commitments"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "5. Reads exact evidence without append, force, replacement, or deletion"
      signingOperationCoordinator -> signingService "6. Replays the exact recorded result without invoking the signing provider"
      autoLayout lr
    }

    dynamic kms "KmsPlannedAuditedSigningMissingAuditRecoveryRuntime" "PLANNED / NOT IMPLEMENTED authorized recovery when an exact terminal result is durable but terminal audit is absent or torn. Recovery writes only the matching missing terminal audit, then permits exact replay; it does not invoke the provider or replace the encrypted result." {
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "1. Under the exclusive local process lock and in-process serialization, validates the complete exact terminal result and its intent commitment"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "2. Reads the committed authenticated terminal frame without rewriting it"
      signingOperationCoordinator -> signingAuditOutboxAdapter "3. Verifies durable KEY_SIGNING_INTENT and determines that the matching terminal audit is absent"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "4. Appends and forces only KEY_USED_FOR_SIGN or KEY_SIGNING_FAILED, bound to the existing complete result frame"
      signingAuditOutboxAdapter -> signingOperationCoordinator "5. Reports that matching terminal audit evidence is durable"
      signingOperationCoordinator -> signingService "6. Permits exact replay of the existing result without provider invocation"
      autoLayout lr
    }

    dynamic kms "KmsPlannedAuditedSigningUncertainRecoveryRuntime" "PLANNED / NOT IMPLEMENTED conservative recovery when KEY_SIGNING_INTENT is durable but no complete exact provider result exists, including a torn result frame or a stop before provider entry. Committed intent is the no-re-sign boundary: recovery uses pre-reserved capacity for SIGNING_OUTCOME_UNCERTAIN, commits matching uncertain audit evidence, and never invokes the provider." {
      signingOperationCoordinator -> signingAuditOutboxAdapter "1. Under the exclusive local process lock and in-process serialization, verifies committed KEY_SIGNING_INTENT"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "2. Reads the complete intent and its journal-reservation commitment"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "3. Finds no complete authenticated exact provider-result frame; any torn final frame is not treated as committed"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "4. Uses the pre-reserved recovery capacity to commit and force the exact SIGNING_OUTCOME_UNCERTAIN terminal result"
      signingOperationCoordinator -> signingAuditOutboxAdapter "5. Submits KEY_SIGNING_OUTCOME_UNCERTAIN with the complete uncertain-result commitment"
      signingAuditOutboxAdapter -> durableLocalAuditOutbox "6. Appends and forces the matching UNCERTAIN terminal audit"
      signingOperationCoordinator -> signingService "7. Releases SIGNING_OUTCOME_UNCERTAIN only after both uncertain terminal records are durable and without any recovery provider invocation"
      autoLayout lr
    }

    dynamic kms "KmsPlannedAuditedSigningConflictRuntime" "PLANNED / NOT IMPLEMENTED conflicting SigningOperationId reuse. Any different caller, opaque KeyHandle, original content binding, operation kind, or provider-neutral algorithm binding returns SIGNING_OPERATION_ID_CONFLICT before provider invocation and without changing the encrypted result journal or audit outbox." {
      signingService -> signingOperationCoordinator "1. Reuses a committed SigningOperationId with a different canonical request binding"
      signingOperationCoordinator -> encryptedSigningResultJournalAdapter "2. Loads and authenticates the existing operation binding before any reservation, append, or provider action"
      encryptedSigningResultJournalAdapter -> encryptedSigningResultJournal "3. Reads the authoritative committed binding without changing journal bytes"
      signingOperationCoordinator -> signingService "4. Returns SIGNING_OPERATION_ID_CONFLICT; no provider call or audit-outbox access is authorized"
      autoLayout lr
    }

    dynamic kms "KmsPrehashedSigningRuntime" "Implementation-evidenced REQ-KMS-SIGNING-006 and REQ-KMS-SIGNING-007 prehashed-signing boundary. signPrehashed requires an explicit SHA-256 label and exactly 32 digest bytes; any other length receives the typed exact-length rejection before custody or signing-provider access. A valid request applies the implemented metadata eligibility checks, delegates the validated digest through the provider-neutral prehashed-signing port, maps SHA-256-with-ECDSA to raw JCA NONEwithECDSA, signs without rehashing, and returns DER ECDSA-Sig-Value. The prehashed lifecycle and usage denial branches are not separately acceptance-validated, and no external API/authentication, PKCS #11 or HSM signing, signing audit, deployed end-to-end validation, production support, or compliance support is implied." {
      signingService -> plainFileKeyStoreAdapter "1. After binding SHA-256 to exactly 32 digest bytes, recovers latest committed metadata for the opaque KeyHandle"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Resolves the complete ENABLED EC P-256 signing-key identity from restricted custody"
      signingService -> keyLifecycleModel "3. Confirms lifecycle usability and SIGN usage before signing-provider invocation"
      signingService -> jcaContentSignatureAdapters "4. Delegates the domain-validated digest and provider-neutral SHA_256_WITH_ECDSA through PrehashedSigningProviderPort"
      jcaContentSignatureAdapters -> plainFileKeyStoreAdapter "5. Loads the restricted EC private key, internally selects JCA NONEwithECDSA, signs the supplied digest without rehashing, and returns DER ECDSA-Sig-Value"
      autoLayout lr
    }

    dynamic kms "KmsContentVerificationRuntime" "Implementation-evidenced REQ-KMS-SIGNING-002 and REQ-KMS-SIGNING-004 verification path. verifyContent accepts original content, DER ECDSA-Sig-Value, an opaque handle, and the provider-neutral SHA-256-with-ECDSA choice. A completed cryptographic check returns VALID for the corresponding key or INVALID for a mismatch; malformed-input behavior is not claimed." {
      signingService -> plainFileKeyStoreAdapter "1. Recovers latest committed metadata for the verification KeyHandle through RecoverableKeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Resolves the complete ENABLED EC P-256 key identity and DER SubjectPublicKeyInfo"
      signingService -> keyLifecycleModel "3. Confirms lifecycle usability and SIGN usage before provider invocation"
      signingService -> jcaContentSignatureAdapters "4. Delegates original content, DER signature, and provider-neutral SHA_256_WITH_ECDSA through ContentVerificationProviderPort"
      jcaContentSignatureAdapters -> plainFileKeyStoreAdapter "5. Recovers SubjectPublicKeyInfo, internally selects JCA SHA256withECDSA, and maps the completed cryptographic result to VALID or INVALID"
      autoLayout lr
    }

    dynamic kms "KmsContentSigningDenialRuntime" "Implementation-evidenced REQ-KMS-SIGNING-003 and REQ-KMS-SIGNING-005 denial path. SignContentUseCase evaluates lifecycle before SIGN usage. PENDING_AUDIT, DISABLED, and DESTROYING receive typed lifecycle denial; an ENABLED key without SIGN receives typed usage denial. The provider port is not invoked. DESTROYED is also non-usable by domain policy, but is not one of the three REQ-005 executable examples." {
      signingService -> plainFileKeyStoreAdapter "1. Recovers latest committed metadata through RecoverableKeyCustodyPort"
      signingService -> keyLifecycleModel "2. Evaluates lifecycle first and SIGN usage second; a failed check returns its typed denial and stops before the configured provider port"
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
