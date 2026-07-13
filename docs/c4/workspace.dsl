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

      kms = container "KMS" "Foundational upstream bounded context for provider-neutral key lifecycle, signing, encryption, policy, audit, and custody selection. Standalone-capable and independent of X.509, SSH, and CVC types. Restricted plaintext custody implements fail-closed ordered admission, ordinary enabled-key listing, metadata read, durable disable, and lifecycle use denial; broader KMS capabilities remain planned." "Java 21 (partially implemented; no server runtime)" {
        tags "BoundedContext", "Foundational", "Partial"
        properties {
          "Product families" "Standalone KMS; PKI+KMS"
          "Dependency rule" "Must not depend on certificate protocol types"
          "Implementation evidence" "Restricted EC P-256 generation, fail-closed custody selection, collision-safe POSIX publication, latest-state restart recovery, durable local KEY_CREATED outbox persistence, ordered activation, commit-failure and crash handling, ordinary enabled-key listing, metadata read, durable disable, and pre-provider lifecycle use denial are implemented and acceptance-validated."
          "Admission ordering" "Durable custody and recovery-index PENDING_AUDIT commit -> durable exact matching KEY_CREATED outbox commit -> durable recovery-index ENABLED transition -> release success."
          "Lifecycle behavior" "PENDING_AUDIT, ENABLED, and DISABLED have stable wire identities. Only ENABLED permits cryptographic use. Audit-backed activation permits PENDING_AUDIT -> ENABLED, and operator disable permits ENABLED -> DISABLED; both create distinct immutable metadata snapshots preserving all other metadata, while invalid source states fail with a typed domain rejection."
          "Client access" "Ordinary listing returns opaque handles and complete metadata for latest committed ENABLED keys without an ordering guarantee. Metadata read by opaque handle succeeds for ENABLED keys. PENDING_AUDIT and DISABLED are excluded from ordinary listing and receive typed direct-read and cryptographic-use denial."
          "Fail-closed pending state" "PENDING_AUDIT survives restart. Internal reconciliation reports lifecycle state and exact matching-event existence without writing either store."
          "Recovery and disposition" "Audit-persistence failure, activation-persistence failure, and the validated pre-audit, post-audit, and torn-activation crash windows leave the latest complete state PENDING_AUDIT and release no success. Recovery performs no automatic activation, quarantine, deletion, disposition, or torn-frame repair."
          "Ambiguous completion" "No idempotent request/result replay is implemented. A crash after durable ENABLED commit but before the response remains ambiguous to the caller."
          "Planned terminal destruction" "ADR 0010 plans stable operation identity -> durable irreversible DESTROYING intent and closed new-use gate -> drain or proven safe cancellation -> provider-scoped idempotent destruction -> permanent DESTROYED tombstone -> exactly one durable KEY_DESTROYED -> success. DESTROYING and DESTROYED are unavailable to ordinary list, read, and cryptographic operations, and restart can advance only toward terminal completion."
          "Planned destruction gaps" "Not implemented: cross-process admission and drain coordination; inbound request identity and durable result replay; versioned lifecycle, receipt, and event formats; authorized reconciliation across the separate tombstone and outbox stores; unknown-versus-destroyed external responses; race-resistant restricted-file deletion; managed-copy, backup, and stronger sanitization policy."
          "Absent capability" "No deployed inbound server/API, authentication adapter, automatic pending-key repair or disposition, implemented key destruction, successful signing or signature verification, external audit delivery, immutable/WORM archive, encrypted software custody, HSM integration, or production-approved private-key custody."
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
        keyLifecycleModel = component "Key Lifecycle Model" "Implemented provider-neutral domain behavior for stable PENDING_AUDIT, ENABLED, and DISABLED identities; cryptographic usability only in ENABLED; audit-backed PENDING_AUDIT-to-ENABLED activation; and operator ENABLED-to-DISABLED transition. Each legal transition preserves algorithm, usages, label, origin, and createdAt in a distinct immutable metadata snapshot; invalid sources receive a typed transition rejection." "Java 21 domain component (implemented)" {
          tags "Implemented"
        }
        keyClientAccess = component "KeyClientAccessUseCase" "Implemented provider-neutral client-access use case. It lists opaque handles with complete metadata for all latest committed ENABLED keys without promising order, reads complete metadata for one ENABLED key by opaque handle, and applies a common typed denial before direct read or cryptographic use for PENDING_AUDIT and DISABLED. The denial boundary is validated before any private-key provider invocation, but it is not a successful signing implementation." "Java 21 application component (implemented restricted-custody slice)" {
          tags "Restricted", "Implemented"
        }
        disableKey = component "DisableKeyUseCase" "Implemented provider-neutral lifecycle use case. It recovers the latest committed metadata, requests the immutable ENABLED-to-DISABLED domain transition, durably appends the resulting metadata through KeyCustodyPort, and returns the DISABLED metadata only after that commit. It implements no re-enable, destroy, or lifecycle audit event." "Java 21 application component (implemented restricted-custody slice)" {
          tags "Restricted", "Implemented"
        }
        keyAdmissionReconciler = component "ReconcilePendingKeyAdmissionUseCase" "Implemented internal-only, read-only recovery use case. For a supplied handle and caller identity it recovers the latest complete custody metadata and reports lifecycle state plus whether the exact KEY_CREATED event matches type, handle, caller, and creation time. It exposes no private material and performs no activation, quarantine, deletion, disposition, or repair." "Java 21 application component (implemented restricted slice)" {
          tags "Restricted", "Implemented"
        }
        keyDestruction = component "DestroyKeyUseCase and Terminal Destruction Reconciler" "Planned ADR 0010 provider-neutral orchestration. After future authentication and authorization, it binds one stable operation/event identity to irreversible DESTROYING intent, closes admission and drains prior uses, invokes one provider-scoped idempotent destruction, commits a permanent DESTROYED tombstone, appends exactly one matching KEY_DESTROYED event, and releases success only after both terminal records are durable. Restart resumes only forward with the same identity." "Application component (planned; not implemented)" {
          tags "Planned"
          properties {
            "Source states" "Ordinary client destruction is planned only from ENABLED or DISABLED. PENDING_AUDIT is never deleted automatically; any future destruction requires an explicit authorized disposition and admitted stable identity."
            "Recovery boundary" "Authorized reconciliation may complete existing irreversible DESTROYING intent or a missing post-tombstone event. Its principal, command, policy, lease ownership, startup behavior, and limits remain unresolved."
            "Retained evidence" "Only non-secret tombstone, audit, public-key, certificate, and historical metadata may remain; no secret or private material is retained in the tombstone or event."
          }
        }
        keyUseAdmissionCoordinator = component "Per-Handle Use Admission Coordinator" "Planned concurrency boundary shared by destruction, ordinary reads, and cryptographic operations. The durable DESTROYING commit closes new admission; prior admitted operations must release every descriptor, session, object, lease, or other usable capability or be cancelled by a proven safe provider mechanism. Timeout or uncertainty leaves the gate closed and returns no destruction success." "Application component (planned; not implemented)" {
          tags "Planned"
        }
        keyDestructionStatePort = component "TerminalKeyDestructionStatePort" "Planned provider-neutral persistence contract for stable operation identity, irreversible DESTROYING progress, provider receipt, permanent DESTROYED tombstone, handle reservation, and original-result replay. Recovery and compaction must prevent reuse, provider rediscovery, migration, backup restoration, or replay from resurrecting a destroyed handle." "Outbound port (planned; not implemented)" {
          tags "Contract", "Planned"
        }
        keyDestructionPort = component "Provider-Neutral KeyDestructionPort" "Planned provider contract requiring idempotent destruction by stable operation identity, an explicitly bounded logical custody scope, and a non-secret receipt limited to the assurance actually achieved. It conveys no physical-erasure, module-validation, regulatory, or conformity claim." "Outbound port (planned; not implemented)" {
          tags "Contract", "Planned"
        }
        keyDestructionAuditPort = component "KeyDestructionAuditPort" "Planned local audit/outbox contract that idempotently finds or appends exactly one KEY_DESTROYED by stable operation/event identity only after the DESTROYED tombstone is durable. Separate-store reconciliation is required; exactly-once external delivery is not claimed." "Outbound port (planned; not implemented)" {
          tags "Contract", "Planned"
        }
        signingService = component "Signing Service" "Planned provider-neutral digest signing and signature verification orchestration. The implemented client-access boundary denies cryptographic use for PENDING_AUDIT and DISABLED keys before a signing-provider invocation, but no successful signing or verification path exists." "Application/domain component (planned)" {
          tags "Planned"
        }
        encryptionService = component "Encryption Service" "Planned provider-neutral plaintext encryption and ciphertext decryption orchestration. The implemented client-access boundary denies cryptographic use for PENDING_AUDIT and DISABLED keys, but no successful encryption or decryption path exists." "Application/domain component (planned)" {
          tags "Planned"
        }
        policyService = component "Policy Service" "Evaluates permitted usages, custody constraints, approvals, and operation policy before cryptographic use." "Domain component (planned)" {
          tags "Planned"
        }
        auditService = component "Audit Service" "Broader audit review, delivery, retention, and immutable archival remain planned. The implemented admission protocol uses only a restricted durable local KEY_CREATED outbox and exact matching-event query." "Application/domain component (partially implemented infrastructure boundary)" {
          tags "Partial"
        }
        keyRepository = component "Key Metadata Repository" "Planned repository boundary for future custody-independent metadata queries used by broader cryptographic orchestration. The implemented ordinary list, metadata read, disable, admission, and reconciliation paths use RecoverableKeyCustodyPort and KeyCustodyPort instead; no separate repository implementation exists." "Outbound port (planned)" {
          tags "Planned"
        }
        keyCustodyPort = component "KeyCustodyPort and RecoverableKeyCustodyPort" "Implemented provider-neutral application contracts for generation behind a custody boundary, durable metadata-transition persistence, recovery by opaque handle, and recovery of every latest committed key identity for ordinary listing. They expose opaque handles, complete metadata, and DER SubjectPublicKeyInfo without private material." "Java application outbound ports (implemented restricted slice)" {
          tags "Contract", "Implemented"
        }
        keyAuditPort = component "KeyAuditPort and KeyAuditQueryPort" "Implemented provider-neutral application contracts for recording KEY_CREATED and querying exact committed-event existence during read-only reconciliation. The event identity currently comprises type, opaque handle, supplied caller identity, and occurrence time; it is not an idempotent request/result identity." "Java application outbound ports (implemented restricted slice)" {
          tags "Contract", "Implemented"
        }
        durableLocalAuditOutboxAdapter = component "RestrictedLocalKeyAuditOutboxAdapter" "Implemented KMS infrastructure adapter that appends and forces a bounded checksummed KEY_CREATED frame in separate owner-only storage and supports exact committed-event existence checks for reconciliation. It does not deliver events, replay prior generation results, or provide immutable/WORM audit evidence." "Java 21 outbound adapter (implemented restricted outbox)" {
          tags "Adapter", "Restricted", "Implemented"
        }
        clock = component "Clock" "Injected time source used by GenerateKeyUseCase to set key metadata createdAt. The validated acceptance runtime uses a fixed Clock." "java.time.Clock (implemented dependency)" {
          tags "Contract", "Implemented"
        }
        cryptoOperationPorts = component "Provider-Neutral Signing and Encryption Contracts" "Planned KMS-owned contracts for signing and encryption operations. They expose no certificate-protocol types." "Outbound ports (planned)" {
          tags "Contract", "Planned"
        }
        plainFileKeyStoreAdapter = component "PlainFileKeyStoreAdapter" "Implemented restricted development/bootstrap custody adapter. Public construction validates explicit plaintext acknowledgement and the provider-neutral PERMITTED custody constraint before filesystem initialization. It generates EC P-256 keys, retains unencrypted PKCS#8 behind opaque handles, returns DER SubjectPublicKeyInfo without private material, publishes without replacement under strict POSIX boundaries, and maintains a checksummed latest-state recovery-index journal used by admission, listing, metadata read, and disable. It is non-compliant and not production-approved for regulated, public-trust, or qualified-CA private keys." "Java 21 outbound adapter (implemented, restricted plaintext custody)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Configuration" "REQ-KMS-PLAINTEXT-CUSTODY-001/002 fail closed before custody artifacts for missing acknowledgement or PROHIBITED selection; no server assembly or deployed startup endpoint is claimed"
            "Collision and publication" "REQ-003/004: pending and final paths are created without replacement; a final-handle collision never overwrites the existing key and retries with a fresh handle. Complete pending PKCS#8 is forced, published atomically without replacement, the pending entry is removed, and the custody directory is then forced."
            "Interrupted publication" "REQ-005: failure cleanup deletes only the same created pending-file identity; no partial final key is exposed, and an identifiable remaining pending artifact is ignored rather than treated as usable."
            "POSIX boundary" "REQ-006/007/008: the custody directory requires mode 0700 and pending, final, and recovery-index files require mode 0600, all owned by the configured effective KMS process owner; symbolic links and non-directory/non-regular paths are refused without following links; filesystems unable to enforce POSIX owner/mode semantics are refused without a weaker fallback."
            "Recovery identity" "The checksummed append-only recovery journal preserves handle, key-pair identity, SubjectPublicKeyInfo, and original metadata across restart and selects the latest complete legal record for each handle. It supports recovery by handle and recovery of all latest committed identities."
            "Lifecycle journal" "The first durable record is PENDING_AUDIT; later metadata-preserving PENDING_AUDIT-to-ENABLED and ENABLED-to-DISABLED records are the only accepted transitions. Restart ignores a trailing torn activation frame and retains the latest complete PENDING_AUDIT record without truncating or repairing the journal."
            "Custody format" "Unencrypted PKCS#8 plaintext; the recovery journal is local custody and lifecycle recovery metadata, not security audit evidence."
            "Planned ADR 0010 destruction mapping" "After durable DESTROYING and safe drain, validate the committed final handle path without following links as the expected configured-owner regular file containing the bound final PKCS#8 object; close controlled descriptors, parsed private-key objects, and capabilities; unlink without following or replacing a link; then fsync the custody directory before provider completion. Absence on retry is accepted only when bound to the same durable intent and custody history."
            "Planned destruction non-claims" "Unlink plus directory fsync claims only crash-durable logical namespace removal: no overwrite effectiveness, SSD-cell erasure, journal or copy-on-write removal, snapshot or backup deletion, media sanitization, cryptographic erase, validated zeroization, conformity, or forensic irrecoverability."
            "Limitations" "No implemented re-enable, destroy, automatic pending-key activation, quarantine, deletion, disposition, or torn-frame repair; encrypted and hardware-backed custody are absent."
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

      plainFileKeyStore = container "Plain File Key Store" "Implemented restricted development/bootstrap POSIX custody store with unencrypted PKCS#8 files and a checksummed append-only recovery-index journal. The journal durably records PENDING_AUDIT before audit persistence, later records legal ENABLED and DISABLED lifecycle transitions, and recovers the latest complete state per handle for admission, listing, metadata read, and disable. A trailing torn activation frame leaves PENDING_AUDIT authoritative and is not automatically repaired." "Local POSIX filesystem store with implemented latest-state lifecycle journal (restricted; not deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
      }

      encryptedSoftwareKeyStore = container "Encrypted Software Key Store" "Planned portable software-backed production target for encrypted-at-rest key material. Its planned status is not a production approval or compliance claim; access is exclusively through EncryptedSoftwareKeyStoreAdapter inside KMS." "Encrypted data store (planned)" {
        tags "ContainerDb", "DataStore", "Planned"
      }

      durableLocalAuditOutbox = container "Durable Local Audit Outbox" "Implemented restricted append-only local KEY_CREATED outbox, physically and logically separate from custody and recovery metadata. Admission commits an exact matching event before ENABLED, and read-only reconciliation checks committed-event existence. It does not deliver events and is not an external immutable or WORM audit archive." "Restricted local checksummed file store (implemented admission outbox; not deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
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
    kmsOperator -> keyDestruction "requests planned terminal key destruction through a future authenticated and authorized delivery adapter"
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

    consumer -> signingService "requests provider-neutral signing or verification through an exposed delivery adapter"
    consumer -> encryptionService "requests provider-neutral encryption or decryption through an exposed delivery adapter"
    kmsOperator -> policyService "configures key usage and custody policy through an exposed delivery adapter"
    complianceOfficer -> auditService "reviews key-operation evidence through an exposed delivery adapter"

    signingService -> policyService "checks signing policy"
    encryptionService -> policyService "checks encryption policy"
    signingService -> keyRepository "loads signing-key metadata and custody references"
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
    durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "appends and forces a bounded checksummed frame before reporting the event committed" "Restricted local filesystem access"
    keyClientAccess -> keyLifecycleModel "applies lifecycle usability before ordinary listing, metadata read, or cryptographic use"
    keyClientAccess -> keyCustodyPort "recovers one or all latest committed identities through RecoverableKeyCustodyPort"
    keyClientAccess -> plainFileKeyStoreAdapter "uses the selected restricted implementation through RecoverableKeyCustodyPort"
    disableKey -> keyLifecycleModel "requests the legal immutable ENABLED-to-DISABLED transition"
    disableKey -> keyCustodyPort "recovers current metadata and commits the DISABLED transition through provider-neutral custody ports"
    disableKey -> plainFileKeyStoreAdapter "uses the selected restricted implementation through RecoverableKeyCustodyPort and KeyCustodyPort"
    keyAdmissionReconciler -> keyCustodyPort "depends on the internal recovery contract for latest committed key identity and metadata"
    keyAdmissionReconciler -> plainFileKeyStoreAdapter "uses the selected restricted recovery implementation through RecoverableKeyCustodyPort"
    keyAdmissionReconciler -> durableLocalAuditOutboxAdapter "queries exact committed KEY_CREATED existence without requesting or performing lifecycle transitions"
    keyDestruction -> keyUseAdmissionCoordinator "serializes destruction, closes new use at durable intent, and drains or safely cancels earlier admissions"
    keyDestruction -> keyDestructionStatePort "persists and recovers stable forward-only destruction state and the terminal result"
    keyDestruction -> keyDestructionPort "invokes provider-scoped destruction with the stable identity"
    keyDestruction -> keyDestructionAuditPort "finds or appends one post-tombstone KEY_DESTROYED event"
    keyDestruction -> plainFileKeyStoreAdapter "uses the selected restricted provider through planned destruction state and provider ports"
    keyDestruction -> durableLocalAuditOutboxAdapter "uses the selected planned local KEY_DESTROYED implementation through KeyDestructionAuditPort"
    keyClientAccess -> keyUseAdmissionCoordinator "planned extension denies ordinary list, read, and cryptographic admission for DESTROYING and DESTROYED"
    signingService -> keyUseAdmissionCoordinator "uses the planned per-handle admission gate before provider capability acquisition"
    encryptionService -> keyUseAdmissionCoordinator "uses the planned per-handle admission gate before provider capability acquisition"
    plainFileKeyStoreAdapter -> keyDestructionStatePort "plans restricted lifecycle-journal persistence for DESTROYING and the permanent DESTROYED tombstone"
    plainFileKeyStoreAdapter -> keyDestructionPort "plans restricted idempotent PKCS#8 namespace removal within its declared custody scope"
    durableLocalAuditOutboxAdapter -> keyDestructionAuditPort "plans stable-identity KEY_DESTROYED lookup and append after the tombstone"
    encryptedSoftwareKeyStoreAdapter -> keyDestructionPort "plans idempotent destruction within its declared encrypted-software custody scope"
    pkcs11Adapter -> keyDestructionPort "plans idempotent destruction within its declared HSM custody scope"
    tpmAdapter -> keyDestructionPort "plans idempotent destruction within its declared TPM custody scope"
    signingService -> cryptoOperationPorts "uses provider-neutral signing contracts"
    encryptionService -> cryptoOperationPorts "uses provider-neutral encryption contracts"
    cryptoOperationPorts -> encryptedSoftwareKeyStoreAdapter "selects planned encrypted software custody"
    cryptoOperationPorts -> pkcs11Adapter "selects HSM custody when policy requires it"
    cryptoOperationPorts -> tpmAdapter "selects TPM custody when policy requires it"
    plainFileKeyStoreAdapter -> plainFileKeyStore "stores unencrypted PKCS#8 under opaque handles and appends checksummed latest-state lifecycle frames for restricted development/bootstrap custody" "Restricted local filesystem access"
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
      include hsm
      include tpm
      autoLayout lr
    }

    component kms "KmsComponents" "C3 KMS component view. The restricted plaintext path implements the three-phase PENDING_AUDIT -> exact matching KEY_CREATED -> ENABLED admission protocol, latest-state recovery, ordinary enabled-key listing, metadata read, durable ENABLED-to-DISABLED transition, fail-closed access denial, failure/crash handling, and read-only reconciliation. Accepted ADR 0010 terminal destruction components and contracts are shown only as planned; no destruction, idempotent destruction retry, terminal reconciliation, successful signing or verification, external immutable/WORM delivery, encrypted custody, HSM integration, or deployed server/API is implemented." {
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

    dynamic kms "KmsDurableAuditSuccessBoundary" "Implementation-evidenced REQ-KMS-PLAINTEXT-CUSTODY-010 successful ordered admission: durable PENDING_AUDIT custody -> durable exact matching KEY_CREATED outbox event -> durable ENABLED transition -> success. No external audit delivery or immutable/WORM archive is claimed. A crash after ENABLED commit but before response remains caller-ambiguous because request/result replay is not idempotent." {
      keyService -> plainFileKeyStoreAdapter "1. Requests generation and durable PENDING_AUDIT custody"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Commits key publication and the initial PENDING_AUDIT recovery frame"
      keyService -> keyAdmissionCompletion "3. Delegates the remaining admission phases for the committed pending key"
      keyAdmissionCompletion -> durableLocalAuditOutboxAdapter "4. Submits the exact KEY_CREATED event through KeyAuditPort"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "5. Appends and forces the separate matching checksummed event frame"
      keyAdmissionCompletion -> keyLifecycleModel "6. Creates the legal metadata-preserving ENABLED snapshot only after event commit"
      keyAdmissionCompletion -> plainFileKeyStoreAdapter "7. Requests durable ENABLED transition persistence"
      plainFileKeyStoreAdapter -> plainFileKeyStore "8. Appends and forces the legal ENABLED recovery-journal frame as the latest state"
      keyAdmissionCompletion -> keyService "9. Returns the successful ENABLED result only after all durable phases complete"
      autoLayout lr
    }

    dynamic kms "KmsOrdinaryKeyListingRuntime" "Implementation-evidenced ordinary key listing. The in-process use case recovers every latest committed restricted-custody identity and returns opaque handles with complete metadata only for ENABLED keys, without promising order. PENDING_AUDIT and DISABLED keys remain omitted; no inbound API, repository projection, or signing capability is implied." {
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

    dynamic kms "KmsDurableDisableAndUseDenialRuntime" "Implementation-evidenced durable disable and sign-use denial. Disable recovers an ENABLED key, creates an immutable DISABLED snapshot, and durably appends it before returning. A later acceptance-level sign attempt is denied at the common lifecycle authorization boundary before any private-key provider invocation; no Signing Service, provider call, signature, disable audit event, re-enable, or destroy behavior is claimed." {
      disableKey -> plainFileKeyStoreAdapter "1. Recovers the latest committed metadata through RecoverableKeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Resolves the latest complete lifecycle state as ENABLED"
      disableKey -> keyLifecycleModel "3. Creates the legal metadata-preserving DISABLED snapshot"
      disableKey -> plainFileKeyStoreAdapter "4. Commits the transition through KeyCustodyPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "5. Appends and forces the DISABLED recovery-journal frame"
      keyClientAccess -> plainFileKeyStoreAdapter "6. Recovers the DISABLED state for a later cryptographic-use authorization request"
      keyClientAccess -> keyLifecycleModel "7. Rejects cryptographic use with a typed denial before any private-key provider invocation"
      autoLayout lr
    }

    dynamic kms "KmsPlannedTerminalKeyDestructionRuntime" "Accepted ADR 0010 planned runtime; no Java, Gherkin, provider, reconciliation, or deployed behavior is implemented. The flow starts only after a future authenticated and authorized request. DESTROYING and DESTROYED stay absent from ordinary lists and unavailable to reads and cryptographic operations; PENDING_AUDIT is outside this flow and has no automatic deletion disposition." {
      keyDestruction -> keyUseAdmissionCoordinator "1. Serializes the permitted live handle and establishes one stable destruction operation/event identity"
      keyDestruction -> plainFileKeyStoreAdapter "2. Requests durable irreversible DESTROYING intent with that identity through TerminalKeyDestructionStatePort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "3. Appends and forces DESTROYING; this terminal intent can never transition back to a live state"
      keyDestruction -> keyUseAdmissionCoordinator "4. At the durable intent boundary closes new ordinary read and cryptographic-use admission for the handle"
      keyClientAccess -> keyUseAdmissionCoordinator "5. Omits DESTROYING from ordinary lists and denies direct read or cryptographic admission; DESTROYED will remain equally unavailable"
      keyDestruction -> keyUseAdmissionCoordinator "6. Drains every earlier admission or proves safe cancellation and closure of all usable provider capabilities"
      keyDestruction -> plainFileKeyStoreAdapter "7. Invokes provider-scoped idempotent destruction with the same stable identity through Provider-Neutral KeyDestructionPort"
      plainFileKeyStoreAdapter -> plainFileKeyStore "8. Without following links, validates the expected owner-controlled regular final PKCS#8 path, closes controlled capabilities, unlinks it, and fsyncs the custody directory"
      plainFileKeyStoreAdapter -> keyDestruction "9. Returns a non-secret receipt bounded to crash-durable logical namespace removal and the same identity"
      keyDestruction -> plainFileKeyStoreAdapter "10. Requests the permanent DESTROYED tombstone only after provider-scoped completion"
      plainFileKeyStoreAdapter -> plainFileKeyStore "11. Appends and forces the tombstone, permanently occupying the handle and preventing recovery or resurrection"
      keyDestruction -> durableLocalAuditOutboxAdapter "12. Only after the tombstone, requests idempotent append of exactly one matching KEY_DESTROYED"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "13. Appends and forces the non-secret KEY_DESTROYED frame under the stable operation/event identity"
      durableLocalAuditOutboxAdapter -> keyDestruction "14. Confirms the matching durable event, permitting the original successful result and no earlier success"
      autoLayout lr
    }

    dynamic kms "KmsPlannedTerminalKeyDestructionRecovery" "Accepted ADR 0010 planned restart and retry behavior; not implemented. Recovery preserves the closed gate and the original identity, advances DESTROYING only forward, re-establishes provider completion before a tombstone, appends a missing post-tombstone event exactly once, and replays an already completed result without repeating effects. Concrete request binding, reconciliation authorization and ownership, lifecycle/event formats, cross-store recovery, provider evidence, and crash tests remain unresolved." {
      keyDestruction -> plainFileKeyStoreAdapter "1. Recovers the latest complete DESTROYING or DESTROYED record and the original stable identity"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Replays only complete forced records; provider-path presence prevents accepting DESTROYED in restricted custody"
      keyDestruction -> keyUseAdmissionCoordinator "3. Keeps ordinary read and cryptographic-use admission closed across restart"
      keyDestruction -> plainFileKeyStoreAdapter "4. For DESTROYING, resumes drain and recognizes or repeats the same idempotent provider operation before the tombstone"
      keyDestruction -> durableLocalAuditOutboxAdapter "5. For DESTROYED, finds or appends the one matching KEY_DESTROYED; an existing event is not duplicated"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "6. Queries or durably appends by stable operation/event identity"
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
