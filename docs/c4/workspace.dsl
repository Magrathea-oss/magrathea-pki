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

      kms = container "KMS" "Foundational upstream bounded context for provider-neutral key lifecycle, signing, encryption, policy, audit, and custody selection. Standalone-capable and independent of X.509, SSH, and CVC types. REQ-KMS-KEY-LIFECYCLE-001 and restricted plaintext custody REQ-KMS-PLAINTEXT-CUSTODY-001 through -010 are implemented and acceptance-validated; other KMS capabilities remain planned." "Java 21 (partially implemented; no server runtime)" {
        tags "BoundedContext", "Foundational", "Partial"
        properties {
          "Product families" "Standalone KMS; PKI+KMS"
          "Dependency rule" "Must not depend on certificate protocol types"
          "Evidence" "Restricted EC P-256 generation, fail-closed custody selection, collision-safe POSIX publication, restart recovery, and the durable local KEY_CREATED outbox are implemented and acceptance-validated through REQ-KMS-PLAINTEXT-CUSTODY-010. This implementation-informed two-stage behavior is partial against the approved three-phase admission protocol."
          "Current success ordering" "REQ-KMS-PLAINTEXT-CUSTODY-010 currently implements custody/recovery-index commit -> outbox commit -> success; that ordering is not sufficient to implement fail-closed key admission."
          "Approved admission protocol" "REQ-KMS-PLAINTEXT-CUSTODY-011 is human-approved but not implemented: durable recovery-index PENDING_AUDIT commit -> durable matching KEY_CREATED outbox commit -> durable recovery-index ENABLED transition -> release success."
          "Fail-closed pending state" "PENDING_AUDIT survives restart, is omitted from ordinary lists, and denies direct client reads and every cryptographic operation. Internal reconciliation is read-only and exposes only the PENDING_AUDIT identity plus whether a matching outbox event exists; it never requests or performs an ENABLED transition. Startup performs no automatic activation, quarantine, or deletion."
          "Future disposition" "QUARANTINED is reserved for a future operator/security disposition and is never inferred automatically. Request identity, event identity, and idempotency remain future decisions for an ambiguous crash after ENABLED commit but before the response."
          "Absent capability" "No deployment, inbound server/API, authentication adapter, external audit delivery, immutable/WORM archive, encrypted custody, HSM integration, or implemented REQ-KMS-PLAINTEXT-CUSTODY-011 admission/reconciliation behavior"
        }

        keyService = component "GenerateKeyUseCase" "Implemented application use case for REQ-KMS-KEY-LIFECYCLE-001 and REQ-KMS-PLAINTEXT-CUSTODY-010. It currently builds ENABLED/GENERATED metadata and coordinates custody commit -> KEY_CREATED outbox commit -> success. That implementation-informed two-stage behavior is partial. The approved, not-yet-implemented REQ-KMS-PLAINTEXT-CUSTODY-011 design instead persists PENDING_AUDIT, commits a matching event, durably transitions to ENABLED, and only then releases the opaque handle, public key, and metadata." "Java 21 application component (implemented slice; planned three-phase admission)" {
          tags "Partial"
          properties {
            "Evidence" "Restricted EC P-256 generation and the current two-stage success ordering are implemented and validated"
            "Admission status" "REQ-011 three-phase admission is approved but not implemented; current generation starts at ENABLED and therefore does not satisfy the approved fail-closed lifecycle."
            "Boundary" "Caller identity is supplied to the use case; no inbound server/API or authentication adapter is claimed"
          }
        }
        keyAdmissionReconciler = component "Key Admission Reconciler" "Planned internal-only, read-only REQ-KMS-PLAINTEXT-CUSTODY-011 recovery component. It exposes only each restart-preserved PENDING_AUDIT identity plus whether a matching durable KEY_CREATED outbox event exists. It never requests or performs an ENABLED transition and is not a client read path. The normal in-flight GenerateKeyUseCase performs the durable ENABLED transition after outbox commit. Startup performs no automatic activation, quarantine, or deletion; QUARANTINED remains a future operator/security disposition." "Java application component (approved design; not implemented)" {
          tags "Planned"
        }
        signingService = component "Signing Service" "Coordinates provider-neutral digest signing and signature verification. The approved fail-closed admission design denies every cryptographic operation while a key is PENDING_AUDIT; this behavior is not implemented." "Application/domain component (planned)" {
          tags "Planned"
        }
        encryptionService = component "Encryption Service" "Coordinates provider-neutral plaintext encryption and ciphertext decryption. The approved fail-closed admission design denies every cryptographic operation while a key is PENDING_AUDIT; this behavior is not implemented." "Application/domain component (planned)" {
          tags "Planned"
        }
        policyService = component "Policy Service" "Evaluates permitted usages, custody constraints, approvals, and operation policy before cryptographic use." "Domain component (planned)" {
          tags "Planned"
        }
        auditService = component "Audit Service" "Broader audit review, delivery, retention, and immutable archival remain planned. REQ-KMS-PLAINTEXT-CUSTODY-010 implements only a restricted durable local KEY_CREATED outbox success boundary." "Application/domain component (partially implemented infrastructure boundary)" {
          tags "Partial"
        }
        keyRepository = component "Key Metadata Repository" "Planned general metadata persistence boundary. Under approved REQ-011 semantics, ordinary lists and direct client reads must exclude PENDING_AUDIT; internal reconciliation is a distinct path. Persistence technology is undecided and these admission filters are not implemented." "Outbound port (planned)" {
          tags "Planned"
        }
        keyCustodyPort = component "KeyCustodyPort" "Implemented provider-neutral application port for generating a key while retaining private material behind the custody boundary. It exposes KMS algorithm vocabulary and returns an opaque handle plus DER SubjectPublicKeyInfo." "Java application outbound port (implemented)" {
          tags "Contract", "Implemented"
        }
        keyAuditPort = component "KeyAuditPort" "Implemented provider-neutral application port for recording KEY_CREATED with the opaque KeyHandle and caller identity supplied to the use case. REQ-KMS-PLAINTEXT-CUSTODY-010 has an implemented durable local outbox adapter behind this port." "Java application outbound port (implemented)" {
          tags "Contract", "Implemented"
        }
        durableLocalAuditOutboxAdapter = component "RestrictedLocalKeyAuditOutboxAdapter" "Implemented KMS infrastructure adapter for REQ-KMS-PLAINTEXT-CUSTODY-010. It appends and forces a bounded checksummed KEY_CREATED frame in separate owner-only storage. Approved REQ-011 will require a durable event matching the PENDING_AUDIT admission record plus an internal matching-event existence check before reconciliation; those extensions are not implemented. It does not deliver events or provide immutable/WORM audit evidence." "Java 21 outbound adapter (implemented outbox; planned admission matching)" {
          tags "Adapter", "Restricted", "Implemented"
        }
        clock = component "Clock" "Injected time source used by GenerateKeyUseCase to set key metadata createdAt. The validated acceptance runtime uses a fixed Clock." "java.time.Clock (implemented dependency)" {
          tags "Contract", "Implemented"
        }
        cryptoOperationPorts = component "Provider-Neutral Signing and Encryption Contracts" "Planned KMS-owned contracts for signing and encryption operations. They expose no certificate-protocol types." "Outbound ports (planned)" {
          tags "Contract", "Planned"
        }
        plainFileKeyStoreAdapter = component "PlainFileKeyStoreAdapter" "Implemented restricted development/bootstrap KeyCustodyPort adapter. Public construction validates explicit plaintext acknowledgement and the provider-neutral PERMITTED custody constraint before filesystem initialization. It generates EC P-256 keys, retains unencrypted PKCS#8 behind opaque handles, and returns DER SubjectPublicKeyInfo without private material. REQ-KMS-PLAINTEXT-CUSTODY-003 through -009 implement collision-safe no-overwrite publication, ordered POSIX durability, interrupted-pending cleanup and refusal, strict owner/mode and path-type enforcement, non-POSIX refusal, and checksummed restart recovery. It is non-compliant and not production-approved for regulated, public-trust, or qualified-CA private keys." "Java 21 outbound adapter (implemented, restricted plaintext custody)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Configuration" "REQ-KMS-PLAINTEXT-CUSTODY-001/002 fail closed before custody artifacts for missing acknowledgement or PROHIBITED selection; no server assembly or deployed startup endpoint is claimed"
            "Collision and publication" "REQ-003/004: pending and final paths are created without replacement; a final-handle collision never overwrites the existing key and retries with a fresh handle. Complete pending PKCS#8 is forced, published atomically without replacement, the pending entry is removed, and the custody directory is then forced."
            "Interrupted publication" "REQ-005: failure cleanup deletes only the same created pending-file identity; no partial final key is exposed, and an identifiable remaining pending artifact is ignored rather than treated as usable."
            "POSIX boundary" "REQ-006/007/008: the custody directory requires mode 0700 and pending, final, and recovery-index files require mode 0600, all owned by the configured effective KMS process owner; symbolic links and non-directory/non-regular paths are refused without following links; filesystems unable to enforce POSIX owner/mode semantics are refused without a weaker fallback."
            "Recovery identity" "REQ-009 currently appends and forces a checksummed recovery-index record and preserves handle, key-pair identity, and original metadata across restart."
            "Planned admission journal" "Approved REQ-011 will durably record PENDING_AUDIT first and ENABLED only after the matching KEY_CREATED event commit. Restart preserves PENDING_AUDIT without exposing or automatically changing it; lifecycle-transition records and reconciliation checks are not implemented."
            "Custody format" "Unencrypted PKCS#8 plaintext; recovery index is local recovery and planned admission metadata, not security audit evidence"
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

      plainFileKeyStore = container "Plain File Key Store" "Implemented restricted development/bootstrap POSIX custody store with a separate checksummed recovery index. Approved REQ-011 extends that index into a durable admission journal: PENDING_AUDIT commit before the outbox, then ENABLED commit after a matching KEY_CREATED event. PENDING_AUDIT must survive restart while remaining absent from ordinary lists and unavailable to direct client reads or cryptographic use. Lifecycle transitions and reconciliation are not implemented; startup must not activate, quarantine, or delete pending records automatically." "Local POSIX filesystem store with implemented recovery index and planned admission states (restricted; not deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
      }

      encryptedSoftwareKeyStore = container "Encrypted Software Key Store" "Planned portable software-backed production target for encrypted-at-rest key material. Its planned status is not a production approval or compliance claim; access is exclusively through EncryptedSoftwareKeyStoreAdapter inside KMS." "Encrypted data store (planned)" {
        tags "ContainerDb", "DataStore", "Planned"
      }

      durableLocalAuditOutbox = container "Durable Local Audit Outbox" "Implemented restricted append-only local KEY_CREATED outbox for REQ-KMS-PLAINTEXT-CUSTODY-010, physically and logically separate from custody and recovery metadata. Approved REQ-011 requires the committed event to match its PENDING_AUDIT admission record and permits read-only internal reconciliation to report only whether that matching event exists; matching lookup/identity semantics are not implemented. It does not deliver events and is not an external immutable or WORM audit archive." "Restricted local checksummed file store (implemented outbox; planned admission matching; not deployed)" {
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
    plainFileKeyStoreAdapter -> keyCustodyPort "implements the restricted bootstrap/development custody contract"
    keyService -> plainFileKeyStoreAdapter "invokes the explicitly selected implementation through KeyCustodyPort"
    keyService -> clock "obtains the metadata creation instant"
    keyService -> keyAuditPort "records KEY_CREATED after successful custody through the provider-neutral audit contract"
    durableLocalAuditOutboxAdapter -> keyAuditPort "implements the durable local KEY_CREATED audit contract"
    keyService -> durableLocalAuditOutboxAdapter "currently invokes KeyAuditPort after custody commit; approved REQ-011 will invoke it only after durable PENDING_AUDIT commit and require a matching KEY_CREATED event"
    durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "appends and forces a bounded checksummed frame before reporting the event committed" "Restricted local filesystem access"
    keyAdmissionReconciler -> plainFileKeyStoreAdapter "uses a planned internal-only read-only path that exposes only PENDING_AUDIT identity"
    keyAdmissionReconciler -> durableLocalAuditOutboxAdapter "queries whether a durable matching KEY_CREATED event exists without requesting or performing lifecycle transitions"
    signingService -> cryptoOperationPorts "uses provider-neutral signing contracts"
    encryptionService -> cryptoOperationPorts "uses provider-neutral encryption contracts"
    cryptoOperationPorts -> encryptedSoftwareKeyStoreAdapter "selects planned encrypted software custody"
    cryptoOperationPorts -> pkcs11Adapter "selects HSM custody when policy requires it"
    cryptoOperationPorts -> tpmAdapter "selects TPM custody when policy requires it"
    plainFileKeyStoreAdapter -> plainFileKeyStore "stores unencrypted PKCS#8 private-key bytes under opaque-handle filenames for development/bootstrap only" "Restricted local filesystem access"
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

    component kms "KmsComponents" "C3 KMS component view. Requirements through REQ-KMS-PLAINTEXT-CUSTODY-010 provide implemented, acceptance-validated recovery and local-outbox evidence, but their custody commit -> outbox commit -> success sequence is only a partial implementation-informed baseline. Human-approved REQ-011 is not implemented and requires durable PENDING_AUDIT -> matching KEY_CREATED -> durable ENABLED -> success, fail-closed pending visibility/use, and internal-only read-only reconciliation. There is no deployed server/API, authentication adapter, external immutable/WORM audit archive, encrypted custody, or HSM integration claim." {
      include *
      autoLayout lr
    }

    dynamic kms "KmsRestrictedKeyGenerationRuntime" "Validated restricted plaintext generation and custody flow for REQ-KMS-KEY-LIFECYCLE-001 and REQ-KMS-PLAINTEXT-CUSTODY-003 through -009. Startup also fail-closes under REQ-001/002. The flow begins inside GenerateKeyUseCase because no inbound server/API or authentication adapter is evidenced." {
      keyService -> clock "1. Reads the creation instant for the currently implemented ENABLED/GENERATED metadata"
      keyService -> plainFileKeyStoreAdapter "2. Requests EC P-256 generation through the explicitly selected KeyCustodyPort implementation"
      plainFileKeyStoreAdapter -> plainFileKeyStore "3. Exclusively writes and forces an owner-only pending PKCS#8 file; collisions do not overwrite and retry with a fresh opaque handle"
      plainFileKeyStoreAdapter -> plainFileKeyStore "4. Publishes the complete final key without replacement, removes the matching pending entry, and forces the custody directory"
      plainFileKeyStoreAdapter -> plainFileKeyStore "5. Appends and forces a checksummed recovery-index record; only committed records preserve handle, key-pair identity, and original metadata across restart"
      autoLayout lr
    }

    dynamic kms "KmsDurableAuditSuccessBoundary" "Current implemented REQ-KMS-PLAINTEXT-CUSTODY-010 baseline: custody/recovery-index commit -> outbox commit -> success. This two-stage behavior remains useful implementation evidence but is partial and is not sufficient for the approved fail-closed REQ-011 admission protocol. No audit delivery or external immutable/WORM archive is claimed." {
      keyService -> plainFileKeyStoreAdapter "1. Requests generation through the selected provider-neutral custody contract"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Commits final custody publication and the current checksummed recovery record as ENABLED"
      keyService -> durableLocalAuditOutboxAdapter "3. Submits KEY_CREATED with the same handle and supplied caller only after custody commit"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "4. Appends and forces the separate checksummed local outbox frame"
      durableLocalAuditOutboxAdapter -> keyService "5. Reports outbox commit; the current use case releases success without a later lifecycle commit"
      autoLayout lr
    }

    dynamic kms "PlannedKmsFailClosedKeyAdmission" "Human-approved REQ-KMS-PLAINTEXT-CUSTODY-011 protocol; not implemented. Crash before PENDING_AUDIT commit admits nothing. A crash after PENDING_AUDIT but before matching outbox commit preserves a hidden, unusable pending record. A crash after matching outbox commit but before ENABLED preserves PENDING_AUDIT; read-only internal reconciliation reports only its identity and matching-event existence and never requests or performs the transition. During normal in-flight generation, GenerateKeyUseCase performs the durable ENABLED transition after outbox commit. A crash after ENABLED commit but before response leaves an ambiguous caller outcome, requiring future request IDs, event IDs, and idempotency semantics. No crash path automatically activates, quarantines, or deletes a key; QUARANTINED is a future operator/security disposition." {
      keyService -> plainFileKeyStoreAdapter "1. Durably commits recovery-index PENDING_AUDIT; ordinary lists, direct reads, and all cryptographic operations must deny the key"
      keyService -> durableLocalAuditOutboxAdapter "2. Submits KEY_CREATED only after PENDING_AUDIT commit and binds it to the same admission"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "3. Durably commits the matching KEY_CREATED event"
      keyService -> plainFileKeyStoreAdapter "4. Durably transitions the recovery index from PENDING_AUDIT to ENABLED only after event commit"
      plainFileKeyStoreAdapter -> keyService "5. Reports ENABLED commit; only then may the use case release success"
      autoLayout lr
    }

    dynamic kms "PlannedKmsPendingAdmissionReconciliation" "Approved internal-only, read-only REQ-011 restart behavior; not implemented. Restart preserves PENDING_AUDIT and reconciliation exposes only each pending identity plus whether a matching durable outbox event exists. It never requests or performs an ENABLED transition. Missing or matching events both leave the record pending and denied; startup performs no automatic activation, quarantine, or deletion. QUARANTINED remains a future operator/security decision." {
      keyAdmissionReconciler -> plainFileKeyStoreAdapter "1. Reads only the identity of restart-preserved PENDING_AUDIT records omitted from ordinary client queries"
      keyAdmissionReconciler -> durableLocalAuditOutboxAdapter "2. Checks durable existence of the event matching each pending identity"
      durableLocalAuditOutboxAdapter -> keyAdmissionReconciler "3. Reports only matching-event existence or absence; reconciliation performs no lifecycle transition"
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
