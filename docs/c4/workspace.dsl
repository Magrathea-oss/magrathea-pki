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

      kms = container "KMS" "Foundational upstream bounded context for provider-neutral key lifecycle, signing, encryption, policy, audit, and custody selection. Standalone-capable and independent of X.509, SSH, and CVC types. REQ-KMS-KEY-LIFECYCLE-001 has an implemented restricted key-generation acceptance flow; REQ-KMS-PLAINTEXT-CUSTODY-001 and REQ-KMS-PLAINTEXT-CUSTODY-002 have implemented adapter startup-configuration validation; other KMS capabilities remain planned." "Java 21 (partially implemented; no server runtime)" {
        tags "BoundedContext", "Foundational", "Partial"
        properties {
          "Product families" "Standalone KMS; PKI+KMS"
          "Dependency rule" "Must not depend on certificate protocol types"
          "Evidence" "Implemented and acceptance-validated restricted EC P-256 key generation for REQ-KMS-KEY-LIFECYCLE-001 and fail-closed startup-configuration validation for REQ-KMS-PLAINTEXT-CUSTODY-001/002"
          "Absent capability" "No deployment, inbound server/API, authentication, durable audit, encrypted custody, HSM integration, or crash durability"
        }

        keyService = component "GenerateKeyUseCase" "Implemented application use case for REQ-KMS-KEY-LIFECYCLE-001. It coordinates provider-neutral key generation, builds ENABLED/GENERATED metadata using an injected Clock, records KEY_CREATED through KeyAuditPort, and returns only an opaque KeyHandle, DER SubjectPublicKeyInfo, and metadata." "Java 21 application component (implemented restricted generation slice)" {
          tags "Implemented"
          properties {
            "Evidence" "Commit 727aa685; validated acceptance flow for EC P-256 generation"
            "Boundary" "No inbound server/API or authentication implementation is claimed"
          }
        }
        signingService = component "Signing Service" "Coordinates provider-neutral digest signing and signature verification." "Application/domain component (planned)" {
          tags "Planned"
        }
        encryptionService = component "Encryption Service" "Coordinates provider-neutral plaintext encryption and ciphertext decryption." "Application/domain component (planned)" {
          tags "Planned"
        }
        policyService = component "Policy Service" "Evaluates permitted usages, custody constraints, approvals, and operation policy before cryptographic use." "Domain component (planned)" {
          tags "Planned"
        }
        auditService = component "Audit Service" "Planned durable audit capability; no production adapter or durable audit sink is implemented by REQ-KMS-KEY-LIFECYCLE-001." "Application/domain component (planned)" {
          tags "Planned"
        }
        keyRepository = component "Key Metadata Repository" "Persists key metadata, lifecycle state, custody references, and audit lookup data; persistence technology is undecided." "Outbound port (planned)" {
          tags "Planned"
        }
        keyCustodyPort = component "KeyCustodyPort" "Implemented provider-neutral application port for generating a key while retaining private material behind the custody boundary. It exposes KMS algorithm vocabulary and returns an opaque handle plus DER SubjectPublicKeyInfo." "Java application outbound port (implemented)" {
          tags "Contract", "Implemented"
        }
        keyAuditPort = component "KeyAuditPort" "Implemented provider-neutral application port for recording KEY_CREATED with the opaque KeyHandle and caller identity supplied to the use case. The validated adapter is test-only and in-memory; ADR 0009 plans a durable local outbox adapter behind this port." "Java application outbound port (implemented; durable adapter planned)" {
          tags "Contract", "Implemented"
        }
        durableLocalAuditOutboxAdapter = component "Durable Local Audit Outbox Adapter" "Planned KMS infrastructure adapter for REQ-KMS-PLAINTEXT-CUSTODY-010. It appends KEY_CREATED to separate durable local storage through KeyAuditPort after custody and recovery-index commit. It does not deliver events or provide immutable/WORM audit evidence." "Java outbound adapter (planned)" {
          tags "Adapter", "Planned"
        }
        clock = component "Clock" "Injected time source used by GenerateKeyUseCase to set key metadata createdAt. The validated acceptance runtime uses a fixed Clock." "java.time.Clock (implemented dependency)" {
          tags "Contract", "Implemented"
        }
        cryptoOperationPorts = component "Provider-Neutral Signing and Encryption Contracts" "Planned KMS-owned contracts for signing and encryption operations. They expose no certificate-protocol types." "Outbound ports (planned)" {
          tags "Contract", "Planned"
        }
        plainFileKeyStoreAdapter = component "PlainFileKeyStoreAdapter" "Implemented restricted development/bootstrap KeyCustodyPort adapter. Public construction requires a typed PlainFileKeyStoreConfiguration whose explicit plaintext acknowledgement and provider-neutral PlaintextPrivateKeyCustodyConstraint are validated before filesystem initialization. A missing acknowledgement or a PROHIBITED constraint throws typed PlaintextCustodyConfigurationFailure and creates no custody directory or key; PERMITTED allows this validation to continue. It generates EC P-256 keys, creates an opaque handle from exactly 16 bytes (128 bits) of CSPRNG output encoded as unpadded base64url, stores unencrypted PKCS#8 private-key bytes with owner-only permissions, and returns the public key as DER SubjectPublicKeyInfo. It is non-compliant and not production-approved for regulated, public-trust, or qualified-CA private keys." "Java 21 outbound adapter (implemented, restricted plaintext custody)" {
          tags "Adapter", "Restricted", "Implemented"
          properties {
            "Configuration evidence" "REQ-KMS-PLAINTEXT-CUSTODY-001/002; acknowledgement commits 2595f0ce and 935f2d1; constraint correction e9535d7, implementation ea6978d, and validated status 7eb1811; adapter-level validation only, with no server assembly or deployed startup endpoint"
            "Constraint boundary" "PlaintextPrivateKeyCustodyConstraint values are PERMITTED and PROHIBITED; ambiguous REGULATED, PUBLIC_TRUST_CA, and QUALIFIED_CA_KEY assurance-profile tokens were rejected"
            "Future applicability wiring" "Applicability and certification evidence and governed YAML selection of the active provider-neutral constraint remain future work"
            "Durability" "Exclusive publication and collision retry are implemented; crash durability is not claimed"
            "Custody format" "Unencrypted PKCS#8 plaintext"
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

      plainFileKeyStore = container "Plain File Key Store" "Restricted development/bootstrap filesystem directory written by PlainFileKeyStoreAdapter during acceptance execution. It contains unencrypted PKCS#8 private-key files under opaque-handle filenames. This is implementation evidence, not a deployed storage claim, and it is non-compliant and not production-approved for regulated, public-trust, or qualified-CA private keys." "Local filesystem directory (implemented in acceptance, restricted; not deployed)" {
        tags "ContainerDb", "DataStore", "Restricted", "Implemented"
      }

      encryptedSoftwareKeyStore = container "Encrypted Software Key Store" "Planned portable software-backed production target for encrypted-at-rest key material. Its planned status is not a production approval or compliance claim; access is exclusively through EncryptedSoftwareKeyStoreAdapter inside KMS." "Encrypted data store (planned)" {
        tags "ContainerDb", "DataStore", "Planned"
      }

      durableLocalAuditOutbox = container "Durable Local Audit Outbox" "Planned append-only local KEY_CREATED outbox for REQ-KMS-PLAINTEXT-CUSTODY-010, physically and logically separate from custody files and the recovery index. It is not implemented, does not deliver events, and is not an external immutable or WORM audit archive." "Local checksummed file store (planned)" {
        tags "ContainerDb", "DataStore", "Planned"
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
    durableLocalAuditOutboxAdapter -> keyAuditPort "implements the planned durable local KEY_CREATED audit contract"
    keyService -> durableLocalAuditOutboxAdapter "will invoke the selected implementation through KeyAuditPort only after custody and recovery-index commit"
    durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "will append and force a bounded checksummed frame before reporting the event committed" "Restricted local filesystem access (planned)"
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

    component kms "KmsComponents" "C3 KMS component view. REQ-KMS-KEY-LIFECYCLE-001 provides an implemented restricted generation slice through provider-neutral application ports. REQ-KMS-PLAINTEXT-CUSTODY-001/002 validate acknowledged PlainFileKeyStoreAdapter configuration and refuse the adapter when the active provider-neutral PlaintextPrivateKeyCustodyConstraint is PROHIBITED, before filesystem initialization. This is adapter startup-configuration validation, not deployed server startup behavior; other displayed capabilities remain planned. There is no implemented server assembly, inbound server/API, authentication, governed YAML constraint selection, applicability or certification evidence, durable audit, encrypted custody, HSM integration, or crash-durability claim." {
      include *
      autoLayout lr
    }

    dynamic kms "KmsRestrictedKeyGenerationRuntime" "Validated REQ-KMS-KEY-LIFECYCLE-001 application flow for explicitly selected restricted plaintext development/bootstrap custody. The flow begins inside GenerateKeyUseCase because no inbound server/API or authentication implementation is evidenced." {
      keyService -> plainFileKeyStoreAdapter "1. Invokes the explicitly selected KeyCustodyPort implementation to generate an EC P-256 key pair"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Publishes unencrypted PKCS#8 private-key bytes under an opaque-handle filename with owner-only permissions, then returns the opaque KeyHandle and DER SubjectPublicKeyInfo without private material"
      keyService -> clock "3. Reads the creation instant for ENABLED/GENERATED metadata"
      keyService -> keyAuditPort "4. Records KEY_CREATED with the handle and supplied caller identity; no durable audit sink is implemented"
      autoLayout lr
    }

    dynamic kms "PlannedKmsDurableAuditSuccessBoundary" "Planned ADR 0009 / REQ-KMS-PLAINTEXT-CUSTODY-010 success boundary; it is not implemented. Custody and its separate recovery index commit before the local audit outbox, and success is released only after both commits. REQ-KMS-PLAINTEXT-CUSTODY-011 reconciliation remains unresolved; no delivery or external immutable/WORM archive is claimed." {
      keyService -> plainFileKeyStoreAdapter "1. Requests generation through the selected provider-neutral custody contract"
      plainFileKeyStoreAdapter -> plainFileKeyStore "2. Commits custody publication and the separate recovery index before returning the generated handle"
      keyService -> clock "3. Uses the operation instant for the KEY_CREATED event"
      keyService -> durableLocalAuditOutboxAdapter "4. Submits KEY_CREATED through KeyAuditPort only after custody and recovery-index commit"
      durableLocalAuditOutboxAdapter -> durableLocalAuditOutbox "5. Appends and forces the local outbox frame before reporting it committed; only then may the use case release success"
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
