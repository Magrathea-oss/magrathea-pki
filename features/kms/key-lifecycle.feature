@kms @key-lifecycle @adr-0006 @adr-0007
Feature: KMS Key Lifecycle Management

  Business Need:
  As a KMS consumer
  I want to manage the full lifecycle of cryptographic keys
  So that keys can be generated, imported, used, and retired securely

  Rules:
  - KMS key-generation contracts are provider-neutral and do not expose custody-provider details
  - PlainFileKeyStoreAdapter is restricted to explicitly selected development and bootstrap use and makes no regulated-production compliance claim
  - Encrypted software custody remains a planned, separate adapter path and is not required for the initial restricted key-generation slice
  - A KeyHandle is opaque to KMS consumers and does not reveal where or how private key material is held
  - A generated asymmetric key returns GeneratedAsymmetricKey with mandatory DER SubjectPublicKeyInfo and never returns private key material
  - A generated AES_256 key returns GeneratedSecretKey with its opaque handle and metadata but no secret bytes, public-key bytes, or SubjectPublicKeyInfo
  - AES_256 identifies secret key material; AES_256_GCM is a separate per-operation encryption scheme
  - ENCRYPT and DECRYPT are separate intrinsic usages; no ENCRYPT_DECRYPT usage exists and neither usage implies the other
  - Generated-key metadata records the algorithm, plural allowed usages, label, ENABLED state, GENERATED origin, and createdAt timestamp
  - Successful key generation records a KEY_CREATED audit event with the caller identity and KeyHandle
  - Generation success is released only after custody and index are durable as PENDING_AUDIT, KEY_CREATED is durable, and the ENABLED transition is durable in that order
  - Destroy means terminal logical cryptographic destruction within the selected custody provider's declared scope; it does not claim irreversible physical-media erasure
  - DESTROYING and DESTROYED keys are excluded from ordinary list, read, recovery, and cryptographic-use projections
  - A DESTROYED tombstone and its opaque handle are retained internally for audit, idempotency, restart safety, and permanent handle non-reuse
  - KEY_DESTROYED is durably committed exactly once, only after provider-scoped key-material destruction and the terminal tombstone, and before success is released
  - Public keys, certificates, audit records, and minimal non-secret lifecycle metadata may be retained after private or secret key destruction

  @functional-requirement @implemented-and-validated @REQ-KMS-KEY-LIFECYCLE-001
  Scenario: Generate an EC P-256 signing key with restricted bootstrap custody
    Given caller "certificate-service" is authenticated to KMS
    And PlainFileKeyStoreAdapter is explicitly selected for a development or bootstrap environment
    And that environment makes no regulated-production custody or compliance claim
    When the caller requests key generation with:
      | algorithm | EC_P256           |
      | usages    | SIGN              |
      | label     | code-signing-key  |
    Then the KMS returns an opaque KeyHandle
    And the KMS returns the public key encoded as DER SubjectPublicKeyInfo
    And the key metadata includes:
      | algorithm | EC_P256          |
      | usages    | SIGN             |
      | label     | code-signing-key |
      | state     | ENABLED          |
      | origin    | GENERATED        |
    And the key metadata includes a createdAt timestamp
    And the KMS response does not contain private key material
    And a KEY_CREATED audit event records the KeyHandle and caller identity "certificate-service"

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0013 @REQ-KMS-KEY-LIFECYCLE-002
  Scenario: Generate an AES-256 secret key through ordered durable admission
    Given caller "data-service" is authenticated and authorized to generate a key
    And PlainFileKeyStoreAdapter is explicitly selected for a development or bootstrap environment
    And the new explicit private-and-secret-material acknowledgement is enabled independently of the existing private-key-only acknowledgement
    And the existing private-key-only acknowledgement alone is insufficient and is not reinterpreted as consent to store raw AES secret material
    And that environment makes no encrypted-custody, production-custody, HSM, regulatory, or compliance claim
    When the caller requests key generation with:
      | algorithm | AES_256            |
      | usages    | ENCRYPT,DECRYPT     |
      | label     | data-encryption-key |
    Then exactly 32 generated secret bytes are entrusted to restricted-local custody behind an opaque KeyHandle
    And one exact generated 8-byte nonce fixedField and initialNextCounter unsigned 64-bit value 0 are durably bound to that key's single restricted-local encryption context
    And the key and typed recovery-index record are durably committed in state PENDING_AUDIT
    And that recovery-index frame uses schemaVersion unsigned 16-bit value 3 and places recordType unsigned 8-bit value 0 for LIVE_OR_METADATA and then materialKind immediately after sequence
    And materialKind is the exact unsigned-32-bit-length-prefixed strict case-sensitive ASCII token "RAW_AES_256"
    And the schema-3 body stores exactly once and in order nonceFixedFieldLength unsigned 32-bit value 8, the exact generated 8-byte fixedField, and initialNextCounter unsigned 64-bit value 0 in network byte order
    And the exact 32-byte custody object uses the distinct ".aes256" suffix selected solely from validated schema 3 and materialKind RAW_AES_256
    And schema-3 ASYMMETRIC_PKCS8 remains the other exact materialKind token, uses ".pk8", and schema versions 1 and 2 remain implicit asymmetric PKCS#8 without a materialKind field
    And a durable KEY_CREATED event identifies that KeyHandle and caller "data-service"
    And the transition from PENDING_AUDIT to ENABLED is durably committed after KEY_CREATED
    And only after those outcomes occur in order does the KMS return GeneratedSecretKey containing the opaque KeyHandle and metadata:
      | algorithm | AES_256            |
      | usages    | ENCRYPT,DECRYPT     |
      | label     | data-encryption-key |
      | state     | ENABLED            |
      | origin    | GENERATED          |
    And the metadata includes the original createdAt timestamp
    And the result contains no secret bytes, public-key bytes, or SubjectPublicKeyInfo
    And the asymmetric result variant still requires SubjectPublicKeyInfo rather than using a null or empty value

  @functional-requirement @placeholder @needs-adr @REQ-KMS-KEY-LIFECYCLE-003
  Scenario: Define RSA key import before claiming import support
    Given no accepted architecture decision defines provider-neutral RSA taxonomy, accepted import formats, structural validation, plaintext-ingestion controls, authorization, audit, retry, recovery, rejection, or destruction semantics
    When an architecture decision is proposed for RSA key import
    Then it must define those contracts and their software-custody and PKCS #11 boundaries before executable import behavior is admitted
    And this placeholder claims no RSA import, HSM import, production custody, or compliance support

  @functional-requirement @implemented-and-validated @REQ-KMS-KEY-LIFECYCLE-004
  Scenario: List all keys
    Given the KMS contains keys with labels "code-signing-key", "data-encryption-key", and "imported-signing-key"
    When the client lists all keys
    Then the returned list contains 3 entries
    And each entry has a KeyHandle and metadata

  @functional-requirement @implemented-and-validated @REQ-KMS-KEY-LIFECYCLE-005
  Scenario: Read key metadata by KeyHandle
    Given a key exists with label "code-signing-key" and algorithm EC_P256
    When the client reads metadata for the key's KeyHandle
    Then the returned metadata includes:
      | algorithm | EC_P256           |
      | usages    | SIGN              |
      | label     | "code-signing-key" |
      | state     | ENABLED           |

  @functional-requirement @implemented-and-validated @REQ-KMS-KEY-LIFECYCLE-006
  Scenario: Disable a key prevents its use
    Given a key exists with label "code-signing-key" in state ENABLED
    When the client disables the key
    Then the key metadata shows state DISABLED
    And a sign operation with the disabled key is denied

  @functional-requirement @implemented-and-validated @adr-0010 @REQ-KMS-KEY-LIFECYCLE-007
  Scenario: Logically destroy a key and make its handle terminally unusable
    Given authenticated caller "kms-operator" is authorized to destroy an ENABLED key
    And the key has an opaque KeyHandle and provider-scoped custody material
    When the caller destroys the key with a stable destruction operation identity
    Then durable destruction intent closes admission of new cryptographic operations for the KeyHandle
    And the custody provider makes every key-material object addressable within its declared logical custody scope unavailable
    And a durable terminal tombstone prevents the KeyHandle from being reused or recovered as a live key
    And exactly one durable KEY_DESTROYED event identifies the KeyHandle, caller "kms-operator", and destruction operation identity
    And the KEY_DESTROYED event is committed after provider-scoped destruction and the terminal tombstone
    And destruction success is released only after the tombstone and KEY_DESTROYED event are durable
    And ordinary key listing, metadata read, and every cryptographic operation treat the KeyHandle as unavailable
    And restart preserves the same terminal unavailability and prevents recovery of the KeyHandle as a live key

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0013 @REQ-KMS-KEY-LIFECYCLE-008
  Scenario: Apply lifecycle and exhaustion boundaries to AES keys
    Given restricted-local custody contains separate AES_256 keys in ENABLED, DISABLED, DESTROYING, and nonce-exhausted conditions
    And historical MAGRAEAD version 1 envelopes exist for those keys
    When KMS evaluates AES_256_GCM operation and destruction eligibility
    Then DISABLED blocks both new ENCRYPT and new DECRYPT operations
    And DESTROYING closes admission of both new operations and drains operations admitted before that durable boundary according to ADR 0010
    And restricted-local destruction unlinks the exact 32-byte secret custody object and fsyncs its containing directory before DESTROYED is committed
    And the terminal tombstone permanently reserves the opaque KeyHandle and retains no secret key, plaintext, ciphertext, envelope, nonce, or authentication tag
    And DESTROYED makes historical envelopes for that key permanently undecryptable unless an independently governed copy exists
    And nonce exhaustion blocks only new ENCRYPT without disabling or destroying the key, resetting its counter, or blocking otherwise eligible historical DECRYPT
    And these lifecycle outcomes make no backup, restore, escrow, physical erasure, memory-zeroization, HSM, regulatory, or compliance claim
