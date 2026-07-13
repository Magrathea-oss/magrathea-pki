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
  - A generated asymmetric key returns its public key as DER SubjectPublicKeyInfo but never returns its private key
  - Generated-key metadata records the algorithm, plural allowed usages, label, ENABLED state, GENERATED origin, and createdAt timestamp
  - Successful key generation records a KEY_CREATED audit event with the caller identity and KeyHandle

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

  @functional-requirement @not-implemented @needs-review @REQ-KMS-KEY-LIFECYCLE-002
  Scenario: Generate an encryption key
    Given a KMS client requests key generation
    When the client generates a key with:
      | algorithm | AES_256_GCM       |
      | usage     | ENCRYPT_DECRYPT   |
      | label     | "data-encryption-key" |
    Then the KMS returns a KeyHandle
    And the key metadata includes:
      | algorithm | AES_256_GCM       |
      | usage     | ENCRYPT_DECRYPT   |
      | label     | "data-encryption-key" |
      | state     | ENABLED           |

  @functional-requirement @not-implemented @needs-review @REQ-KMS-KEY-LIFECYCLE-003
  Scenario: Import an existing key
    Given the client holds an existing key material for algorithm RSA_2048 with usage SIGN
    When the client imports the key material with label "imported-signing-key"
    Then the KMS returns a KeyHandle
    And the key metadata includes:
      | algorithm | RSA_2048          |
      | usage     | SIGN              |
      | label     | "imported-signing-key" |
      | state     | ENABLED           |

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

  @functional-requirement @not-implemented @REQ-KMS-KEY-LIFECYCLE-007
  Scenario: Destroy a key removes it permanently
    Given a key exists with label "code-signing-key" and KeyHandle
    When the client destroys the key
    Then the key metadata is no longer accessible
    And the KeyHandle is invalid for any operation
