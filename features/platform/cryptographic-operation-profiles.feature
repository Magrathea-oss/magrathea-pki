@platform @cryptographic-profile @yaml
Feature: Select cryptographic algorithms through YAML profiles

  As a PKI or KMS operator
  I want each managed cryptographic operation to use its algorithm and parameters from an admitted YAML profile
  So that changing an approved selection does not require changing application code

  Rules:
  - Profile selections are declarative and use stable algorithm identifiers in the taxonomy of the operation.
  - The applicable profile revision supplies the algorithm and any configurable cryptographic parameters. The application rejects a missing selection instead of using a built-in default.
  - Key Management owns supported key and operation capabilities. PKI owns issuer signature and subject public-key requirements and uses its Key Management contract to request cryptographic operations.
  - Deployment policy can restrict a profile selection. Admission requires support for the selected algorithm and parameters at the operation boundary.

  @functional-requirement @partial @req-platform-crypto-profile-001 @issuer-profile-admission
  Scenario: Use the signature suite selected by the issuing CA's YAML profile
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    When the operator issues a certificate under that profile
    Then the certificate carries the algorithm identifier and parameters selected by the profile
    And the certificate signature verifies against the actual issuing CA public key
    And the issuance evidence identifies the exact profile used
    And the issuance receipt identifies the active deployment policy and evaluation time

  @functional-requirement @partial @req-platform-crypto-profile-001 @issuer-profile-admission
  Scenario: Refuse issuance when the managed issuer has no YAML profile
    Given a usable managed CA key has no admitted YAML issuer profile
    When the operator requests a self-issued CA certificate
    Then issuance rejects the missing YAML issuer profile
    And the signing provider has not been called

  @functional-requirement @partial @req-platform-crypto-profile-001
  Scenario Outline: Reject issuance without an admissible algorithm selection
    Given a CA's YAML profile has <selection>
    When an operator requests issuance under that profile
    Then the operation is rejected with a reason identifying the invalid selection
    And no signing provider is invoked and no certificate is issued

    @issuer-profile-admission
    Examples: Profile document admission
      | selection                          |
      | no issuer signature suite          |
      | an unknown issuer signature suite  |
      | a duplicate issuer signature suite |
      | a nested issuer signature suite    |

    Examples: Operation admission
      | selection                                          |
      | a signature suite rejected by active policy         |
      | a signature suite incompatible with the issuer key |

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-content-profile
  Scenario: Use a YAML profile for original-content signing and verification
    Given the service admits the following YAML content profile for a compatible managed key:
      """
      schemaVersion: kms-content-signing-v1
      signatureAlgorithm: SHA_256_WITH_ECDSA
      operations: [SIGN_CONTENT, VERIFY_CONTENT]
      """
    When the authenticated operator signs content using that profile through the KMS API
    Then an independent verifier accepts the signature for the original content and managed key
    And the signing receipt identifies the exact YAML profile revision
    When the authenticated operator verifies the original and modified content through the KMS API
    Then the service verifies the original content and rejects the modification using that profile revision

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-content-profile
  Scenario: Refuse content signing when the key has no admitted YAML profile
    Given a usable managed signing key has no selected YAML content profile
    When the authenticated operator requests content signing through the KMS API
    Then the KMS API refuses the operation because the profile is unavailable
    And no signing provider was called

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-content-profile
  Scenario Outline: Refuse unsafe profile selection before content cryptography
    Given the content operation has <condition>
    When a client requests <operation> through the KMS API
    Then the KMS API responds with refusal <status> and code <code>
    And neither content provider was called

    Examples:
      | condition                          | operation      | status | code                    |
      | an unbound revision                | signing        | 422    | PROFILE_UNAVAILABLE     |
      | an unbound revision                | verification   | 422    | PROFILE_UNAVAILABLE     |
      | a verification-only profile       | signing        | 403    | OPERATION_NOT_PERMITTED |
      | a signing-only profile             | verification   | 403    | OPERATION_NOT_PERMITTED |
      | a deployment policy denial        | signing        | 403    | PROFILE_DENIED          |
      | a deployment policy denial        | verification   | 403    | PROFILE_DENIED          |
      | no principal                       | signing        | 401    | none                    |
      | no principal                       | verification   | 401    | none                    |

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-content-profile
  Scenario Outline: Refuse malformed content profile documents at admission
    Given the candidate content profile has <defect>
    When the deployment attempts to admit that profile
    Then the content profile document is rejected
    And neither content provider was called

    Examples:
      | defect                         |
      | an unknown suite               |
      | a missing suite                |
      | a duplicate operation          |
      | a prehashed signing operation  |

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-aes-profile
  Scenario: Refuse AES operations when the managed key has no admitted YAML profile
    Given a managed AES key is authorized by the active key policy
    When the client requests AES encryption and decryption without a configured profile
    Then AES refuses both operations before reserving a nonce, invoking a provider, or committing terminal audit

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-aes-profile @kms-aes-profile-positive
  Scenario: Use a YAML profile for AES encryption and decryption
    Given a managed AES key is authorized by the active key policy
    And the key has the following selected AES profile:
      """
      schemaVersion: kms-content-encryption-v1
      encryptionScheme: AES_256_GCM
      operations: [ENCRYPT, DECRYPT]
      """
    When the client encrypts and decrypts using the selected AES profile
    Then the resulting envelope and plaintext carry receipts identifying that exact AES profile
    And the existing AES nonce and terminal audit boundaries apply to the profiled operations

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-aes-profile
  Scenario Outline: Refuse unsafe AES profile selections before cryptography
    Given a managed AES key is authorized by the active key policy
    And the AES profile selection has <condition>
    When the client submits the bound AES profile request
    Then the AES profile operation is refused with <reason>
    And there is no AES nonce reservation, provider invocation, terminal audit, or output

    Examples:
      | condition                          | reason                 |
      | a stale revision pin               | PROFILE_UNAVAILABLE    |
      | a decryption-only profile         | OPERATION_NOT_PERMITTED |
      | an unknown scheme                  | INVALID_DOCUMENT       |
      | an extra parameter                 | INVALID_DOCUMENT       |
      | a duplicate operation              | INVALID_DOCUMENT       |
      | an empty operation set             | INVALID_DOCUMENT       |

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-aes-profile
  Scenario: Honor the active KMS policy even when the AES profile permits encryption
    Given a managed AES key is authorized by the active key policy
    And the key has the following selected AES profile:
      """
      schemaVersion: kms-content-encryption-v1
      encryptionScheme: AES_256_GCM
      operations: [ENCRYPT]
      """
    When the active policy denies encryption and the client requests encryption using the selected profile
    Then the configured denial is committed before refusal
    And there is no AES nonce reservation, provider invocation, terminal audit, or output

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-prehashed-profile
  Scenario: Refuse prehashed signing when the key has no admitted YAML profile
    Given a managed KMS key can sign a SHA-256 digest
    When the authenticated client requests prehashed signing without a selected profile
    Then prehashed signing refuses the missing profile before reaching the provider

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-prehashed-profile @kms-prehashed-profile-additional
  Scenario: Sign an external digest according to its selected YAML profile
    Given a managed KMS key can sign a SHA-256 digest
    And the key has the following selected prehashed signing profile:
      """
      schemaVersion: kms-prehashed-signing-v1
      signatureAlgorithm: SHA_256_WITH_ECDSA
      digestAlgorithm: SHA_256
      """
    When the authenticated client requests prehashed signing using the selected revision
    Then the returned signature verifies the exact digest without hashing it again
    And the prehashed signing receipt identifies the exact YAML revision

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-prehashed-profile @kms-prehashed-profile-additional
  Scenario Outline: Refuse unsafe prehashed selections before provider use
    Given a managed KMS key can sign a SHA-256 digest
    And the prehashed selection has <condition>
    When the authenticated client requests prehashed signing with that selection
    Then prehashed signing is refused with <reason> and the provider is untouched

    Examples:
      | condition                         | reason                  |
      | an unapproved caller              | PROFILE_DENIED          |
      | a stale revision pin              | PROFILE_UNAVAILABLE     |
      | an unrecognized signature suite    | INVALID_DOCUMENT        |
      | an unrecognized digest algorithm   | INVALID_DOCUMENT        |
      | an absent digest algorithm         | INVALID_DOCUMENT        |
      | a digest of the wrong length       | INVALID_DIGEST_LENGTH   |
      | an incompatible key                | INCOMPATIBLE_KEY        |

  @functional-requirement @partial @req-platform-crypto-profile-001 @issuer-profile-admission
  Scenario Outline: Refuse certificate issuance under an unavailable or denying deployment policy
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    And the issuer's deployment policy is <activePolicy>
    When the operator issues a certificate under that profile
    Then PKI rejects the issuer signing selection with <reason>
    And no signing provider is invoked and no certificate is issued

    Examples:
      | activePolicy                              | reason             |
      | unavailable                               | POLICY_UNAVAILABLE |
      | unreadable                                | POLICY_UNAVAILABLE |
      | active for a different profile revision    | PROFILE_DENIED     |

  @functional-requirement @partial @req-platform-crypto-profile-001 @issuer-profile-admission
  Scenario: Reject an incompatible managed issuer signing key before provider use
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    And Key Management reports an RSA issuer signing key instead of an EC key
    When the operator issues a certificate under that profile
    Then PKI rejects the issuer signing selection with INCOMPATIBLE_KEY
    And no signing provider is invoked and no certificate is issued

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-audited-profile
  Scenario: Refuse managed audited signing without an admitted content profile
    Given caller identity "certificate-service" is supplied by the trusted inbound application context
    And SigningOperationId "c2lnbmluZy1vcC0wMDAwMQ" identifies this logical signing command
    And an ENABLED key exists with algorithm EC_P256 and usage SIGN
    And a new durable local audit outbox and a new encrypted signing-result journal
    When the operator submits the managed audited request without a selected profile
    Then audited signing refuses the missing profile before journal reservation, audit, or provider use

  @functional-requirement @partial @req-platform-crypto-profile-001 @kms-audited-profile
  Scenario: Keep audited signing replay and recovery bound to the exact YAML revision
    Given caller identity "certificate-service" is supplied by the trusted inbound application context
    And SigningOperationId "c2lnbmluZy1vcC0wMDAwMQ" identifies this logical signing command
    And an ENABLED key exists with algorithm EC_P256 and usage SIGN
    And a new durable local audit outbox and a new encrypted signing-result journal
    And the key has the following profile selected for audited content signing:
      """
      schemaVersion: kms-content-signing-v1
      signatureAlgorithm: SHA_256_WITH_ECDSA
      operations: [SIGN_CONTENT]
      """
    When the operator signs with the selected profile and reopens the durable signing stores
    Then replay and recovery return the exact signature with the original profile revision
    When the configured YAML changes to another revision with the same signature suite
    Then replay and recovery cannot rebind the operation or invoke the signing provider again
