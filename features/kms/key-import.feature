@kms @key-import @uc-kms-key-import
Feature: KMS key import — asymmetric private keys in PKCS#8 encoding

  Business Need:
  As a KMS consumer
  I want to import existing asymmetric private keys into KMS custody
  So that externally generated key pairs can be managed under the same provider-neutral lifecycle

  Rules:
  - Key import belongs to `UC-KMS-KEY-IMPORT`
  - Imported keys must be PKCS#8 PrivateKeyInfo or EncryptedPrivateKeyInfo (unwrapped before ingestion)
  - Import supports PEM and DER encodings
  - Supported algorithms are RSA (2048, 4096) and EC (P-256, P-384, P-521)
  - Unsupported key algorithms are rejected with a typed error
  - Malformed PEM/DER structure is rejected with a typed error
  - An imported key is available with lifecycle state ENABLED and the usages specified at import time
  - Imported key metadata records the algorithm, usages, label, ENABLED state, IMPORTED origin, and createdAt timestamp
  - Successful key import records a KEY_IMPORTED audit event with the caller identity and KeyHandle
  - All error paths fail with a typed reason and no key is imported

  @functional-requirement @implemented-and-validated @req-kms-key-import-001
  Scenario: Import an RSA-2048 private key as a PEM-encoded PKCS#8
    Given a PEM-encoded PKCS#8 RSA-2048 private key exists with label "rsa-2048-key"
    And the PEM has a BEGIN PRIVATE KEY header and END PRIVATE KEY footer
    When the caller "certificate-service" requests import of the RSA-2048 key with usages SIGN and VERIFY_SIGNATURE
    Then the KMS returns an opaque KeyHandle
    And the key metadata includes:
      | algorithm | RSA_2048       |
      | usages    | SIGN, VERIFY_SIGNATURE |
      | label     | rsa-2048-key   |
      | state     | ENABLED        |
      | origin    | IMPORTED       |
    And the key metadata includes a createdAt timestamp
    And a KEY_IMPORTED audit event records the KeyHandle and caller identity "certificate-service"

  @functional-requirement @implemented-and-validated @req-kms-key-import-002
  Scenario: Import an RSA-4096 private key as a DER-encoded PKCS#8
    Given a DER-encoded PKCS#8 RSA-4096 private key exists with label "rsa-4096-key"
    And the DER encoding is valid PKCS#8 PrivateKeyInfo
    When the caller "code-signing-service" requests import of the RSA-4096 key with usages SIGN and VERIFY_SIGNATURE
    Then the KMS returns an opaque KeyHandle
    And the key metadata includes:
      | algorithm | RSA_4096       |
      | usages    | SIGN, VERIFY_SIGNATURE |
      | label     | rsa-4096-key   |
      | state     | ENABLED        |
      | origin    | IMPORTED       |
    And the key metadata includes a createdAt timestamp
    And a KEY_IMPORTED audit event records the KeyHandle and caller identity "code-signing-service"

  @functional-requirement @implemented-and-validated @req-kms-key-import-003
  Scenario: Import an EC P-256 private key as a PEM-encoded PKCS#8
    Given a PEM-encoded PKCS#8 EC P-256 private key exists with label "ec-p256-key"
    And the PEM has a BEGIN PRIVATE KEY header and END PRIVATE KEY footer
    When the caller "tls-service" requests import of the EC P-256 key with usages SIGN and VERIFY_SIGNATURE
    Then the KMS returns an opaque KeyHandle
    And the key metadata includes:
      | algorithm | EC_P256        |
      | usages    | SIGN, VERIFY_SIGNATURE |
      | label     | ec-p256-key    |
      | state     | ENABLED        |
      | origin    | IMPORTED       |
    And the key metadata includes a createdAt timestamp
    And a KEY_IMPORTED audit event records the KeyHandle and caller identity "tls-service"

  @functional-requirement @implemented-and-validated @req-kms-key-import-004
  Scenario: Reject import with unsupported key algorithm
    Given a PEM-encoded PKCS#8 private key exists with algorithm DSA_2048
    When the caller "certificate-service" requests import of the DSA_2048 key
    Then the import fails with a typed reason "UNSUPPORTED_KEY_ALGORITHM"
    And no key is imported
    And no audit event is recorded for the import attempt

  @functional-requirement @implemented-and-validated @req-kms-key-import-005
  Scenario: Reject import with malformed PEM/DER structure
    Given a PEM-encoded PKCS#8 private key with a corrupted base64 body
    When the caller "certificate-service" requests import of the key
    Then the import fails with a typed reason "MALFORMED_KEY_STRUCTURE"
    And no key is imported

    Given a DER-encoded PKCS#8 private key with truncated content
    When the caller "certificate-service" requests import of the key
    Then the import fails with a typed reason "MALFORMED_KEY_STRUCTURE"
    And no key is imported

  @functional-requirement @implemented-and-validated @req-kms-key-import-006
  Scenario: Imported key is available with ENABLED lifecycle state and correct usages
    Given an RSA-2048 private key has been imported with label "rsa-2048-key" and usages SIGN and VERIFY_SIGNATURE
    When the caller "certificate-service" requests the key by its KeyHandle
    Then the key lifecycle state is ENABLED
    And the key usages include SIGN
    And the key usages include VERIFY_SIGNATURE
    And the key origin is IMPORTED
    And the public key can be extracted as DER SubjectPublicKeyInfo
    And the KMS response does not contain private key material
