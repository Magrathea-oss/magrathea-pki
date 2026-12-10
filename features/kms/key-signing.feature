@kms @key-signing @adr-0006
Feature: KMS Key Signing and Signature Verification

  Ability:
  As a KMS consumer
  I want to sign content and verify signatures through provider-neutral operations
  So that signature semantics do not depend on a custody provider

  Rules:
  - SIGN_CONTENT is the signContent input contract: the caller supplies original content, not a digest, and selected SHA_256_WITH_ECDSA hashes that content exactly once inside KMS before ECDSA signing
  - SIGN_PREHASHED is the signPrehashed trust-boundary contract: the caller supplies exactly 32 bytes asserted to be a SHA-256 digest, and KMS validates the algorithm and input shape but cannot prove digest provenance
  - Content-signing adapters use a combined hash-and-sign operation: CKM_ECDSA_SHA256 for PKCS #11 or SHA256withECDSA for JCA
  - ECDSA signatures cross the KMS boundary as DER ECDSA-Sig-Value values containing r and s
  - Provider mechanism names and provider-native signature encodings are not exposed to KMS consumers
  - Signing requires SIGN in the key's effective allowed usages
  - Signing requires a lifecycle state that permits cryptographic use; only ENABLED currently does
  - verifyContent applies the same SHA-256-with-ECDSA scheme to the original content
  - A completed cryptographic mismatch returns INVALID; malformed input and authorization, usage, lifecycle, or availability failures are typed errors
  - SIGN_CONTENT and SIGN_PREHASHED are distinct provider-neutral operations; permission for one does not imply permission for the other
  - Prehashed-signing adapters use a no-digest ECDSA operation: CKM_ECDSA for PKCS #11 or NONEwithECDSA for JCA
  - signPrehashed never hashes the supplied digest again and never passes it to a combined hash-and-sign operation

  @functional-requirement @implemented-and-validated @REQ-KMS-SIGNING-001
  Scenario: Sign content once with an EC P-256 signing key
    Given an ENABLED key exists with algorithm EC_P256 and usages SIGN
    And the client content is the UTF-8 bytes of "hello-world"
    When the client calls signContent using the key's KeyHandle and SHA-256-with-ECDSA
    Then the KMS returns a DER-encoded ECDSA-Sig-Value containing r and s
    And verification of that signature against the original content and corresponding public key using SHA-256-with-ECDSA is VALID

  @functional-requirement @implemented-and-validated @REQ-KMS-SIGNING-002
  Scenario: Verify a content signature with the corresponding key
    Given an ENABLED key exists with algorithm EC_P256 and usages SIGN
    And the client has the UTF-8 content bytes of "hello-world"
    And a DER ECDSA signature returned by signContent for that content and key
    When the client calls verifyContent with the signature, content, key's KeyHandle, and SHA-256-with-ECDSA
    Then the verification result is VALID

  @functional-requirement @implemented-and-validated @REQ-KMS-SIGNING-003
  Scenario: Sign content denied when SIGN usage is absent
    Given an ENABLED EC_P256 key is available to the signing use case
    And the key's effective allowed usages do not contain SIGN
    And the client content is the UTF-8 bytes of "hello-world"
    When the client attempts to call signContent using the key's KeyHandle and SHA-256-with-ECDSA
    Then the KMS returns a typed key-usage denial
    And no signing provider operation is attempted

  @functional-requirement @implemented-and-validated @REQ-KMS-SIGNING-004
  Scenario: Verify content signature with a different key
    Given two different ENABLED EC_P256 keys exist with usages SIGN
    And the client has the UTF-8 content bytes of "hello-world"
    And a DER ECDSA signature returned by signContent for that content using the first key's KeyHandle
    When the client calls verifyContent with the signature, content, second key's KeyHandle, and SHA-256-with-ECDSA
    Then the verification result is INVALID

  @functional-requirement @implemented-and-validated @REQ-KMS-SIGNING-005
  Scenario Outline: Sign content denied when lifecycle does not permit cryptographic use
    Given an EC_P256 key with usages SIGN is in lifecycle state <state>
    And the client content is the UTF-8 bytes of "hello-world"
    When the client attempts to call signContent using the key's KeyHandle and SHA-256-with-ECDSA
    Then the KMS returns a typed key-lifecycle denial for state <state>
    And no signing provider operation is attempted

    Examples:
      | state         |
      | PENDING_AUDIT |
      | DISABLED      |
      | DESTROYING    |

  @functional-requirement @implemented-and-validated @REQ-KMS-SIGNING-006
  Scenario: Sign an explicitly bound SHA-256 digest without hashing it again
    Given an ENABLED key exists with algorithm EC_P256 and usages SIGN
    And the client has the SHA-256 digest of the UTF-8 bytes of "hello-world"
    And the supplied digest is exactly 32 bytes
    When the client calls signPrehashed with the key's KeyHandle, SHA-256-with-ECDSA, digest algorithm SHA-256, and the digest
    Then the KMS signs the supplied digest without hashing it again
    And the caller's digest remains unchanged after signing
    And the KMS returns a DER-encoded ECDSA-Sig-Value containing r and s
    And verification against the original content and corresponding public key using SHA-256-with-ECDSA is VALID

  @functional-requirement @implemented-and-validated @REQ-KMS-SIGNING-007
  Scenario: Reject a SHA-256 prehashed request with the wrong digest length
    Given an ENABLED key exists with algorithm EC_P256 and usages SIGN
    And the client supplies 31 digest bytes labelled with digest algorithm SHA-256
    When the client attempts to call signPrehashed with the key's KeyHandle, SHA-256-with-ECDSA, digest algorithm SHA-256, and the digest
    Then the KMS returns a typed invalid-digest-length error requiring exactly 32 bytes
    And no signing provider operation is attempted
