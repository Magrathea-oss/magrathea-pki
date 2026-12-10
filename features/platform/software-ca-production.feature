@platform @private-pki @software-custody
Feature: Qualify the private CA with encrypted software custody

  Deployment policy permits the classical private CA to use encrypted software custody.
  Key Management owns encrypted private-key material, wrapping-key release, and key lifecycle.
  PKI owns authority identity, certificate state, revocation facts, and certificate operation evidence.

  @functional-requirement @implemented-and-validated @req-platform-software-ca-001 @software-custody-admission
  Scenario: Recover a managed signing key with the authorized wrapping key
    Given a new software custody store with an authorized wrapping key
    When an authorized operator generates a managed signing key from its YAML profile
    Then the private key is absent from the persisted state in clear form
    And the same signing identity is recovered and usable after reopening the store
    And the wrapping key is required to reopen the store

  @functional-requirement @implemented-and-validated @req-platform-software-ca-001 @software-custody-admission
  Scenario: Reject damaged or transposed encrypted key records
    Given a new software custody store with an authorized wrapping key
    When an authorized operator generates a managed signing key from its YAML profile
    Then an altered encrypted key record cannot produce a signature
    And a record copied to another handle cannot produce a signature

  @functional-requirement @implemented-and-validated @req-platform-software-ca-002 @software-custody-runtime
  Scenario: Restore the private CA on a new state volume
    Given the authenticated software CA is running with an authorized wrapping key
    When the operator issues and revokes a certificate
    And an approved backup is restored onto a fresh state volume
    And the operator rotates the wrapping key on the restored volume
    Then the replacement instance validates the original chain and retains its revocation
    And issuance after restore preserves the issuing identity and allocates a fresh serial number
    And the retained audit evidence identifies the authenticated issuance and revocation actors
    And the replacement refuses to start without the authorized wrapping key

  @functional-requirement @implemented-and-validated @req-platform-software-ca-003 @software-custody-rotation
  Scenario: Rotate the software custody wrapping key during maintenance
    Given an enrolled CA and an authorized replacement wrapping key
    When the operator rotates the wrapping key
    Then the store opens with the replacement wrapping key and recovers the same CA signing identity
    And the retired wrapping key cannot open the rotated store
    And a pre-rotation backup remains recoverable through authorized historical key release

  @functional-requirement @implemented-and-validated @req-platform-software-ca-004 @software-custody-runtime
  Scenario: Deny restricted CA operations without the approved identity and role
    Given the authenticated software CA is running with an authorized wrapping key
    When an unauthenticated client and a reader attempt issuance and revocation
    Then those requests cannot change certificate state or append successful operation evidence

  @functional-requirement @implemented-and-validated @req-platform-software-ca-005 @software-custody-runtime
  Scenario: Rotate the issuing CA and retain revocation for the previous issuer
    Given the authenticated software CA is running with an authorized wrapping key
    When the operator issues and revokes a certificate
    And the service is replaced with a new issuing CA and an approved retained issuer
    Then the replacement instance validates the original chain and retains its revocation
    And new issuance uses the replacement issuer and the same trusted root
    And the retired issuer still signs a CRL for its revoked certificate

  @functional-requirement @implemented-and-validated @req-platform-software-ca-003 @software-custody-rotation
  Scenario: Roll back wrapping-key rotation when an encrypted record is damaged
    Given a new software custody store with an authorized wrapping key
    When an authorized operator generates a managed signing key from its YAML profile
    And wrapping-key rotation finds a damaged record after a valid record
    Then the original wrapping key still recovers and signs with the valid key

  @functional-requirement @implemented-and-validated @req-platform-software-ca-004 @software-custody-runtime
  Scenario: Withhold certificate changes when successful-operation evidence cannot commit
    Given the authenticated software CA is running with an authorized wrapping key
    When the operator submits a valid PKCS#10 CSR
    And the audit store cannot commit further successful operations
    Then issuance and revocation fail with no new certificates or revocation facts
