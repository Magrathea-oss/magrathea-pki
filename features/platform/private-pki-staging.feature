@platform @private-pki-staging
Feature: Authenticated private PKI staging

  A single-node private X.509 deployment keeps PKI certificate and revocation
  state durable while Key Management retains custody of signing keys.
  Transport authenticates operators and readers over HTTPS. Only operators may
  change certificate state. The signed chain and CRL remain available to readers.

  @functional-requirement @implemented-and-validated @req-platform-private-staging-001 @staging-serial
  Scenario: Reserve distinct signed certificate serials across a PKI restart
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    When the operator issues a certificate under that profile
    And PKI reopens its state and issues another certificate under the same issuer
    Then both certificates verify with the issuer key and have distinct positive serial numbers

  @functional-requirement @implemented-and-validated @req-platform-private-staging-001 @staging-serial
  Scenario: Reserve distinct serials during concurrent issuance
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    When two independent issuer applications issue certificates concurrently against the same PKI state
    Then both certificates verify with the issuer key and have distinct positive serial numbers

  @functional-requirement @implemented-and-validated @req-platform-private-staging-001 @staging-serial
  Scenario: Refuse issuance before signing when serial reservation is exhausted
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    And PKI has reserved its last available serial
    When the operator issues a certificate under that profile
    Then PKI refuses the serial reservation before calling the signing provider

  @functional-requirement @implemented-and-validated @req-platform-private-staging-002 @staging-image
  Scenario: Build the staging image reproducibly from an isolated source snapshot
    Given the staging source snapshot and its pinned build inputs are available
    When the release image is built in two independent clean build directories
    Then the resulting image manifests identify identical images
    And the image runs the private PKI server as an unprivileged user

  @functional-requirement @implemented-and-validated @req-platform-private-staging-003 @staging-restart
  Scenario: Validate a certificate chain and observe revocation after replacing the staging instance
    Given the private PKI staging image is running with durable state and an authorized operator
    When the operator submits a valid PKCS#10 CSR
    Then the operator can retrieve and independently validate the end-entity, issuer and root chain
    When the operator revokes the issued certificate and replaces the instance with the same durable state
    Then the certificate and issuer still resolve by their stable identities
    And an independently verified CRL contains the revoked serial and reason

  @functional-requirement @implemented-and-validated @req-platform-private-staging-004 @staging-authorization
  Scenario: Refuse privileged staging operations without the required identity and authority
    Given the private PKI staging image is running with durable state and an authorized operator
    When an unauthenticated client requests issuance or revocation
    Then authentication is required and no certificate or revocation state changes
    When an authenticated client without operator authority requests issuance or revocation
    Then access is denied and no certificate or revocation state changes

  @functional-requirement @implemented-and-validated @req-platform-private-staging-005 @staging-authorities
  Scenario: Reopen the private CA hierarchy by stable authority identity
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    When the operator provisions a root and one intermediate in the PKI state
    And the application reopens the PKI state
    Then PKI recovers the same authority identities, certificates and signing references
    And the intermediate certificate verifies against the recovered root

  @functional-requirement @implemented-and-validated @req-platform-private-staging-005 @staging-authorities
  Scenario: Repeat provisioning without replacing a registered authority
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    When the operator provisions a root and one intermediate in the PKI state
    And the application reopens the PKI state
    Then repeated provisioning returns the exact certificates without signing again
    And a changed enrollment cannot replace the registered CA identity

  @functional-requirement @implemented-and-validated @req-platform-private-staging-006 @staging-certificate-state
  Scenario: Recover a CSR-issued certificate chain and its committed revocation
    Given an issuing CA with a compatible managed key is configured from the YAML profile:
      """
      schemaVersion: x509-issuer-signing-v1
      signatureSuite: SHA-256-with-ECDSA
      """
    When the operator provisions a root and one intermediate in the PKI state
    And the operator submits a CSR with a modified proof and a CSR with a different curve
    And the operator enrolls a PKCS#10 CSR under the intermediate
    And the operator revokes the enrolled certificate for key compromise
    And the application reopens the PKI state
    Then PKI recovers a valid chain and a signed CRL containing the enrolled certificate
