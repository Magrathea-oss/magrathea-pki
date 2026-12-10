@x509 @ca-hierarchy @uc-x509-ca-hierarchy
Feature: X.509 CA hierarchy management

  Business Need:
  As a Certificate Authority operator
  I want to manage a CA hierarchy with root CAs, intermediate CAs, and cross-certification
  So that trust paths can be established, extended, and renewed across PKI domains

  Rules:
  - CA hierarchy management belongs to `UC-X509-CA-HIERARCHY`
  - A root CA is created with a self-signed certificate and a key pair managed by KMS
  - An intermediate CA is created under an existing root CA using the root CA's key to sign the intermediate certificate
  - Creating an intermediate CA requires the root CA certificate to have basicConstraints CA:TRUE
  - Creating an intermediate CA requires the root CA certificate to be within its validity period
  - The CA hierarchy can be listed showing root and intermediate CAs in order
  - A CA can be retrieved by its subject Distinguished Name
  - Cross-certification creates a trust relationship between two root CAs by issuing certificates to each other
  - CA certificate renewal re-signs the CA certificate with the same key before expiry
  - All error paths fail with a typed reason and no CA is created or modified

  @functional-requirement @partial @req-x509-ca-hierarchy-001
  Scenario: Create a root CA with self-signed certificate and key pair
    Given a root CA key exists with algorithm EC_P256, usages SIGN, and lifecycle state ENABLED
    And the root CA template uses subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the template defines validityDays 3650 and basicConstraints CA:TRUE with pathLength 2
    When the RA operator requests creation of a root CA
    Then a root CA is created with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the root CA certificate is self-signed
    And the root CA certificate embeds the public key of its KMS-managed key and verifies with that key
    And the root CA certificate has basicConstraints CA:TRUE and pathLength 2
    And the root CA certificate validity period is 3650 days
    And the root CA certificate is signed with the root CA's KMS-managed key using SHA-256-with-ECDSA

  @functional-requirement @partial @req-x509-ca-hierarchy-002
  Scenario: Create an intermediate CA under a root CA
    Given a root CA exists with certificate subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the root CA certificate has basicConstraints CA:TRUE and pathLength 2
    And a KMS key exists for the intermediate CA with algorithm EC_P256, usages SIGN, and lifecycle state ENABLED
    And the intermediate CA template uses subject "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    And the template defines validityDays 1825 and basicConstraints CA:TRUE with pathLength 1
    When the RA operator requests creation of an intermediate CA under the root CA
    Then an intermediate CA is created with subject "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    And the intermediate CA certificate is signed by the root CA's KMS-managed key
    And the intermediate CA certificate binds its public key and verifies with the root CA's public key
    And the intermediate CA certificate has basicConstraints CA:TRUE and pathLength 1
    And the path length 1 does not exceed the root CA's pathLength 2
    And the intermediate CA certificate validity period is 1825 days

  @functional-requirement @implemented-and-validated @req-x509-ca-hierarchy-003
  Scenario: List CA hierarchy showing root and intermediates
    Given a root CA exists with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And an intermediate CA exists under the root CA with subject "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    And a second intermediate CA exists under the root CA with subject "CN=Magrathea Code Signing CA 2026,O=Magrathea PKI"
    When the RA operator requests the CA hierarchy listing
    Then the hierarchy list contains 3 entries
    And the first entry is the root CA "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the second entry is the intermediate CA "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    And the third entry is the intermediate CA "CN=Magrathea Code Signing CA 2026,O=Magrathea PKI"
    And each entry includes the CA certificate subject, CA type, and validity period

  @functional-requirement @implemented-and-validated @req-x509-ca-hierarchy-004
  Scenario: Get CA by subject DN
    Given a root CA exists with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And an intermediate CA exists with subject "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    When the RA operator requests the CA with subject "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    Then the returned CA has subject "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    And the returned CA type is "intermediate"
    And the returned CA includes its full certificate chain

    When the RA operator requests the CA with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    Then the returned CA has subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the returned CA type is "root"

  @functional-requirement @implemented-and-validated @req-x509-ca-hierarchy-005
  Scenario: Reject creating intermediate CA under a non-CA certificate
    Given a root CA exists with certificate subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the root CA certificate has basicConstraints CA:FALSE
    And a KMS key exists for the intended intermediate CA
    When the RA operator requests creation of an intermediate CA under the root CA
    Then the operation fails with a typed reason "PARENT_IS_NOT_CA"
    And no intermediate CA is created

  @functional-requirement @implemented-and-validated @req-x509-ca-hierarchy-006
  Scenario: Reject creating intermediate CA when root CA certificate is expired
    Given a root CA exists with certificate subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the root CA certificate is expired (validity period has passed)
    And the root CA certificate has basicConstraints CA:TRUE
    And a KMS key exists for the intended intermediate CA
    When the RA operator requests creation of an intermediate CA under the root CA
    Then the operation fails with a typed reason "PARENT_CERTIFICATE_EXPIRED"
    And no intermediate CA is created

  @functional-requirement @partial @req-x509-ca-hierarchy-007
  Scenario: Cross-certificate between two root CAs (mesh trust)
    Given a first root CA exists with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And a second root CA exists with subject "CN=Partner Root CA 2026,O=Partner PKI"
    And both root CAs have basicConstraints CA:TRUE
    And both root CAs have KMS keys with usage SIGN and lifecycle state ENABLED
    When the RA operator requests cross-certification between the two root CAs
    Then a cross-certificate is issued by the first root CA to the second root CA
    And a cross-certificate is issued by the second root CA to the first root CA
    And both cross-certificates have basicConstraints CA:TRUE
    And each cross-certificate is signed with the issuing CA's KMS-managed key
    And each cross-certificate embeds the subject public key from the other CA's certificate
    And each cross-certificate verifies against the issuing CA's public key

  @functional-requirement @partial @req-x509-ca-hierarchy-008
  Scenario: CA certificate renewal (re-sign with same key before expiry)
    Given a root CA exists with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the root CA certificate has 30 days remaining before expiry
    And the root CA KMS key exists with lifecycle state ENABLED and usage SIGN
    When the RA operator requests renewal of the root CA certificate
    Then a renewed root CA certificate is produced with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the renewed certificate has the same public key as the original
    And the renewed certificate has a new validity period starting from the current date
    And the renewed certificate is signed with the root CA's KMS-managed key using SHA-256-with-ECDSA
    And the renewed certificate signature verifies against the root CA's public key
