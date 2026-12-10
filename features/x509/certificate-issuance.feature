@x509 @certificate-issuance @uc-x509-cert-issuance
Feature: X.509 certificate issuance workflow

  Business Need:
  As a Certificate Authority operator
  I want a governed issuance workflow that selects a certificate profile in ACTIVE lifecycle state, enforces CA constraints, and signs certificates with a KMS-managed CA key
  So that every issued X.509 certificate is conformant to its profile, bound to CA authority, and cryptographically verifiable

  Rules:
  - Certificate issuance belongs to `UC-X509-CERT-ISSUANCE`
  - Issuance requires an existing certificate profile that passes the integrity gate defined in `UC-X509-PROFILE-INTEGRITY`
  - Issuance requires the certificate profile to be in ACTIVE lifecycle state per ADR 0017; REGISTERED, APPROVED, REVOKED, and ARCHIVED states block issuance; DEPRECATED state permits issuance with warning
  - Issuance requires an existing CA key managed by KMS with lifecycle state ENABLED and usage SIGN
  - The CA certificate's validity period, CA:TRUE basic constraint, and path length constraints are enforced before any profile is applied
  - Certificate profiles define subject template, validity days, key usages, extended key usages, and basic constraints
  - The issued certificate's key usage is the intersection of the profile key usage and the CA's effective constraints
  - The issued certificate is signed using the CA's KMS-managed key via signContent (hash-and-sign) or signPrehashed (digest supplied by caller)
  - Profile identity and CA key identity are resolved before certificate field formation
  - All error paths fail with a typed reason and no certificate is produced
  - Certificate serial number generation, CRL distribution, OCSP responder setup, and certificate distribution are outside this requirement
  - Client certificates for browsers use extendedKeyUsages clientAuth and keyUsages digitalSignature with CA:FALSE basic constraints
  - A CA certificate whose profile sets pathLength 0 encodes an explicit pathLenConstraint of zero; omitting the constraint would silently mean "no path limit" and must never be produced for CA:TRUE

  @functional-requirement @implemented-and-validated @req-x509-cert-issuance-001
  Scenario: A root CA issues a self-signed certificate using its own key pair
    Given a root CA key exists with algorithm EC_P256, usages SIGN, and lifecycle state ENABLED
    And the certificate profile "profiles/x509/tls-server-baseline.yaml" passes the integrity gate with profile ID "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee"
    And the root CA certificate template uses subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the profile defines validityDays 3650 and basicConstraints.ca true with pathLength 2
    When the RA operator requests self-issuance of a root CA certificate
    Then the issued certificate has subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the issuer is identical to the subject
    And the certificate contains basicConstraints with CA:TRUE and pathLength 2
    And the certificate is signed with the root CA's KMS-managed key using SHA-256-with-ECDSA
    And the certificate signature verifies against the root CA's public key

  @functional-requirement @implemented-and-validated @req-x509-cert-issuance-002
  Scenario: A root CA issues a certificate to an intermediate CA with CA constraint and path length
    Given a root CA key exists with algorithm EC_P256, usages SIGN, and lifecycle state ENABLED
    And the root CA certificate has basicConstraints CA:TRUE and pathLength 2
    And the certificate profile "profiles/x509/intermediate-ca.yaml" passes the integrity gate
    And the profile defines validityDays 1825, basicConstraints.ca true, and pathLength 1
    And the intermediate CA's public key is available as a DER-encoded SPKI
    When the RA operator requests issuance of an intermediate CA certificate
    Then the issued certificate has basicConstraints with CA:TRUE and pathLength 1
    And the path length 1 does not exceed the root CA's pathLength 2
    And the certificate is signed with the root CA's KMS-managed key using SHA-256-with-ECDSA
    And the certificate signature verifies against the root CA's public key

  @functional-requirement @implemented-and-validated @req-x509-cert-issuance-003
  Scenario: An intermediate CA issues a TLS server certificate to an end-entity
    Given an intermediate CA key exists with algorithm EC_P256, usages SIGN, and lifecycle state ENABLED
    And the intermediate CA certificate has basicConstraints CA:TRUE and pathLength 1
    And the certificate profile "profiles/x509/tls-server-baseline.yaml" passes the integrity gate with profile ID "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee"
    And the profile defines validityDays 397, basicConstraints.ca false, keyUsages digitalSignature and keyEncipherment, and extendedKeyUsages serverAuth
    And the end-entity's public key is available as a DER-encoded SPKI
    When the RA operator requests issuance of a TLS server certificate
    Then the issued certificate has basicConstraints with CA:FALSE
    And the certificate has keyUsages digitalSignature and keyEncipherment
    And the certificate has extendedKeyUsages serverAuth
    And the basicConstraints and keyUsage extensions are critical while extendedKeyUsage is non-critical
    And the certificate is signed with the intermediate CA's KMS-managed key using SHA-256-with-ECDSA
    And the certificate signature verifies against the intermediate CA's public key

  @functional-requirement @partial @req-x509-cert-issuance-004
  Scenario: Issuance selects certificate fields and extensions from the named profile
    Given the certificate profile "profiles/x509/tls-server-baseline.yaml" has approved fields:
      | field               | value                                          |
      | subjectTemplate     | CN=${commonName},O=Example PKI                  |
      | validityDays        | 397                                             |
      | keyUsages           | digitalSignature,keyEncipherment                |
      | extendedKeyUsages   | serverAuth                                      |
      | basicConstraints.ca | false                                           |
    And the issuance request supplies commonName "www.example.test"
    When Magrathea forms the certificate template from the profile
    Then the subject is "CN=www.example.test,O=Example PKI"
    And the notAfter is exactly 397 days after notBefore
    And the keyUsages are digitalSignature and keyEncipherment
    And the extendedKeyUsages are serverAuth
    And the basicConstraints is CA:FALSE

  @functional-requirement @non-functional-requirement @partial @req-x509-cert-issuance-005
  Scenario: Key usage in the issued certificate reflects the profile and CA constraints
    Given the certificate profile "profiles/x509/tls-server-baseline.yaml" defines keyUsages digitalSignature, keyEncipherment, and dataEncipherment
    And the issuing CA has an effective constraint that disallows dataEncipherment
    When Magrathea enforces key usage for the issued certificate
    Then the effective key usages are digitalSignature and keyEncipherment only
    And dataEncipherment is not included
    And the certificate is not issued with keyUsages that exceed the CA's constraint

  @functional-requirement @partial @req-x509-cert-issuance-006
  Scenario: Issued certificate is signed using the CA's KMS-managed key
    Given an ENABLED CA key exists with algorithm EC_P256 and usages SIGN
    And the certificate template is formed from the approved profile and subject values
    And the tbsCert DER bytes are available for signing
    When Magrathea calls signContent using the CA key's KeyHandle and SHA-256-with-ECDSA
    Then the KMS returns a DER-encoded ECDSA-Sig-Value
    And that signature is placed in the issued certificate's signature field
    And verification of the certificate against the CA's public key using SHA-256-with-ECDSA is VALID

  @functional-requirement @partial @req-x509-cert-issuance-007
  Scenario: Reject issuance when the named certificate profile does not exist
    Given the certificate profile "profiles/x509/unknown-profile.yaml" does not exist in the profile manifest
    When the RA operator requests issuance using profile "profiles/x509/unknown-profile.yaml"
    Then issuance is rejected with a typed unknown-profile error
    And no certificate is produced
    And no signing operation is attempted

  @functional-requirement @partial @req-x509-cert-issuance-008
  Scenario: Reject issuance when the CA's signing key is not found in KMS
    Given the CA certificate references a key handle that does not correspond to any existing ENABLED key in KMS
    And the certificate profile "profiles/x509/tls-server-baseline.yaml" passes the integrity gate
    When the RA operator requests issuance
    Then issuance is rejected with a typed ca-key-not-found error
    And no certificate is produced

  @functional-requirement @partial @req-x509-cert-issuance-009
  Scenario: Reject issuance when the CA certificate is outside its validity period
    Given a CA certificate with notBefore "2025-01-01T00:00:00Z" and notAfter "2026-01-01T00:00:00Z"
    And the current evaluation instant is "2026-07-24T12:00:00Z"
    And the certificate profile "profiles/x509/tls-server-baseline.yaml" passes the integrity gate
    When the RA operator requests issuance
    Then issuance is rejected with a typed expired-ca-certificate error
    And no certificate is produced

  @functional-requirement @partial @req-x509-cert-issuance-010
  Scenario: Reject issuance when the requested path length exceeds the CA's constraint
    Given a root CA certificate with basicConstraints CA:TRUE and pathLength 0
    And the certificate profile "profiles/x509/intermediate-ca.yaml" defines basicConstraints.ca true and pathLength 1
    When the RA operator requests issuance of an intermediate CA certificate
    Then issuance is rejected with a typed path-length-violation error
    And no certificate is produced
    And the requested pathLength 1 exceeds the CA's pathLength 0

  @functional-requirement @implemented-and-validated @req-x509-cert-issuance-011
  Scenario: An intermediate CA issues a TLS client certificate to a browser end-entity
    Given an intermediate CA with CA:TRUE basicConstraints and pathLength 1
    And the certificate profile "tls-browser-client" defines basicConstraints CA:FALSE, keyUsages digitalSignature, and extendedKeyUsages clientAuth
    When the RA operator requests issuance of a TLS client certificate for browser end-entity subject "CN=alice@example.test,O=Example PKI"
    Then the issued certificate has subject "CN=alice@example.test,O=Example PKI"
    And the issued certificate has issuer equal to the intermediate CA subject
    And the certificate contains basicConstraints with CA:FALSE
    And the certificate has keyUsages digitalSignature
    And the certificate has extendedKeyUsages clientAuth

  @functional-requirement @implemented-and-validated @req-x509-cert-issuance-012
  Scenario: A root CA issues a subordinate CA certificate whose path length is zero
    Given a root CA key exists with algorithm EC_P256, usages SIGN, and lifecycle state ENABLED
    And the root CA certificate has basicConstraints CA:TRUE and pathLength 0
    And the certificate profile "profiles/x509/intermediate-ca.yaml" passes the integrity gate
    And the profile defines validityDays 1825, basicConstraints.ca true, and pathLength 0
    And the intermediate CA's public key is available as a DER-encoded SPKI
    When the RA operator requests issuance of an intermediate CA certificate
    Then the basicConstraints extension carries an explicit pathLenConstraint integer of 0
    And the issued certificate has basicConstraints with CA:TRUE and pathLength 0
    And the certificate signature verifies against the root CA's public key
