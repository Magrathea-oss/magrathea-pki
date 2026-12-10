@x509 @csr-handling @uc-x509-csr-handling
Feature: X.509 PKCS#10 CSR parsing and validation

  Business Need:
  As a Certificate Authority operator
  I want to parse and validate PKCS#10 certificate signing requests
  So that CSRs from end-entities are verified before being used to form certificate templates

  Rules:
  - CSR handling belongs to `UC-X509-CSR-HANDLING`
  - A PKCS#10 CSR must be parseable from DER or PEM encoding
  - CSR validation verifies the signature against the embedded public key
  - CSRs with invalid signatures, unsupported algorithms, or missing required attributes are rejected
  - Required attributes are subject (X.500 Distinguished Name) and public key (SubjectPublicKeyInfo)
  - Extensions requested in CSR attributes are extracted but subject to profile constraints
  - The certificate template is formed by combining subject from the CSR with fields from the selected profile
  - Subject must match profile constraints (e.g., allowed OUs, naming patterns) or the CSR is rejected
  - All error paths fail with a typed reason and no certificate template is produced

  @functional-requirement @partial @req-x509-csr-handling-001
  Scenario: Parse a valid PKCS#10 CSR and extract subject, public key, attributes
    Given a PEM-encoded PKCS#10 CSR for subject "CN=server.magrathea-pki.test,O=Magrathea PKI"
    And the CSR contains a DER-encoded SubjectPublicKeyInfo with algorithm EC_P256
    And the CSR attributes include a CertificationRequestPractices extension
    When the CA operator requests parsing of the CSR
    Then the parsed CSR has subject "CN=server.magrathea-pki.test,O=Magrathea PKI"
    And the parsed CSR public key algorithm is EC_P256
    And the parsed CSR public key is encoded as DER SubjectPublicKeyInfo
    And the parsed CSR attributes include the CertificationRequestPractices extension

  @functional-requirement @implemented-and-validated @req-x509-csr-handling-002
  Scenario: Validate CSR signature against the embedded public key
    Given a valid PKCS#10 CSR for subject "CN=client.magrathea-pki.test,O=Magrathea PKI"
    And the CSR signature algorithm is SHA-256-with-ECDSA
    And the CSR is self-signed with the corresponding private key
    When the CA operator requests validation of the CSR signature
    Then the CSR signature is VALID
    And the signature verifies against the public key embedded in the CSR

  @functional-requirement @implemented-and-validated @req-x509-csr-handling-003
  Scenario: Reject CSR with invalid signature
    Given a PKCS#10 CSR for subject "CN=bad-signature.example.com,O=Magrathea PKI"
    And the CSR signature has been tampered with after signing
    When the CA operator requests validation of the CSR signature
    Then the CSR signature validation fails with INVALID
    And the error reason indicates a signature mismatch

  @functional-requirement @implemented-and-validated @req-x509-csr-handling-004
  Scenario: Reject CSR with unsupported algorithm
    Given a PKCS#10 CSR for subject "CN=unsupported.example.com,O=Magrathea PKI"
    And the CSR signature algorithm is RSA_SHA256 which is not in the allowed algorithm list
    When the CA operator requests parsing of the CSR
    Then the CSR parsing fails with a typed reason "UNSUPPORTED_ALGORITHM"
    And no CSR data is returned

  @functional-requirement @implemented-and-validated @req-x509-csr-handling-005
  Scenario: Reject CSR with missing required attributes
    Given a PKCS#10 CSR that has no subject field
    And the CSR contains a valid signature
    When the CA operator requests parsing of the CSR
    Then the CSR parsing fails with a typed reason "MISSING_REQUIRED_ATTRIBUTE"
    And the error identifies the missing attribute as "subject"

    Given a PKCS#10 CSR that has no public key field
    And the CSR contains a valid subject and signature
    When the CA operator requests parsing of the CSR
    Then the CSR parsing fails with a typed reason "MISSING_REQUIRED_ATTRIBUTE"
    And the error identifies the missing attribute as "publicKey"

  @functional-requirement @implemented-and-validated @req-x509-csr-handling-006
  Scenario: Extract requested extensions from CSR attributes
    Given a valid PKCS#10 CSR for subject "CN=mail.magrathea-pki.test,O=Magrathea PKI"
    And the CSR attributes include the extensions:
      | extension               | critical | value      |
      | SubjectAlternativeName  | false    | DNS:mail.  |
      | ExtendedKeyUsage        | true     | serverAuth |
    When the CA operator requests extension extraction from the CSR
    Then the extracted extensions contain SubjectAlternativeName with DNS "mail.magrathea-pki.test"
    And the extracted extensions contain ExtendedKeyUsage with "serverAuth"
    And the SubjectAlternativeName extension is not critical
    And the ExtendedKeyUsage extension is critical

  @functional-requirement @partial @req-x509-csr-handling-007
  Scenario: Form certificate template from CSR and profile
    Given a valid PKCS#10 CSR for subject "CN=webserver.magrathea-pki.test,O=Magrathea PKI"
    And the CSR attributes include SubjectAlternativeName extension DNS "webserver.magrathea-pki.test"
    And the certificate profile "profiles/x509/tls-server-baseline.yaml" passes the integrity gate
    And the profile defines validityDays 365, keyUsage "digitalAuth", and extendedKeyUsage "serverAuth"
    When the CA operator requests formation of a certificate template from the CSR and profile
    Then the certificate template has subject "CN=webserver.magrathea-pki.test,O=Magrathea PKI"
    And the certificate template subject is taken from the CSR
    And the certificate template validityDays is 365 from the profile
    And the certificate template keyUsage includes "digitalAuth" from the profile
    And the certificate template extendedKeyUsage includes "serverAuth" from the profile
    And the certificate template SubjectAlternativeName includes DNS "webserver.magrathea-pki.test" from the CSR

  @functional-requirement @implemented-and-validated @req-x509-csr-handling-008
  Scenario: Reject CSR when subject does not match profile constraints
    Given a valid PKCS#10 CSR for subject "CN=untrusted.example.net,O=External Corp"
    And the certificate profile "profiles/x509/tls-server-baseline.yaml" restricts subjects to the domain "magrathea-pki.test"
    When the CA operator requests formation of a certificate template from the CSR and profile
    Then the operation fails with a typed reason "SUBJECT_DOES_NOT_MATCH_PROFILE_CONSTRAINTS"
    And no certificate template is produced

  @functional-requirement @partial @req-platform-crypto-profile-001 @csr-proof-profile
  Scenario: Refuse managed CSR proof validation without an admitted profile
    Given a valid PKCS#10 CSR for subject "CN=profiled-client.magrathea-pki.test,O=Magrathea PKI"
    When the operator validates the CSR proof without a selected profile
    Then PKI refuses the CSR proof with PROFILE_UNAVAILABLE before verification

  @functional-requirement @partial @req-platform-crypto-profile-001 @csr-proof-profile
  Scenario: Verify a CSR against the deployed signing profile and identify the YAML revision
    Given a valid PKCS#10 CSR for subject "CN=profiled-client.magrathea-pki.test,O=Magrathea PKI"
    When the operator validates the CSR using the deployed verification profile
    Then the CSR proof succeeds under the exact shipped YAML revision

  @functional-requirement @partial @req-platform-crypto-profile-001 @csr-proof-profile
  Scenario: Reject a CSR that declares a different proof suite from the selected profile
    Given a valid PKCS#10 CSR for subject "CN=profiled-client.magrathea-pki.test,O=Magrathea PKI"
    When the operator validates that CSR under an approved SHA-384 ECDSA proof profile
    Then PKI refuses the CSR proof with UNSUPPORTED_ALGORITHM before verification

  @functional-requirement @partial @req-platform-crypto-profile-001 @csr-proof-profile
  Scenario: Reject a stale revision pin before requesting CSR verification
    Given a valid PKCS#10 CSR for subject "CN=profiled-client.magrathea-pki.test,O=Magrathea PKI"
    When the operator validates the CSR proof with a stale revision pin
    Then PKI refuses the CSR proof with PROFILE_UNAVAILABLE before verification
