@x509 @post-quantum @yaml
Feature: Issue and revoke X.509 certificates with an ML-DSA issuer

  As a private PKI operator
  I want an ML-DSA issuing CA selected through YAML profiles
  So that I can qualify post-quantum certificate and revocation signatures with independent clients

  Rules:
  - PKI owns X.509 algorithm identifiers, certificate and CRL profiles, and encoding rules.
  - Key Management owns ML-DSA key custody and signing through opaque managed key references.
  - The pilot uses pure ML-DSA and RFC 9881 encoding rules for certificates and CRLs.

  @functional-requirement @implemented-and-validated @req-x509-pqc-issuer-001
  Scenario: Verify a certificate and signed CRL from an ML-DSA issuing CA
    Given an admitted YAML profile selects an available ML-DSA parameter set for the issuing CA
    And the issuing CA uses a compatible managed key
    When an authorized operator issues a certificate from a valid CSR
    Then an independent client accepts the certificate chain and verifies the current CRL signature
    When an authorized operator revokes the certificate and publishes an updated CRL
    Then the independent client rejects the certificate as revoked using that CRL
    And the updated CRL identifies the revoked certificate by its serial number
    And the certificate and both CRLs carry the expected ML-DSA algorithm identifiers with absent parameters
    And issuance and revocation evidence identify the exact profile revision and managed issuer key

  @functional-requirement @implemented-and-validated @req-x509-pqc-issuer-001
  Scenario Outline: Refuse operations before signing with an inadmissible ML-DSA selection
    Given an admitted YAML profile selects an available ML-DSA parameter set for the issuing CA
    And the issuing CA uses a compatible managed key
    When the operator attempts <operation> with <condition>
    Then PKI refuses the operation before using the managed signing provider

    Examples:
      | operation            | condition                         |
      | certificate issuance | a corrupted CSR proof             |
      | certificate issuance | another ML-DSA parameter set      |
      | certificate issuance | explicit CSR signature parameters |
      | certificate issuance | a managed key of another suite    |
      | certificate issuance | a retired issuer profile          |
      | CRL signing          | a retired issuer profile          |
      | CRL signing          | a managed key of another suite    |

  @functional-requirement @implemented-and-validated @req-x509-pqc-issuer-002
  Scenario Outline: Verify a certificate and signed CRL with a standardized signature suite
    Given a shipped YAML profile selects <signature suite> for the issuing CA
    And the issuing CA uses a compatible managed key
    When an authorized operator issues a certificate from a valid CSR
    Then an independent client accepts the certificate chain and verifies the current CRL signature
    When an authorized operator revokes the certificate and publishes an updated CRL
    Then the independent client rejects the certificate as revoked using that CRL
    And the updated CRL identifies the revoked certificate by its serial number
    And the certificate and both CRLs carry the selected suite identifiers with absent parameters
    And issuance and revocation evidence identify the exact profile revision and managed issuer key

    Examples:
      | signature suite     |
      | ML-DSA-44           |
      | ML-DSA-87           |
      | SLH-DSA-SHA2-128s   |
      | SLH-DSA-SHA2-128f   |
      | SLH-DSA-SHA2-192s   |
      | SLH-DSA-SHA2-192f   |
      | SLH-DSA-SHA2-256s   |
      | SLH-DSA-SHA2-256f   |
      | SLH-DSA-SHAKE-128s  |
      | SLH-DSA-SHAKE-128f  |
      | SLH-DSA-SHAKE-192s  |
      | SLH-DSA-SHAKE-192f  |
      | SLH-DSA-SHAKE-256s  |
      | SLH-DSA-SHAKE-256f  |
