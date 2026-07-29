@x509 @certificate-distribution @uc-x509-cert-distribution
Feature: X.509 certificate distribution — PEM/DER download and chain assembly

  Business Need:
  As a relying party or PKI client
  I want to download issued certificates in standard formats and assemble certificate chains
  So that certificates can be deployed into TLS trust stores, code-signing pipelines, and document-signing workflows

  Rules:
  - Certificate distribution belongs to `UC-X509-CERT-DISTRIBUTION`
  - An issued certificate can be downloaded in DER or PEM encoding
  - A certificate chain is assembled as leaf certificate followed by intermediates and root CA certificate
  - Chain assembly requires all CA certificates in the chain to be available
  - The chain can be delivered as a PEM bundle or as a PKCS#7 CERTIFICATE-CHAIN PBM
  - Download for an unknown certificate serial number is rejected
  - Chain download when a CA certificate is not found is rejected
  - All error paths fail with a typed reason and no certificate or chain is returned

  @functional-requirement @implemented-and-validated @req-x509-cert-distribution-001
  Scenario: Download issued certificate in DER format
    Given an issued end-entity certificate exists with serial number "SER-100"
    And the certificate has subject "CN=server.magrathea-pki.test,O=Magrathea PKI"
    When the relying party requests download of the certificate with serial number "SER-100" in DER format
    Then the response contains the certificate in DER encoding
    And the DER certificate subject is "CN=server.magrathea-pki.test,O=Magrathea PKI"
    And the DER certificate serial number is "SER-100"

  @functional-requirement @implemented-and-validated @req-x509-cert-distribution-002
  Scenario: Download issued certificate in PEM format
    Given an issued end-entity certificate exists with serial number "SER-101"
    And the certificate has subject "CN=client.magrathea-pki.test,O=Magrathea PKI"
    When the relying party requests download of the certificate with serial number "SER-101" in PEM format
    Then the response contains the certificate in PEM encoding
    And the PEM certificate has a BEGIN CERTIFICATE header
    And the PEM certificate has an END CERTIFICATE footer
    And the PEM certificate subject is "CN=client.magrathea-pki.test,O=Magrathea PKI"

  @functional-requirement @implemented-and-validated @req-x509-cert-distribution-003
  Scenario: Download certificate chain (leaf + intermediates + root) as PEM bundle
    Given an end-entity certificate exists with serial number "SER-102" and subject "CN=leaf.magrathea-pki.test,O=Magrathea PKI"
    And an intermediate CA certificate exists with subject "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    And a root CA certificate exists with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"
    And the end-entity certificate was issued by the intermediate CA
    When the relying party requests the certificate chain for serial number "SER-102" as a PEM bundle
    Then the PEM bundle contains 3 certificates
    And the first certificate in the bundle is the leaf with subject "CN=leaf.magrathea-pki.test,O=Magrathea PKI"
    And the second certificate in the bundle is the intermediate CA with subject "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI"
    And the third certificate in the bundle is the root CA with subject "CN=Magrathea Root CA 2026,O=Magrathea PKI"

  @functional-requirement @implemented-and-validated @req-x509-cert-distribution-004
  Scenario: Download certificate chain as PKCS#7 CERTIFICATE-CHAIN PBM
    Given an end-entity certificate exists with serial number "SER-103"
    And the full CA chain is available (intermediate CA and root CA)
    When the relying party requests the certificate chain for serial number "SER-103" as PKCS#7 CERTIFICATE-CHAIN PBM
    Then the response contains a PKCS#7 CERTIFICATE-CHAIN PBM
    And the PKCS#7 PBM contains the leaf certificate, intermediate CA certificate, and root CA certificate
    And the PKCS#7 PBM content type is "CERTIFICATE-CHAIN"

  @functional-requirement @implemented-and-validated @req-x509-cert-distribution-005
  Scenario: Reject download for unknown certificate serial number
    Given no certificate exists with serial number "DOES-NOT-EXIST"
    When a relying party requests download of certificate with serial number "DOES-NOT-EXIST"
    Then the operation fails with a typed reason "CERTIFICATE_NOT_FOUND"
    And no certificate content is returned

  @functional-requirement @implemented-and-validated @req-x509-cert-distribution-006
  Scenario: Reject chain download when CA certificate not found
    Given an end-entity certificate exists with serial number "SER-104"
    And the intermediate CA certificate that issued SER-104 is missing from the store
    When the relying party requests the certificate chain for serial number "SER-104"
    Then the operation fails with a typed reason "CA_CERTIFICATE_NOT_FOUND"
    And no certificate chain is returned
