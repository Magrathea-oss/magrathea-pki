@platform @private-pki @web
Feature: Operate the private CA in a browser

  @functional-requirement @implemented-and-validated @req-platform-private-ca-web-001
  Scenario: Issue and revoke a certificate from the private CA console
    Given the authenticated software CA is running with an authorized wrapping key
    When an operator opens the packaged private CA console
    Then the operator can sign in, submit a CSR, download its chain and revoke it
    And the browser shows the committed issuance and revocation evidence

  @functional-requirement @implemented-and-validated @req-platform-private-ca-web-002
  Scenario: Read the private CA console with limited authority
    Given the authenticated software CA is running with an authorized wrapping key
    And an operator has issued more certificates than fit on one console page
    When a reader opens the packaged private CA console
    Then the reader can page through certificates and download their chain and CRL
    And anonymous access and reader mutation and audit requests are denied
