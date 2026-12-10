@x509 @certificate-profile @catalog @uc-x509-profile-list
Feature: List certificate profiles through the application catalog

  Business Need:
  As a PKI administrator
  I want the application to list the admitted certificate profiles with their content-addressed identities
  So that a profiles collection can present stable profile identities without owning repository or encoding logic

  Rules:
  - The application owns profile-list orchestration and consumes an application-owned reactive catalog port
  - Infrastructure owns YAML profile loading, canonical JSON encoding, and profile identity derivation
  - This scenario validates the profile-list capability only; it does not expose an unauthenticated runtime API or promote the web-interface requirement

  @functional-requirement @partial @req-platform-web-interface-021
  Scenario: List a certificate profile with its approved content-addressed identity
    Given the TLS server baseline profile is admitted into the profile catalog
    When Magrathea lists certificate profiles through the application use case
    Then the profile listing contains exactly one profile with ID "x509-profile-v1-sha256-34f1f77f7fc824151763720fe93962cf0ced7adcd8536ce13faa345b56a2b3b1"
    And the listed profile retains subject template "CN=${commonName},O=Example PKI"
