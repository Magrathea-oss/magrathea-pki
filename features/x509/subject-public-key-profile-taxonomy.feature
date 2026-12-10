@x509 @algorithm-taxonomy @enriched-enum @adr-0003 @uc-x509-algorithm-taxonomy
Feature: Stable X.509 subject public-key profile wire identities

  Ability:
  As a PKI platform maintainer
  I want subject public-key profiles to have explicit stable wire identities
  So that Java refactoring cannot change persisted protocol meaning or collapse distinct algorithm taxonomies

  Rules:
  - An X.509 subject public-key profile is distinct from an issuer signature suite, KMS or provider mechanism, CVC algorithm, SSH algorithm, and content-hash algorithm
  - Every enriched-enum value has an explicit immutable case-sensitive wireToken independent of its Java enum name and ordinal
  - CertificateProfile v1 admits only the exact wire tokens listed in the vocabulary scenario
  - Parsing compares the complete wire token and never trims or folds case
  - Algorithm enums contain only stable intrinsic identity facts, never deployment policy, dates, approval state, or compliance evidence

  @functional-requirement @non-functional-requirement @implemented-and-validated @req-x509-subject-public-key-profile-001
  Scenario: Expose the exact subject public-key profile wire vocabulary
    Given the closed X.509 subject public-key profile taxonomy
    When its enriched-enum values are inspected
    Then the complete wire-token vocabulary is:
      | wireToken           |
      | EC_P256             |
      | RSA_3072            |
      | ML_DSA_44           |
      | ML_DSA_65           |
      | ML_DSA_87           |
      | SLH_DSA_SHA2_128S   |
      | SLH_DSA_SHA2_128F   |
      | SLH_DSA_SHA2_192S   |
      | SLH_DSA_SHA2_192F   |
      | SLH_DSA_SHA2_256S   |
      | SLH_DSA_SHA2_256F   |
      | SLH_DSA_SHAKE_128S  |
      | SLH_DSA_SHAKE_128F  |
      | SLH_DSA_SHAKE_192S  |
      | SLH_DSA_SHAKE_192F  |
      | SLH_DSA_SHAKE_256S  |
      | SLH_DSA_SHAKE_256F  |
    And each value exposes its wire token as explicit immutable data
    And serialization uses the wire token rather than the Java enum name or ordinal

  @functional-requirement @implemented-and-validated @req-x509-subject-public-key-profile-002
  Scenario Outline: Reject a subject public-key profile token unless it matches exactly
    Given the closed X.509 subject public-key profile taxonomy
    When a CertificateProfile v1 reader parses the YAML string scalar <yamlScalar>
    Then subject public-key profile parsing is rejected
    And the reader does not trim whitespace or fold case before comparison

    Examples:
      | yamlScalar    |
      | "ec_p256"    |
      | "Ec_P256"    |
      | " EC_P256"   |
      | "EC_P256 "   |
      | "RSA_3072\t" |
      | "ml_dsa_65"  |
      | " ML_DSA_65" |

  @functional-requirement @implemented-and-validated @req-x509-subject-public-key-profile-003
  Scenario: Keep the subject public-key profile nominally isolated
    Given SubjectPublicKeyProfile identifies only X.509 SPKI identity
    When its public API and declared data are inspected
    Then SubjectPublicKeyProfile has no universal Algorithm abstraction
    And it exposes no implicit conversion API to any of these roles:
      | role                       |
      | X.509 issuer signature     |
      | KMS key or signing scheme  |
      | CVC algorithm              |
      | SSH algorithm              |
      | content-hash algorithm     |
    And it contains only stable X.509 SPKI identity
    And any future mapping is an explicit named anti-corruption layer owned by the target interaction

  @functional-requirement @non-functional-requirement @implemented-and-validated @req-x509-subject-public-key-profile-004
  Scenario: Rename the Java taxonomy without changing CertificateProfile v1 identity
    Given the normative CertificateProfile v1 golden fixture has subject public-key profile tokens "EC_P256" and "RSA_3072"
    And its approved profile ID is "x509-profile-v1-sha256-34f1f77f7fc824151763720fe93962cf0ced7adcd8536ce13faa345b56a2b3b1"
    When the Java type "PublicKeyAlgorithm" is renamed to "SubjectPublicKeyProfile"
    And the golden fixture identity is formed using the renamed type
    Then the YAML field remains "publicKeyAlgorithms"
    And both wire tokens remain unchanged
    And the canonical bytes are byte-for-byte equal to the approved CertificateProfile v1 golden bytes
    And the SHA-256 digest remains "34f1f77f7fc824151763720fe93962cf0ced7adcd8536ce13faa345b56a2b3b1"
    And the profile ID remains "x509-profile-v1-sha256-34f1f77f7fc824151763720fe93962cf0ced7adcd8536ce13faa345b56a2b3b1"

  @functional-requirement @non-functional-requirement @implemented-and-validated @req-x509-subject-public-key-profile-005
  Scenario: Keep mutable deployment assertions out of the algorithm enum
    Given an enriched-enum value identifies an X.509 subject public-key profile
    When its declared data is inspected
    Then it contains no approval or deployment-permission flag
    And it contains no deprecation, transition, or security-horizon date
    And it contains no standards-edition or jurisdiction assertion
    And it contains no provider, module, configuration, certification, or compliance-evidence state
    And those mutable assertions can only be supplied through a separate governed deployment-policy and evidence decision
