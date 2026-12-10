@kms @key-profile @yaml
Feature: Generate managed keys from YAML base profiles

  Key Management owns base profiles. A profile identifies a key algorithm with
  its exact parameter set and permitted usages. Custody generates and retains
  the key material. The profile revision identifies the exact admitted YAML.

  @functional-requirement @implemented-and-validated @req-kms-key-base-profile-001
  Scenario: Generate a managed key from a versioned base profile
    Given the shipped base profile "ec-p256-signing.yaml" is approved
    When an authorized operator generates a key from the base profile
    Then the resulting key conforms to the profile's family, parameter set and permitted usages
    And Key Management returns an opaque reference to the managed key
    And after reopening Key Management the key metadata identifies the exact base profile revision
    And the recovered key produces a signature verifiable with its public key

  @functional-requirement @implemented-and-validated @req-kms-key-base-profile-001
  Scenario: Generate a managed AES key from a versioned base profile
    Given the shipped base profile "aes-256-encryption.yaml" is approved
    And restricted-local custody is configured for secret keys and nonce allocation
    When an authorized operator generates a key from the base profile
    Then the resulting AES key has the profile's allowed uses and an initialized nonce authority
    And Key Management returns an opaque reference to the managed key
    And after reopening Key Management the key metadata identifies the exact base profile revision

  @functional-requirement @implemented-and-validated @req-kms-key-base-profile-001
  Scenario Outline: Reject an ineligible base profile before generating a key
    Given the operator requests <selection>
    When an authorized operator generates a key from the base profile
    Then the base profile request is refused with <reason>
    And no key is generated and no creation event is recorded

    Examples:
      | selection                          | reason                 |
      | a missing revision                 | PROFILE_UNAVAILABLE    |
      | an unconfigured revision           | PROFILE_UNAVAILABLE    |
      | a revision denied by policy        | PROFILE_DENIED         |
      | an unsupported key algorithm       | UNSUPPORTED_GENERATION |
      | an AES profile without secret custody | UNSUPPORTED_GENERATION |
      | an incompatible key usage          | INCOMPATIBLE_USAGES    |
      | a profile containing key material  | INVALID_DOCUMENT       |
      | a profile with duplicate selections | INVALID_DOCUMENT       |

  @functional-requirement @non-functional-requirement @implemented-and-validated @req-kms-key-base-profile-001
  Scenario: Withhold activation when recording creation provenance fails
    Given the selected profile is approved but its evidence store refuses writes
    When an authorized operator generates a key from the base profile
    Then the base profile request is refused with EVIDENCE_UNAVAILABLE
    And the key remains pending after reopening with no creation event

  @functional-requirement @non-functional-requirement @implemented-and-validated @req-kms-key-base-profile-001
  Scenario: Keep committed creation provenance immutable
    Given the following approved key base profile:
      """
      schemaVersion: kms-key-base-v1
      keyAlgorithm: EC_P256
      usages: [SIGN]
      """
    When an authorized operator generates a key from the base profile
    And another revision tries to claim the same managed key
    Then the conflicting binding is rejected and the original revision remains readable after reopening

  @functional-requirement @implemented-and-validated @req-kms-key-base-profile-http-001 @key-base-profile-http
  Scenario: Refuse direct algorithm and usage selections on the generation API
    Given Key Management has an approved signing template and an authenticated operator
    When the operator sends a key generation request with an algorithm and uses alone
    Then the API requires a base profile revision and creates no key

  @functional-requirement @implemented-and-validated @req-kms-key-base-profile-http-001 @key-base-profile-http @key-base-profile-http-positive
  Scenario: Discover an authorized profile, generate a key and read its provenance
    Given Key Management has an approved signing template and an authenticated operator
    And it also has disallowed, unsupported and incompatible templates
    When the operator discovers the available base profiles
    Then the HAL collection exposes only the eligible profile with its exact revision and allowed uses
    When the operator follows the generation link and submits the selected revision
    Then the created key has the selected template's algorithm and uses and carries its exact revision
    And its HAL self link returns the same durable revision after reopening Key Management

  @functional-requirement @implemented-and-validated @req-kms-key-base-profile-http-001 @key-base-profile-http
  Scenario: Authenticate discovery and generation at the HTTP boundary
    Given Key Management has an approved signing template and an authenticated operator
    When a request without a principal tries to list templates or generate a key under the operator's name
    Then both requests are refused and custody and audit are unchanged

  @functional-requirement @implemented-and-validated @req-kms-key-base-profile-http-001 @key-base-profile-http
  Scenario: Preserve lookup of legacy keys and refusal for missing keys
    Given Key Management has an approved signing template and an authenticated operator
    And a legacy key was generated without base profile provenance
    When the operator reads the legacy key and requests an absent key by handle
    Then the legacy key has no profile revision and the absent key returns not found

  @functional-requirement @implemented-and-validated @req-kms-key-base-profile-web-001 @key-base-profile-web
  Scenario: Generate a key from the available base profiles in the browser
    Given the signed-in user can generate a managed key from an approved base profile
    When the user selects an available profile, checks its algorithm and allowed uses, and generates a key
    Then the browser shows the generated key identity and exact profile revision
