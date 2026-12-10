@kms @post-quantum @yaml
Feature: Manage standardized post-quantum key encapsulation

  Key Management owns ML-KEM key custody and protects its encapsulation and
  decapsulation operations with an admitted profile and operation authorization.

  @functional-requirement @implemented-and-validated @req-kms-pqc-kem-001
  Scenario Outline: Encapsulate and decapsulate with a managed ML-KEM key
    Given a shipped key base profile selects <key algorithm>
    And the ML-KEM operation profile selects the same parameter set
    When an authorized client encapsulates to the managed key and Key Management reopens custody
    Then authorized decapsulation returns the same shared secret and exact profile revision
    And OpenSSL can encapsulate independently to the managed public key
    And a modified same-size encapsulation produces a different shared secret
    And an unauthorized operation, incompatible key or malformed length is rejected before provider use

    Examples:
      | key algorithm |
      | ML_KEM_512    |
      | ML_KEM_768    |
      | ML_KEM_1024   |

  @functional-requirement @implemented-and-validated @req-kms-pqc-signing-001
  Scenario Outline: Select a managed post-quantum content signature through YAML
    Given a managed signing key and content profile select <profile>
    When an authorized client signs an original message using the exact profile revision
    Then managed verification accepts the signature for that message and rejects it for changed content

    Examples:
      | profile             |
      | mldsa-44            |
      | mldsa-65            |
      | mldsa-87            |
      | slhdsa-sha2-128s     |
      | slhdsa-sha2-128f     |
      | slhdsa-sha2-192s     |
      | slhdsa-sha2-192f     |
      | slhdsa-sha2-256s     |
      | slhdsa-sha2-256f     |
      | slhdsa-shake-128s    |
      | slhdsa-shake-128f    |
      | slhdsa-shake-192s    |
      | slhdsa-shake-192f    |
      | slhdsa-shake-256s    |
      | slhdsa-shake-256f    |
