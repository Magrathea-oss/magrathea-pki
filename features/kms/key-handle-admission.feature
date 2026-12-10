@kms @key-handle-admission @adr-0013 @adr-0014
Feature: Preserve canonical KeyHandle encoding across KMS boundaries

  The KMS KeyHandle is an opaque, byte-preserving token. Raw textual input is admitted before
  application operations, with a bound of 1 through 255 strict UTF-8 bytes and no normalization.
  Persisted protocol fields are decoded strictly at their infrastructure boundary.

  @functional-requirement @non-functional-requirement @partial @REQ-KMS-ENCRYPTION-001
  Scenario: Admit a KeyHandle at the exact strict UTF-8 byte limit without changing its token
    Given a raw KeyHandle token with exactly 255 strict UTF-8 bytes
    When the KMS application admission boundary receives the token
    Then it admits the KeyHandle without modifying the token

  @functional-requirement @non-functional-requirement @partial @REQ-KMS-ENCRYPTION-001
  Scenario Outline: Reject a KeyHandle outside the strict UTF-8 admission boundary
    Given a raw KeyHandle token described as "<token-form>"
    When the KMS application admission boundary receives the token
    Then a typed KeyHandle admission error is returned
    And no KeyHandle is admitted

    Examples:
      | token-form                  |
      | 256 strict UTF-8 bytes      |
      | unpaired high surrogate     |
      | unpaired low surrogate      |
      | empty token                 |

  @functional-requirement @non-functional-requirement @partial @REQ-KMS-ENCRYPTION-001
  Scenario: Reject malformed UTF-8 in a persisted signing KeyHandle field
    Given a terminal journal payload contains malformed UTF-8 in its KeyHandle field
    When the signing journal decodes the terminal payload
    Then malformed KeyHandle UTF-8 is rejected as an invalid terminal payload
