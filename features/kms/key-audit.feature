@kms @key-audit @adr-0006
Feature: KMS Audit Trail for Key Operations

  Business Need:
  As a KMS security operator
  I want explicitly required key operations recorded in a bounded local audit trail
  So that those operations can be reviewed without exposing secret material or overstating local outbox assurance

  Rules:
  - Audit events are required only for operations explicitly identified by a scenario; this feature does not claim complete audit coverage of every key lifecycle operation
  - Each required event records its stable type, exact provider-neutral opaque KeyHandle, timestamp, and the actor or operation identities explicitly named by its scenario
  - Caller identity is supplied to the application command by a trusted inbound application context; this feature does not define or claim an authentication adapter
  - Audit events contain no private key, secret key, seed, or secret provider material
  - Restricted key generation durably commits PENDING_AUDIT custody and recovery-index state, then the matching local KEY_CREATED event, then ENABLED state before releasing success
  - Through KMS audit ports, committed local events can only be read or appended; they cannot be replaced or deleted
  - Reusing a committed stable audit-event identity with different content is rejected without changing the durable local outbox
  - Technical debt: the restricted local outbox is not WORM and does not protect against privileged filesystem mutation, deletion, truncation, or rollback

  @functional-requirement @implemented-and-validated @adr-0009 @REQ-KMS-KEY-AUDIT-001
  Scenario: Successful restricted key admission commits one local KEY_CREATED event
    Given caller identity "certificate-service" is supplied by the trusted inbound application context
    And a new restricted plaintext custody store and a new durable local audit outbox
    When the caller generates a key with:
      | algorithm | EC_P256          |
      | usages    | SIGN             |
      | label     | code-signing-key |
    Then exactly one durable local KEY_CREATED event identifies the returned opaque KeyHandle and caller "certificate-service"
    And the event timestamp equals the generated key metadata createdAt timestamp
    And the PENDING_AUDIT custody and recovery-index state is durably committed before the KEY_CREATED event
    And the KEY_CREATED event is durably committed before the key state becomes ENABLED
    And generation success is released only after the ENABLED transition is durably committed
    And the event contains no private or secret key material
    And reopening the durable local audit outbox yields the same KEY_CREATED event unchanged

  @functional-requirement @not-implemented @needs-review @REQ-KMS-KEY-AUDIT-002
  Scenario: Key signing generates KEY_USED_FOR_SIGN event
    Given a key exists with algorithm EC_P256 and usage SIGN
    And the audit log contains the KEY_CREATED event for the key
    When the client signs a digest with the key
    Then the audit log contains a KEY_USED_FOR_SIGN event
    And the event includes the key's KeyHandle
    And the event includes the digest identifier

  @functional-requirement @implemented-and-validated @adr-0010 @REQ-KMS-KEY-AUDIT-003
  Scenario: Completed logical key destruction generates one durable KEY_DESTROYED event
    Given authenticated caller "kms-operator" is authorized to destroy a key with KeyHandle "KH-001"
    And the durable audit log contains the KEY_CREATED event for "KH-001"
    When the caller destroys the key with destruction operation identity "destroy-001"
    Then exactly one durable KEY_DESTROYED event identifies KeyHandle "KH-001"
    And the event identifies caller "kms-operator" and destruction operation identity "destroy-001"
    And the event records the logical assurance achieved within the custody provider's declared scope
    And the event records the destruction completion timestamp and successful terminal outcome
    And the event contains no private or secret key material
    And the event is committed after provider-scoped destruction and the durable terminal tombstone
    And the event timestamp is after the KEY_CREATED event timestamp

  @functional-requirement @not-implemented @needs-review @REQ-KMS-KEY-AUDIT-004
  Scenario: Policy denial generates POLICY_DENIED_OPERATION event
    Given a key exists with algorithm AES_256_GCM and usage ENCRYPT_DECRYPT
    And the key policy allows only SIGN operations
    When the client attempts to encrypt data with the key
    And the operation is denied by policy
    Then the audit log contains a POLICY_DENIED_OPERATION event
    And the event includes the key's KeyHandle
    And the event includes the denied operation type "ENCRYPT"
    And the event includes the policy rule that was violated

  @functional-requirement @implemented-and-validated @adr-0009 @adr-0010 @REQ-KMS-KEY-AUDIT-005
  Scenario: Conflicting reuse of a committed audit-event identity preserves the durable local outbox
    Given the durable local outbox contains a committed KEY_DESTROYED event for KeyHandle "KH-001", caller "kms-operator", and destruction operation identity "destroy-001"
    And the durable local outbox bytes are recorded
    When the internal KMS audit publisher attempts to append a different KEY_DESTROYED event with destruction operation identity "destroy-001"
    Then the typed audit error "AUDIT_EVENT_IDENTITY_CONFLICT" is returned
    And exactly one committed KEY_DESTROYED event has destruction operation identity "destroy-001"
    And the durable local outbox bytes are unchanged
    And reopening the durable local outbox yields the original KEY_DESTROYED event unchanged
