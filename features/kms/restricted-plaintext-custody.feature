@kms @restricted-plaintext-custody @adr-0007
Feature: Harden restricted plaintext KMS key custody

  Business Need:
  As a KMS operator using the restricted development or bootstrap custody path
  I want explicit activation, crash-safe publication, strict filesystem boundaries, restart recovery, and consistent audit recording
  So that plaintext custody fails closed without being mistaken for regulated-production custody

  Rules:
  - PlainFileKeyStoreAdapter remains a restricted development or bootstrap option and is never an implicit default
  - Selecting plaintext custody requires a separate explicit acknowledgement that private keys are stored unencrypted
  - Active KMS custody constraints that prohibit plaintext private-key material refuse PlainFileKeyStoreAdapter, even when the plaintext acknowledgement is present
  - A handle collision never replaces or modifies an existing key and causes publication to continue with a fresh handle; collision handling has no domain-level retry-count policy
  - KEY_CREATED is recorded only for the handle that is successfully and durably published
  - Publication writes the complete PKCS#8 value to an exclusively created pending file in the custody directory and fsyncs that file before atomically publishing it without replacement at an absent final handle path; from first final-path visibility the content is complete, the custody directory is fsynced after publication, and generation success is released only after the directory fsync succeeds
  - An interrupted publication exposes no partial key at a final handle path; the adapter either cleans its identifiable pending artifact immediately, leaving nothing to recover, or leaves it identifiable for later recovery
  - The initial restricted adapter supports only POSIX filesystems and fails closed rather than silently weakening its guarantees
  - The custody directory has mode 0700, each pending and published key file has mode 0600, and all custody paths have the configured KMS process ownership
  - Symbolic links and non-regular custody paths are rejected without following or replacing them
  - Restart recovery preserves the handle, private/public key identity, and metadata identity of every completely published key while ignoring incomplete pending files
  - Key admission has three ordered durable phases: commit custody and its recovery-index record as PENDING_AUDIT, commit the matching KEY_CREATED audit/outbox record, commit the lifecycle transition to ENABLED, and only then release success
  - A PENDING_AUDIT key is omitted from ordinary key lists, denied to direct client reads and every cryptographic operation, and preserved as PENDING_AUDIT across restart
  - Internal reconciliation is the only view of a PENDING_AUDIT key, reports whether its matching KEY_CREATED outbox event exists, exposes no private material, and is read-only
  - Recovery and reconciliation never automatically activate, quarantine, or delete a PENDING_AUDIT key; QUARANTINED is not a normal admission state and remains reserved for a future explicit operator or security disposition

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-001
  Scenario: Refuse startup when restricted plaintext custody lacks explicit acknowledgement
    Given the KMS configuration explicitly selects PlainFileKeyStoreAdapter
    And the configuration does not acknowledge that private keys will be stored unencrypted
    When the KMS validates its startup configuration
    Then startup is refused with a configuration error identifying the missing plaintext-custody acknowledgement
    And no plaintext custody directory or key file is created

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-002
  Scenario: Refuse acknowledged plaintext custody when active custody constraints prohibit it
    Given active KMS custody constraints prohibit plaintext private-key material
    And the KMS configuration explicitly selects PlainFileKeyStoreAdapter
    And the configuration acknowledges that private keys will be stored unencrypted
    When the KMS validates its startup configuration
    Then selecting PlainFileKeyStoreAdapter is refused before creating custody artifacts
    And no plaintext custody directory or key file is created

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-003
  Scenario: Retry publication with a fresh handle after a collision
    Given restricted plaintext custody already contains a key at handle "occupied-handle"
    And the next generated handle would be "occupied-handle"
    When an authenticated caller generates another EC_P256 signing key
    Then the key at handle "occupied-handle" remains byte-for-byte unchanged
    And publication continues with a fresh opaque handle without applying a domain retry limit
    And the caller receives only the freshly published handle
    And no KEY_CREATED event exists for the collided publication attempt
    And exactly one KEY_CREATED event identifies the freshly published handle

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-004
  Scenario: Publish a complete key before releasing durable generation success
    Given an authenticated caller is generating an EC_P256 signing key with restricted plaintext custody
    And a custody observer checks final handle paths throughout publication
    When the adapter completes the required custody publication sequence
    Then the complete PKCS#8 value is written to a pending file and that file is fsynced before publication
    And the pending file is atomically published at an absent final handle path without replacing any existing path
    And from the first visibility of the final handle path, it contains the complete PKCS#8 value
    And the custody directory is fsynced after publication
    And key-generation success is released only after the custody directory fsync succeeds

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-005
  Scenario: Interrupted publication exposes no partial key
    The adapter may clean the identifiable pending artifact immediately, leaving nothing to recover, or leave it identifiable for later recovery.

    Given restricted plaintext key publication has an exclusively created pending file
    When publication is interrupted before the final handle path is durably published
    Then key generation does not succeed
    And no partial key is visible at a final handle path
    And any remaining pending artifact is identifiable as pending rather than as a usable key

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-006
  Scenario: Enforce owner-only POSIX permissions and configured ownership
    Given PlainFileKeyStoreAdapter is acknowledged and selected on a POSIX filesystem
    And the configured expected filesystem owner resolves to the effective KMS process owner
    When restricted plaintext custody is initialized and a key is successfully published
    Then the custody directory POSIX attributes report mode 0700
    And the published key file POSIX attributes report mode 0600
    And the custody directory and published key file POSIX attributes report the configured expected filesystem owner as owner
    And that owner is the effective KMS process owner
    And no group or other identity can read, write, or traverse custody content

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-007
  Scenario Outline: Reject symbolic links and non-regular custody paths
    Given acknowledged restricted plaintext custody resolves its "<path-role>" to "<unsafe-type>"
    When the adapter validates the custody boundary without following the unsafe path
    Then custody initialization or key publication is refused
    And the unsafe path is neither followed, replaced, nor modified
    And no key-generation success is reported

    Examples:
      | path-role         | unsafe-type       |
      | custody directory | symbolic link     |
      | pending key       | symbolic link     |
      | final key         | symbolic link     |
      | pending key       | non-regular file  |
      | final key         | non-regular file  |

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-008
  Scenario: Refuse restricted plaintext custody on a non-POSIX filesystem
    Given PlainFileKeyStoreAdapter is acknowledged and selected
    And the configured custody filesystem cannot enforce the required POSIX permissions and ownership
    When the adapter validates the custody boundary
    Then custody initialization is refused with an unsupported-filesystem error
    And the adapter does not apply a weaker permission fallback
    And no plaintext custody directory or key file is created

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-009
  Scenario: Recover completely published key identity after restart
    Given a key with handle "restart-key" was completely and durably published
    And its metadata records algorithm EC_P256, usage SIGN, label "restart-signing-key", state ENABLED, origin GENERATED, and its original createdAt
    And an incomplete pending file from another generation attempt remains in custody
    When the KMS restarts and recovers restricted plaintext custody
    Then handle "restart-key" identifies the same private and public key pair as before restart
    And its recovered metadata is identical, including the original createdAt
    And the incomplete pending file is not listed, read, or used as a key

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-010
  Scenario: Report key-generation success only after ordered durable admission
    Given an authenticated caller "certificate-service" requests an EC_P256 signing key
    And restricted plaintext custody and the KEY_CREATED audit/outbox store are available
    When key generation succeeds
    Then the key and its recovery-index record are durably committed with lifecycle state PENDING_AUDIT
    And a durable KEY_CREATED audit/outbox record identifies the same handle and caller "certificate-service"
    And the lifecycle transition for the same handle from PENDING_AUDIT to ENABLED is durably committed after the matching outbox record
    And the success response is released only after all three durable outcomes are committed in that order

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-011
  Scenario Outline: Keep admission pending when a required admission commit fails
    Given an authenticated caller requests an EC_P256 signing key
    And restricted plaintext custody has durably committed the key and its recovery-index record as PENDING_AUDIT
    When ordered admission fails because "<commit-failure>"
    Then the caller receives no successful key-generation result
    And the key's latest durable lifecycle state is PENDING_AUDIT
    And the key is omitted from ordinary key lists
    And direct client reads of the key are denied
    And every cryptographic operation with its handle is denied
    And restart recovery preserves the key as PENDING_AUDIT
    And read-only internal reconciliation reports that a matching KEY_CREATED outbox event "<event-exists>"
    And recovery and reconciliation do not automatically activate, quarantine, or delete the key

    Examples:
      | commit-failure                                                                                                          | event-exists   |
      | the matching KEY_CREATED outbox record cannot be durably committed                                                      | does not exist |
      | the ENABLED lifecycle transition cannot be durably committed after the matching KEY_CREATED outbox record was committed | exists         |

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-012
  Scenario Outline: Recover fail-closed from a crash during ordered key admission
    Given restricted plaintext custody has durably committed a generated key and its recovery-index record as PENDING_AUDIT
    When the KMS crashes "<crash-window>"
    And the KMS restarts and recovers restricted plaintext custody
    Then no successful key-generation result has been released
    And the key recovers in lifecycle state PENDING_AUDIT
    And the key is omitted from ordinary key lists and denied to direct client reads and every cryptographic operation
    And read-only internal reconciliation reports that a matching KEY_CREATED outbox event "<event-exists>"
    And recovery and reconciliation do not automatically activate, quarantine, or delete the key

    Examples:
      | crash-window                                                 | event-exists   |
      | before the matching KEY_CREATED outbox commit                | does not exist |
      | after the outbox commit but before activation                | exists         |
      | during the durable ENABLED lifecycle activation              | exists         |
