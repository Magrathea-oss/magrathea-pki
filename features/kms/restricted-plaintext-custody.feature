@kms @restricted-plaintext-custody @adr-0007
Feature: Harden restricted plaintext KMS key custody

  Business Need:
  As a KMS operator using the restricted development or bootstrap custody path
  I want explicit activation, crash-safe publication, strict filesystem boundaries, restart recovery, and consistent audit recording
  So that plaintext custody fails closed without being mistaken for regulated-production custody

  Rules:
  - PlainFileKeyStoreAdapter remains a restricted development or bootstrap option and is never an implicit default
  - Selecting plaintext custody requires the existing explicit acknowledgement that private keys are stored unencrypted; raw AES custody additionally requires a new, separate explicit private-and-secret-material acknowledgement, the existing private-key-only property is insufficient and is never reinterpreted as that consent, and operator-facing limitations name both private and secret material
  - Active KMS custody constraints that prohibit plaintext private-key material refuse PlainFileKeyStoreAdapter, even when the plaintext acknowledgement is present
  - A handle collision never replaces or modifies an existing key and causes publication to continue with a fresh handle; collision handling has no domain-level retry-count policy
  - KEY_CREATED is recorded only for the handle that is successfully and durably published
  - Asymmetric publication writes the complete PKCS#8 value to an exclusively created pending file in the custody directory and fsyncs that file before atomically publishing it without replacement at an absent final handle path; from first final-path visibility the content is complete, the custody directory is fsynced after publication, and generation success is released only after the directory fsync succeeds
  - New recovery-index records carry an explicit versioned material-kind field distinguishing raw AES-256 secret material from asymmetric PKCS#8 material; neither kind is inferred from the other
  - A raw AES_256 custody object is exactly 32 bytes, has no public key or SubjectPublicKeyInfo, and remains bound to its exact final object by the tagged recovery-index digest
  - Legacy records retain only their legacy asymmetric PKCS#8 and SubjectPublicKeyInfo meaning; no recovery path silently reinterprets or migrates them as secret material
  - Unsupported versions, unknown or ambiguous kinds, digest failure, and every kind, algorithm, shape, or length mismatch fail closed without publishing or recovering a usable key
  - An interrupted publication exposes no partial key at a final handle path; the adapter either cleans its identifiable pending artifact immediately, leaving nothing to recover, or leaves it identifiable for later recovery
  - The initial restricted adapter supports only POSIX filesystems and fails closed rather than silently weakening its guarantees
  - The custody directory has mode 0700, each pending and published key file has mode 0600, and all custody paths have the configured KMS process ownership
  - Symbolic links and non-regular custody paths are rejected without following or replacing them
  - Restart recovery preserves the handle, private/public key identity, and metadata identity of every completely published key while ignoring incomplete pending files
  - Key admission has three ordered durable phases: commit custody and its recovery-index record as PENDING_AUDIT, commit the matching KEY_CREATED audit/outbox record, commit the lifecycle transition to ENABLED, and only then release success
  - A PENDING_AUDIT key is omitted from ordinary key lists, denied to direct client reads and every cryptographic operation, and preserved as PENDING_AUDIT across restart
  - Internal reconciliation is the only view of a PENDING_AUDIT key, reports whether its matching KEY_CREATED outbox event exists, exposes no private material, and is read-only
  - Recovery and reconciliation never automatically activate, quarantine, or delete a PENDING_AUDIT key; QUARANTINED is not a normal admission state and remains reserved for a future explicit operator or security disposition
  - Restricted plaintext destruction claims durable logical namespace removal only after unlink and custody-directory fsync; it makes no physical-media sanitization claim
  - Durable DESTROYING intent closes new-use admission irreversibly, and a terminal DESTROYED tombstone permanently prevents handle reuse or live-key recovery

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

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-009
  Scenario: Reject malformed UTF-16 before recovery-index field bytes are written
    Given a custody recovery-index label contains an unpaired high surrogate
    When infrastructure encodes the bounded recovery-index UTF-8 field
    Then malformed text is rejected without writing any field bytes

  @functional-requirement @non-functional-requirement @implemented-and-validated @REQ-KMS-PLAINTEXT-CUSTODY-009
  Scenario: Preserve exact multi-byte metadata text in the custody recovery index
    Given a custody recovery-index label contains the exact Unicode value "München-🔐"
    When infrastructure encodes the bounded recovery-index UTF-8 field
    Then the recovery-index field contains exactly the original strict UTF-8 bytes
    And reading the recovery-index field preserves the exact Unicode text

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

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0010 @REQ-KMS-PLAINTEXT-CUSTODY-013
  Scenario: Durably unlink a restricted plaintext key before recording destruction completion
    Given restricted plaintext custody contains a durably indexed ENABLED private key
    And authenticated caller "kms-operator" is authorized to destroy the key
    When the caller destroys the key with a stable destruction operation identity
    Then DESTROYING is durably committed to the recovery journal before the private-key path is removed
    And no new cryptographic use is admitted after DESTROYING commits
    And every previously admitted private-key use has finished or been safely cancelled before provider destruction begins
    And every usable custody descriptor and private-key capability under adapter control is closed before unlink
    And the expected configured-owner regular private-key path is unlinked without following or replacing a symbolic link
    And the containing custody directory is fsynced after unlink
    And provider completion is not reported and DESTROYED is not committed before the custody-directory fsync succeeds
    And the durable DESTROYED tombstone precedes the matching durable KEY_DESTROYED event
    And success is released only after all required durable outcomes are committed

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0010 @REQ-KMS-PLAINTEXT-CUSTODY-014
  Scenario Outline: Recover fail-closed from a crash during restricted plaintext key destruction
    Given restricted plaintext custody has durably committed DESTROYING for a KeyHandle and stable destruction operation identity
    When the KMS crashes "<crash-window>"
    And the KMS restarts with the same custody, lifecycle, and audit stores
    And authorized recovery completes the established destruction operation
    Then no cryptographic use of the KeyHandle is admitted after restart
    And recovery resumes or recognizes provider destruction with the same destruction operation identity
    And the key never returns to PENDING_AUDIT, ENABLED, or DISABLED
    And the final private-key path is durably absent before the terminal tombstone is committed
    And completion creates exactly one durable terminal tombstone and exactly one durable KEY_DESTROYED event
    And no success is reported until the durable tombstone and KEY_DESTROYED event are established

    Examples:
      | crash-window                                     |
      | before private-key unlink                        |
      | after unlink but before custody-directory fsync  |
      | after directory fsync but before tombstone fsync |
      | after tombstone fsync but before audit fsync     |
      | after audit fsync but before response delivery   |

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0010 @REQ-KMS-PLAINTEXT-CUSTODY-015
  Scenario: Replay a completed destruction only for its bound operation
    Given caller "kms-operator" destroyed KeyHandle "KH-001" with DestructionOperationId "destroy-001"
    And its durable terminal tombstone records:
      | KeyHandle              | KH-001        |
      | DestructionOperationId | destroy-001   |
      | caller identity        | kms-operator  |
      | completion timestamp   | completed-at  |
      | terminal outcome       | SUCCESS       |
      | assurance scope        | logical KMS destruction and provider-scoped namespace removal |
    When the same caller retries that KeyHandle and DestructionOperationId under distinct network request IDs "request-002" and "request-003"
    Then each retry receives the exact original completed destruction result reconstructed from the tombstone
    And replay is bound to the exact caller, KeyHandle, and DestructionOperationId rather than either network request ID
    When either the caller or KeyHandle differs while DestructionOperationId remains "destroy-001"
    Then each request is rejected as an operation-binding conflict without replaying the result
    When the same caller submits fresh DestructionOperationId "destroy-002" for destroyed KeyHandle "KH-001"
    Then fresh destruction authorization is required before the new operation is rejected because the KeyHandle is already destroyed
    And across all requests provider destruction is performed exactly once and the durable terminal tombstone and durable KEY_DESTROYED event are each committed exactly once
    And neither the tombstone nor any response contains private or secret key material
    And destroyed KeyHandle "KH-001" is never allocated to another key or recovered as live

  @non-functional-requirement @implemented-and-validated @adr-0010 @REQ-KMS-PLAINTEXT-CUSTODY-016
  Scenario: Make no physical sanitization claim for restricted plaintext destruction
    Given restricted plaintext custody has logically destroyed a key
    And its live private-key path has been durably removed from the provider namespace
    When the KMS reports the achieved destruction assurance
    Then the assurance is limited to logical KMS destruction and provider-scoped namespace removal
    And it does not claim NIST SP 800-88 clear, purge, destroy, or cryptographic erase
    And it does not claim NIST SP 800-57 removal of all physical or electronic traces
    And it does not claim FIPS 140-3 validated zeroization, ETSI conformity, or forensic irrecoverability
    And it does not claim removal from filesystem journals, remapped or overprovisioned storage cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory
    And operators are directed to separate media-sanitization and managed-copy disposition policies

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0013 @REQ-KMS-PLAINTEXT-CUSTODY-017
  Scenario Outline: Publish and recover only explicitly typed custody material
    Given PlainFileKeyStoreAdapter is explicitly selected for a development or bootstrap environment
    And restricted-local custody has "<acknowledgement>"
    And the recovery-index input is "<record-condition>"
    And the exact final custody object is "<custody-object>"
    When restricted-local custody attempts "<operation>"
    Then <outcome>
    And every accepted schema-3 frame encodes schemaVersion unsigned 16-bit value 3 in network byte order
    And every accepted schema-3 frame places recordType unsigned 8-bit and then materialKind immediately after sequence
    And schema-3 recordType has exactly these stable values:
      | value | meaning          |
      | 0     | LIVE_OR_METADATA |
      | 1     | DESTROYING       |
      | 2     | TOMBSTONE        |
    And schema-3 materialKind is exactly one unsigned-32-bit-length-prefixed strict case-sensitive ASCII token "ASYMMETRIC_PKCS8" or "RAW_AES_256"
    And every schema-3 body contains exactly once and in order nonceFixedFieldLength unsigned 32-bit, nonceFixedField of that exact length, and initialNextCounter unsigned 64-bit, with every multi-byte integer in network byte order
    And every admitted live RAW_AES_256 record durably stores and binds the exact generated 8-byte fixedField and initialNextCounter 0 on both publication and recovery
    And every admitted ASYMMETRIC_PKCS8 record has nonceFixedFieldLength 0 and initialNextCounter 0, while every tombstone has nonceFixedFieldLength 0, no fixedField bytes, and its retained material kind
    And schema-3 RAW_AES_256 selects the distinct ".aes256" custody-object suffix solely after schema and material-kind validation, while schema-3 ASYMMETRIC_PKCS8 and legacy asymmetric material retain ".pk8"
    And schema versions 1 and 2 contain no materialKind, retain their historical implicit asymmetric PKCS#8 meanings, and are never inferred, rewritten, or migrated to schema 3
    And whenever a schema-3 LIVE_OR_METADATA record is the latest durable state, its kind-selected exact final custody object exists and matches its "SHA-256" tagged digest
    And a schema-3 DESTROYING record preserves the preceding tagged digest and material context unchanged, verifies the object when present, and accepts post-unlink absence only under matching durable destruction intent, stable operation identity, and custody history
    And every schema-3 TOMBSTONE has empty digest-tag and digest fields and is accepted only after the kind-selected final custody object is absent
    And every accepted schema-3 frame verifies its checksum over frameLength followed by body
    And every rejection occurs before a usable key is published, recovered, listed, read, or admitted to a cryptographic operation
    And no path silently rewrites, migrates, or reinterprets a legacy asymmetric record as AES material
    And the outcome claims no encrypted software custody, production custody, HSM backing, rollback protection, physical erasure, regulatory conformity, or compliance

    Examples:
      | acknowledgement                                                                                 | record-condition                                                                                                                               | custody-object                                       | operation   | outcome                                                                                                                        |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, no SPKI, an exact generated 8-byte fixedField, and initialNextCounter 0 | exactly 32 raw bytes matching the tagged digest       | publication | the typed record and exact raw secret object are admitted without exposing secret bytes or creating public-key bytes or SPKI   |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, no SPKI, the durably bound exact 8-byte fixedField, and initialNextCounter 0 | exactly 32 raw bytes matching the tagged digest       | recovery    | the same opaque handle, AES_256 metadata, fixedField, and initial counter are recovered without an asymmetric private/public correspondence check |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind ASYMMETRIC_PKCS8, algorithm EC_P256, mandatory SPKI, nonceFixedFieldLength 0, and initialNextCounter 0 | the corresponding PKCS#8 private-key object           | recovery    | the typed asymmetric record is admitted only after private/public correspondence validation                                   |
      | the existing private-key-only acknowledgement without the new private-and-secret-material acknowledgement | an otherwise valid schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, no SPKI, an exact generated 8-byte fixedField, and initialNextCounter 0 | exactly 32 raw bytes matching the tagged digest       | publication | publication fails closed because private-key-only consent is insufficient for raw AES secret material                          |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-1 live or metadata record with its historical algorithm and required SPKI                                                            | the corresponding PKCS#8 private-key object           | recovery    | the record is interpreted and validated only as legacy asymmetric material                                                     |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-2 destruction record with its historical asymmetric meaning                                                                          | its historically corresponding custody-object state  | recovery    | historical destruction state is preserved without recovering or inferring AES material as a live key                          |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | an unsupported recovery-index version                                                                                                          | otherwise well-formed bytes matching its digest       | recovery    | recovery fails closed because the version has no accepted meaning                                                              |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | schema 3 with an unknown materialKind token                                                                                                     | otherwise well-formed bytes matching its digest       | recovery    | recovery fails closed because the material kind has no accepted meaning                                                        |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | schema 3 with missing, duplicate, conflicting, trailing, or misplaced materialKind data                                                       | otherwise well-formed bytes matching its digest       | recovery    | recovery fails closed because the material kind is malformed or ambiguous                                                     |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | schema 3 with an unknown recordType value                                                                                                       | otherwise well-formed bytes matching its digest       | recovery    | recovery fails closed because the record type has no accepted meaning                                                          |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256 paired with a non-AES algorithm                                               | exactly 32 raw bytes matching the tagged digest       | publication | publication fails closed because material kind and algorithm disagree                                                          |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 record with materialKind ASYMMETRIC_PKCS8 paired with algorithm AES_256                                                             | PKCS#8-shaped bytes with a corresponding SPKI         | recovery    | recovery fails closed rather than treating asymmetric encoding as raw AES material                                              |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, and a 7-byte nonceFixedField                              | exactly 32 raw bytes matching the tagged digest       | publication | publication fails closed because a live AES fixedField is not exactly 8 bytes                                                   |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256, algorithm AES_256, an 8-byte nonceFixedField, and initialNextCounter 1       | exactly 32 raw bytes matching the tagged digest       | recovery    | recovery fails closed because a live AES initialNextCounter is not 0                                                           |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256 and algorithm AES_256                                                        | 31 raw bytes matching the tagged digest               | publication | publication fails closed because raw AES_256 material is not exactly 32 bytes                                                  |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256 and algorithm AES_256                                                        | 33 raw bytes matching the tagged digest               | recovery    | recovery fails closed because raw AES_256 material is not exactly 32 bytes                                                     |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 LIVE_OR_METADATA record with materialKind RAW_AES_256 and algorithm AES_256                                                        | exactly 32 raw bytes not matching the tagged digest   | recovery    | recovery fails closed because the tagged digest does not bind the exact final custody object                                    |
      | the new explicit private-and-secret-material acknowledgement in addition to any private-key-only property | a schema-3 record with materialKind ASYMMETRIC_PKCS8 without its required SPKI                                                                 | a PKCS#8 private-key object matching the digest       | recovery    | recovery fails closed because typed asymmetric material retains mandatory private/public correspondence validation             |
